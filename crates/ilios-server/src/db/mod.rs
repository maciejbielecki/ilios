//! PostgreSQL pools, embedded migrations and event partitions. The periodic
//! work (retention, settings refresh) is in [`maintenance`].

pub mod instance;
pub mod limits;
pub mod maintenance;
pub mod search_index;

use std::time::{Duration, Instant};

use sqlx::PgPool;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::config::{Config, DatabaseSection};

/// Migrations embedded at compile time (`crates/ilios-server/migrations`).
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Longest time one statement may run: a costly search must not keep a
/// connection of the pool busy for hours. Migrations are exempt.
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(120);

/// The two connection pools of the server. Together they hold
/// `database.max_connections` connections (at least two each).
pub struct Pools {
    /// API and UI. A statement ends a few seconds before the HTTP request
    /// timeout would drop the request and leave the query running.
    pub api: PgPool,
    /// Ingestion, detection, notifications, liveness and maintenance.
    pub work: PgPool,
}

/// How `database.max_connections` is shared: `(api, work)`.
fn pool_sizes(max: u32) -> (u32, u32) {
    let work = (max * 2 / 5).max(2);
    (max.saturating_sub(work).max(2), work)
}

/// Statement limit of the API pool for a request timeout of `request` seconds.
fn api_statement_timeout(request: u64) -> Duration {
    Duration::from_secs(request.saturating_sub(5).max(1)).min(STATEMENT_TIMEOUT)
}

/// Open both pools.
pub async fn connect_pools(cfg: &Config) -> anyhow::Result<Pools> {
    let (api, work) = pool_sizes(cfg.database.max_connections);
    let limit = api_statement_timeout(cfg.http.request_timeout_secs);
    Ok(Pools {
        work: open(&cfg.database, work, STATEMENT_TIMEOUT, "ilios-server").await?,
        api: open(&cfg.database, api, limit, "ilios-server api").await?,
    })
}

/// Errors that go away when the database is back or less busy: the statement
/// can be repeated as it is.
pub fn is_transient(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Tls(_) | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(d) => d.code().is_some_and(|c| {
            // connection, resources, operator intervention (without 57014: the
            // statement itself took too long), serialization, deadlock, lock
            matches!(c.get(..2), Some("08" | "53"))
                || matches!(&*c, "57P01" | "57P02" | "57P03" | "57P05" | "40001" | "40P01" | "55P03" | "25006")
        }),
        _ => false,
    }
}

/// True for a database on another computer whose URL does not insist on TLS
/// (the default, `prefer`, falls back to plain text when the server, or
/// somebody in between, offers no TLS).
pub fn unencrypted_remote(opts: &PgConnectOptions) -> bool {
    use sqlx::postgres::PgSslMode::{Require, VerifyCa, VerifyFull};
    let local = opts.get_socket().is_some() || is_local_host(opts.get_host());
    !local && !matches!(opts.get_ssl_mode(), Require | VerifyCa | VerifyFull)
}

/// Loopback names and addresses, and directories of a Unix socket.
pub fn is_local_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.starts_with('/') || h.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Connect one pool with every configured connection (command line tools).
/// The error never contains the password.
pub async fn connect(cfg: &DatabaseSection) -> anyhow::Result<PgPool> {
    open(cfg, cfg.max_connections, STATEMENT_TIMEOUT, "ilios-server").await
}

async fn open(cfg: &DatabaseSection, max: u32, statement_timeout: Duration, name: &str) -> anyhow::Result<PgPool> {
    let opts: PgConnectOptions = cfg.url.parse().map_err(|_| anyhow::anyhow!("database.url is not a valid PostgreSQL URL"))?;
    let opts = opts.application_name(name);
    if unencrypted_remote(&opts) {
        tracing::warn!(
            host = opts.get_host(),
            "the connection to the database on another computer may be unencrypted; add ?sslmode=require (or verify-full with sslrootcert) to database.url"
        );
    }
    let limit = format!("{}", statement_timeout.as_millis());
    let pool = PgPoolOptions::new()
        .max_connections(max)
        .acquire_timeout(Duration::from_secs(cfg.connect_timeout_secs.max(1)))
        .after_connect(move |conn, _| {
            let limit = limit.clone();
            Box::pin(async move {
                sqlx::query("SELECT set_config('statement_timeout', $1, false)").bind(limit).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .map_err(|e| anyhow::anyhow!("cannot connect to the database at {}: {e}", crate::config::mask_url_password(&cfg.url)))?;
    Ok(pool)
}

/// Wait up to `limit` for a database that does not answer yet. A refusal that
/// waiting cannot cure (wrong password, no such database) is not waited for;
/// the pool reports it.
pub async fn wait_until_reachable(cfg: &DatabaseSection, limit: Duration) -> anyhow::Result<()> {
    use sqlx::Connection as _;
    if limit.is_zero() {
        return Ok(());
    }
    let opts: PgConnectOptions = cfg.url.parse().map_err(|_| anyhow::anyhow!("database.url is not a valid PostgreSQL URL"))?;
    let place = format!("{}:{}", opts.get_host(), opts.get_port());
    let start = Instant::now();
    let mut pause = Duration::from_secs(1);
    let mut attempts = 0u32;
    loop {
        let why = match tokio::time::timeout(Duration::from_secs(5), sqlx::PgConnection::connect_with(&opts)).await {
            Ok(Ok(c)) => {
                let _ = c.close().await;
                if attempts > 0 {
                    tracing::info!("the database at {place} answers after {} s", start.elapsed().as_secs());
                }
                return Ok(());
            }
            Ok(Err(e)) if !is_transient(&e) => return Ok(()),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "no reply within 5 seconds".to_string(),
        };
        attempts += 1;
        let left = limit.saturating_sub(start.elapsed());
        if left.is_zero() {
            anyhow::bail!("PostgreSQL does not answer at {place} ({why}) after waiting {} s", limit.as_secs());
        }
        tracing::warn!("waiting for the database at {place}: {why}; giving up in {} s", left.as_secs());
        tokio::time::sleep(pause.min(left)).await;
        pause = (pause * 2).min(Duration::from_secs(10));
    }
}

/// One connection attempt, for a message a person can act on: a pool retries a
/// refused connection until its time is up and then only reports the timeout.
/// The error names the address, never the password.
pub async fn probe(cfg: &DatabaseSection) -> anyhow::Result<()> {
    use sqlx::Connection as _;
    let opts: PgConnectOptions = cfg.url.parse().map_err(|_| anyhow::anyhow!("database.url is not a valid PostgreSQL URL"))?;
    let place = format!("{}:{}", opts.get_host(), opts.get_port());
    match tokio::time::timeout(Duration::from_secs(5), sqlx::PgConnection::connect_with(&opts)).await {
        Ok(Ok(c)) => {
            let _ = c.close().await;
            Ok(())
        }
        Ok(Err(sqlx::Error::Io(e))) => anyhow::bail!("PostgreSQL does not answer at {place} ({e}); start it and try again"),
        Ok(Err(e)) => anyhow::bail!("PostgreSQL at {place} refused the connection: {e}"),
        Err(_) => anyhow::bail!("PostgreSQL does not answer at {place} (no reply within 5 seconds); start it and try again"),
    }
}

/// Apply pending migrations.
pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    let mut conn = pool.acquire().await?;
    sqlx::query("SET statement_timeout = 0").execute(&mut *conn).await?;
    let done = MIGRATOR.run(&mut *conn).await.map_err(|e| anyhow::anyhow!("database migration failed: {e}"));
    // not back into the pool without its limit
    drop(conn.detach());
    done
}

/// True when every embedded migration has been applied successfully.
pub async fn is_migrated(pool: &PgPool) -> bool {
    let applied: Result<i64, _> = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success").fetch_one(pool).await;
    matches!(applied, Ok(n) if n >= MIGRATOR.iter().count() as i64)
}

/// Days before and after today that have an event partition.
const PARTITIONS_BACK: i64 = 2;
const PARTITIONS_AHEAD: i64 = 7;

fn partition_name(day: chrono::NaiveDate) -> String {
    format!("events_{}", day.format("%Y%m%d"))
}

/// Create the event partitions around today. Returns how many were created.
/// A partition that cannot be created is an error (the others are created all
/// the same): without it the events of that day would pile up in
/// `events_default`, which retention cannot drop.
pub async fn ensure_partitions(pool: &PgPool) -> Result<i32, sqlx::Error> {
    let today = chrono::Utc::now().date_naive();
    let mut created = 0;
    let mut failed = None;
    for d in -PARTITIONS_BACK..=PARTITIONS_AHEAD {
        let day = today + chrono::Duration::days(d);
        match ensure_partition(pool, day).await {
            Ok(true) => created += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::error!(partition = partition_name(day), "event partition not created: {e}");
                failed = Some(e);
            }
        }
    }
    failed.map_or(Ok(created), Err)
}

async fn ensure_partition(pool: &PgPool, day: chrono::NaiveDate) -> Result<bool, sqlx::Error> {
    let part = partition_name(day);
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(&part).fetch_one(pool).await?;
    if exists {
        return Ok(false);
    }
    let (from, to) = (format!("{day}T00:00:00Z"), format!("{}T00:00:00Z", day + chrono::Duration::days(1)));
    let mut tx = pool.begin().await?;
    // waiting for the lock holds up every new insert behind it
    sqlx::query("SET LOCAL lock_timeout = '5s'").execute(&mut *tx).await?;
    let stray: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM events_default WHERE ts >= $1::timestamptz AND ts < $2::timestamptz)")
            .bind(&from)
            .bind(&to)
            .fetch_one(&mut *tx)
            .await?;
    if stray {
        // events of that day arrived before its partition existed: take them along
        sqlx::query("LOCK TABLE events_default IN ACCESS EXCLUSIVE MODE").execute(&mut *tx).await?;
        sqlx::query(sqlf!("CREATE TABLE {part} (LIKE events INCLUDING DEFAULTS)")).execute(&mut *tx).await?;
        sqlx::query(sqlf!(
            "WITH moved AS (DELETE FROM events_default WHERE ts >= '{from}' AND ts < '{to}' RETURNING *) INSERT INTO {part} SELECT * FROM moved"
        ))
        .execute(&mut *tx)
        .await?;
        sqlx::query(sqlf!("ALTER TABLE events ATTACH PARTITION {part} FOR VALUES FROM ('{from}') TO ('{to}')")).execute(&mut *tx).await?;
    } else {
        sqlx::query(sqlf!("CREATE TABLE {part} PARTITION OF events FOR VALUES FROM ('{from}') TO ('{to}')")).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pools_share_the_configured_connections() {
        assert_eq!(pool_sizes(20), (12, 8));
        assert_eq!(pool_sizes(8), (5, 3));
        assert_eq!(pool_sizes(1), (2, 2), "neither side can be starved");
        assert_eq!(api_statement_timeout(30), Duration::from_secs(25));
        assert_eq!(api_statement_timeout(3), Duration::from_secs(1));
        assert_eq!(api_statement_timeout(3600), STATEMENT_TIMEOUT);
    }

    #[test]
    fn errors_that_pass_are_told_from_errors_that_stay() {
        assert!(is_transient(&sqlx::Error::PoolTimedOut));
        assert!(is_transient(&sqlx::Error::Io(std::io::ErrorKind::ConnectionReset.into())));
        assert!(!is_transient(&sqlx::Error::PoolClosed));
        assert!(!is_transient(&sqlx::Error::RowNotFound));
    }

    #[tokio::test]
    async fn waiting_for_a_database_ends() {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let cfg = DatabaseSection { url: format!("postgres://ilios:s3cret-pw@127.0.0.1:{port}/ilios"), ..DatabaseSection::default() };
        let e = wait_until_reachable(&cfg, Duration::from_millis(1200)).await.unwrap_err().to_string();
        assert!(e.contains(&port.to_string()) && !e.contains("s3cret"), "{e}");
    }

    #[tokio::test]
    async fn probe_names_the_address_and_never_the_password() {
        // a port that was free a moment ago: nothing listens there
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let url = format!("postgres://ilios:s3cret-pw@127.0.0.1:{port}/ilios");
        let e = probe(&DatabaseSection { url, ..DatabaseSection::default() }).await.unwrap_err().to_string();
        assert!(e.contains(&format!("127.0.0.1:{port}")) && e.contains("does not answer"), "{e}");
        assert!(!e.contains("s3cret-pw"), "{e}");
    }
}
