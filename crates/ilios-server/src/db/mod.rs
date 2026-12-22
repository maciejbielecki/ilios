//! PostgreSQL pool, embedded migrations and periodic maintenance
//! (event partitions, retention, expired sessions/tokens).

use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tokio_util::sync::CancellationToken;

use crate::config::DatabaseSection;
use crate::state::AppState;

/// Migrations embedded at compile time (`crates/ilios-server/migrations`).
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Longest time one statement may run: a costly search must not keep a
/// connection of the pool busy for hours. Migrations are exempt.
const STATEMENT_TIMEOUT: &str = "SET statement_timeout = '120s'";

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

/// Connect a pool. The error never contains the password.
pub async fn connect(cfg: &DatabaseSection) -> anyhow::Result<PgPool> {
    let opts: PgConnectOptions = cfg.url.parse().map_err(|_| anyhow::anyhow!("database.url is not a valid PostgreSQL URL"))?;
    let opts = opts.application_name("ilios-server");
    if unencrypted_remote(&opts) {
        tracing::warn!(
            host = opts.get_host(),
            "the connection to the database on another computer may be unencrypted; add ?sslmode=require (or verify-full with sslrootcert) to database.url"
        );
    }
    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .acquire_timeout(Duration::from_secs(cfg.connect_timeout_secs.max(1)))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(STATEMENT_TIMEOUT).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(opts)
        .await
        .map_err(|e| anyhow::anyhow!("cannot connect to the database at {}: {e}", crate::config::mask_url_password(&cfg.url)))?;
    Ok(pool)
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

/// Create the event partitions around today. Returns how many were created.
pub async fn ensure_partitions(pool: &PgPool) -> Result<i32, sqlx::Error> {
    sqlx::query_scalar("SELECT ilios_ensure_event_partitions(2, 7)").fetch_one(pool).await
}

/// Apply retention: drop old event partitions, prune metric samples and
/// expired sessions/tickets. Returns `(partitions dropped, samples deleted)`.
pub async fn apply_retention(state: &AppState) -> Result<(i32, u64), sqlx::Error> {
    let events_days = state.settings.get_i64("retention.events_days").max(1) as i32;
    let metrics_days = state.settings.get_i64("retention.metrics_days").max(1) as i32;
    let dropped: i32 = sqlx::query_scalar("SELECT ilios_drop_old_event_partitions($1)").bind(events_days).fetch_one(&state.db).await?;
    let mut deleted = 0u64;
    loop {
        // bounded batches keep locks and WAL bursts small
        let n = sqlx::query(
            "DELETE FROM metric_samples WHERE ctid IN (
                 SELECT ctid FROM metric_samples WHERE ts < now() - make_interval(days => $1) LIMIT 50000)",
        )
        .bind(metrics_days)
        .execute(&state.db)
        .await?
        .rows_affected();
        deleted += n;
        if n < 50_000 {
            break;
        }
    }
    sqlx::query("DELETE FROM metric_event_ids WHERE ts < now() - make_interval(days => $1)")
        .bind(metrics_days + 1)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < now() - interval '7 days' OR revoked_at < now() - interval '7 days'")
        .execute(&state.db)
        .await?;
    Ok((dropped, deleted))
}

/// Background maintenance: partitions every 6 h, retention daily (first run
/// one minute after start), settings refresh every 30 s, limiter pruning,
/// server certificate refresh daily.
pub async fn maintenance_loop(state: AppState, cancel: CancellationToken, on_cert_change: impl Fn() + Send + 'static) {
    let mut partitions = tokio::time::interval(Duration::from_secs(6 * 3600));
    let mut settings = tokio::time::interval(Duration::from_secs(30));
    let mut daily = tokio::time::interval_at(tokio::time::Instant::now() + Duration::from_secs(60), Duration::from_secs(24 * 3600));
    for t in [&mut partitions, &mut settings, &mut daily] {
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    }
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = partitions.tick() => {
                match ensure_partitions(&state.db).await {
                    Ok(n) if n > 0 => tracing::info!(created = n, "event partitions created"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("partition maintenance failed: {e}"),
                }
            }
            _ = settings.tick() => {
                if let Err(e) = state.settings.reload(&state.db).await {
                    tracing::warn!("settings reload failed: {e}");
                }
                state.rate.prune();
                state.tickets.prune();
            }
            _ = daily.tick() => {
                match apply_retention(&state).await {
                    Ok((d, m)) => tracing::info!(partitions_dropped = d, metric_samples_deleted = m, "retention applied"),
                    Err(e) => tracing::warn!("retention failed: {e}"),
                }
                match state.pki.refresh_server_cert(&state.secrets, &state.config.server.hostnames) {
                    Ok(true) => on_cert_change(),
                    Ok(false) => {}
                    Err(e) => tracing::error!("server certificate refresh failed: {e:#}"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
