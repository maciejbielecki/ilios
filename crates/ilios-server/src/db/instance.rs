//! One server per database.
//!
//! Two servers on one database would evaluate the detection backlog twice,
//! release each other's claims on notifications and answer agents that are
//! connected to the other one. [`acquire`] therefore takes a session advisory
//! lock on a connection of its own before anything else happens, and [`keep`]
//! looks after it. Command line tools do not take it.
//!
//! Losing that connection (the database restarts, the network drops) does not
//! stop a server that works: it takes the lock again as soon as the database
//! answers. Only when *another* server has taken it meanwhile does this one
//! end, because then there are two. A session of its own that the database
//! has not given up yet is told apart by its name and waited for.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection as _, PgConnection, Row};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::config::DatabaseSection;
use crate::state::AppState;

/// Key of the lock (`ILSV`); below 2^32, see [`holder`].
const KEY: i64 = 0x494c_5356;
/// How long a start waits for a predecessor that is stopping (that takes up to
/// 45 seconds), or for a session of a server that lost its power: the
/// keep-alive settings of [`open`] end that one after half a minute.
pub const WAIT: Duration = Duration::from_secs(60);
const CHECK: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(10);

/// The lock and the connection that holds it.
pub struct InstanceLock {
    opts: PgConnectOptions,
    /// `application_name` of the sessions of this server.
    name: String,
    conn: Mutex<Option<PgConnection>>,
}

/// Who holds the lock.
#[derive(Debug)]
struct Holder {
    name: String,
    address: Option<String>,
    since: DateTime<Utc>,
}

impl std::fmt::Display for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "another ILIOS server uses this database (connected from {} since {})",
            self.address.as_deref().unwrap_or("the database computer itself"),
            self.since.to_rfc3339_opts(SecondsFormat::Secs, true)
        )
    }
}

/// A database that does not answer must not keep the check waiting until TCP
/// gives up.
async fn answered<T>(f: impl Future<Output = Result<T, sqlx::Error>>) -> Result<T, sqlx::Error> {
    tokio::time::timeout(ANSWER, f).await.unwrap_or(Err(sqlx::Error::PoolTimedOut))
}

async fn open(opts: &PgConnectOptions) -> Result<PgConnection, sqlx::Error> {
    answered(connect(opts)).await
}

async fn connect(opts: &PgConnectOptions) -> Result<PgConnection, sqlx::Error> {
    let mut c = PgConnection::connect_with(opts).await?;
    // The database notices within half a minute that this computer is gone;
    // the usual two hours would keep a restarted server out. Not every
    // platform knows every setting.
    for (setting, value) in [("tcp_keepalives_idle", "15"), ("tcp_keepalives_interval", "5"), ("tcp_keepalives_count", "3")] {
        if let Err(e) = sqlx::query("SELECT set_config($1, $2, false)").bind(setting).bind(value).execute(&mut c).await {
            tracing::debug!("{setting} not set: {e}");
        }
    }
    Ok(c)
}

async fn try_lock(c: &mut PgConnection) -> Result<bool, sqlx::Error> {
    answered(sqlx::query_scalar("SELECT pg_try_advisory_lock($1)").bind(KEY).fetch_one(c)).await
}

async fn holder(c: &mut PgConnection) -> Result<Option<Holder>, sqlx::Error> {
    let query = sqlx::query(
        "SELECT a.application_name, host(a.client_addr) AS address, a.backend_start FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE l.locktype = 'advisory' AND l.granted AND l.classid = 0 AND l.objid = $1::bigint::oid AND l.objsubid = 1
           AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .bind(KEY);
    answered(query.fetch_optional(c))
        .await?
        .map(|r| {
            Ok(Holder {
                name: r.try_get::<Option<String>, _>("application_name")?.unwrap_or_default(),
                address: r.try_get("address")?,
                since: r.try_get("backend_start")?,
            })
        })
        .transpose()
}

/// Take the lock, waiting up to `wait` for another server that is stopping.
pub async fn acquire(cfg: &DatabaseSection, wait: Duration) -> anyhow::Result<InstanceLock> {
    let name = format!("ilios-server lock {}", &Uuid::new_v4().simple().to_string()[..8]);
    let opts: PgConnectOptions = cfg.url.parse().map_err(|_| anyhow::anyhow!("database.url is not a valid PostgreSQL URL"))?;
    let opts = opts.application_name(&name);
    let start = Instant::now();
    let mut c = open(&opts).await?;
    let mut told = false;
    while !try_lock(&mut c).await? {
        let by = holder(&mut c).await?;
        if start.elapsed() >= wait {
            let by = by.map_or_else(|| "another ILIOS server uses this database".to_string(), |h| h.to_string());
            anyhow::bail!("{by}; only one may run. Stop the other one, or give this one a database of its own (database.url)");
        }
        if let Some(h) = by.filter(|_| !told) {
            tracing::warn!("{h}; waiting up to {} s for it to end", wait.as_secs());
            told = true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(InstanceLock { opts, name, conn: Mutex::new(Some(c)) })
}

impl InstanceLock {
    /// `Ok(Some(..))`: another server has the lock now.
    async fn check(&self) -> Result<Option<Holder>, sqlx::Error> {
        let mut conn = self.conn.lock().await;
        if let Some(c) = conn.as_mut() {
            match tokio::time::timeout(ANSWER, c.ping()).await {
                Ok(Ok(())) => return Ok(None),
                Ok(Err(e)) => tracing::warn!("the connection that reserves the database for this server was lost: {e}"),
                Err(_) => tracing::warn!("the connection that reserves the database for this server does not answer"),
            }
            *conn = None;
        }
        let mut c = open(&self.opts).await?;
        if try_lock(&mut c).await? {
            tracing::info!("the database is reserved for this server again");
            *conn = Some(c);
            return Ok(None);
        }
        Ok(holder(&mut c).await?.filter(|h| h.name != self.name))
    }

    /// Let the next server start.
    pub async fn release(&self) {
        if let Some(c) = self.conn.lock().await.take() {
            let _ = tokio::time::timeout(ANSWER, c.close()).await;
        }
    }
}

/// Supervised task: hold the lock, and end the server when another one has it.
pub async fn keep(state: AppState, lock: Arc<InstanceLock>) {
    let stop = state.tasks.stop_token();
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(CHECK) => {}
        }
        match lock.check().await {
            Ok(None) => {}
            Ok(Some(h)) => {
                state.tasks.give_up(format!("{h}; it started while this one had no connection to the database"));
                stop.cancelled().await;
                return;
            }
            Err(e) => tracing::warn!("the database cannot be reserved for this server yet: {e}"),
        }
    }
}
