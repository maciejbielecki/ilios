//! Indexes for the event search (`q`, `path`, `host`, `user`, `process`).
//!
//! They are built on the day partitions that have ended, in the background
//! and without blocking writes. The partition of the current day has none:
//! trigram indexes would make ingesting much more expensive, and one day can
//! be read without them. The planner picks what each partition has.
//!
//! Substring search needs the extension `pg_trgm`. It ships with PostgreSQL
//! (on some distributions in a separate "contrib" package) and the owner of a
//! database may create it. Without it only the other indexes are built, and
//! substring search reads the rows as before.

use std::time::Duration;

use sqlx::{PgConnection, PgPool};

use crate::state::AppState;

/// Setting: build the indexes.
pub const K_SEARCH_INDEXES: &str = "events.search_indexes";

/// (suffix, needs `pg_trgm`, definition). The names are part of the state:
/// a changed definition needs a new suffix.
const INDEXES: [(&str, bool, &str); 5] = [
    ("host_lc_idx", false, "(lower(host), ts DESC)"),
    ("user_lc_idx", false, "(lower(actor_user), ts DESC) WHERE actor_user IS NOT NULL"),
    ("process_lc_idx", false, "(lower(process_name), ts DESC) WHERE process_name IS NOT NULL"),
    (
        "text_trgm_idx",
        true,
        "USING gin (message gin_trgm_ops, process_name gin_trgm_ops, file_path gin_trgm_ops, process_cmdline gin_trgm_ops)",
    ),
    // command lines of rows from before migration 0012, see `Filters::push`
    (
        "cmdline_trgm_idx",
        true,
        "USING gin ((data->'process'->>'cmdline') gin_trgm_ops) WHERE process_cmdline IS NULL AND process_name IS NOT NULL",
    ),
];

/// Build missing indexes a few minutes after the start and every hour.
pub async fn run(state: AppState) {
    let stop = state.tasks.stop_token();
    let mut pause = Duration::from_secs(180);
    loop {
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(pause) => {}
        }
        pause = Duration::from_secs(3600);
        if !state.settings.get_bool(K_SEARCH_INDEXES) {
            continue;
        }
        tokio::select! {
            // the server ends the build with the connection; what is left of
            // it is replaced next time
            _ = stop.cancelled() => return,
            r = build_missing(&state.db_work) => match r {
                Ok(0) => {}
                Ok(n) => tracing::info!(built = n, "event search indexes built"),
                Err(e) => tracing::warn!("event search indexes are not complete, next attempt in an hour: {e}"),
            }
        }
    }
}

/// Create the indexes that ended day partitions lack, newest day first.
pub async fn build_missing(db: &PgPool) -> Result<u32, sqlx::Error> {
    // a connection of its own: a build may take long and needs other limits
    let mut conn = db.acquire().await?.detach();
    let r = build_all(&mut conn).await;
    let _ = sqlx::Connection::close(conn).await;
    r
}

async fn build_all(conn: &mut PgConnection) -> Result<u32, sqlx::Error> {
    sqlx::query("SELECT set_config('statement_timeout', '0', false), set_config('lock_timeout', '10s', false)").execute(&mut *conn).await?;
    let trgm = has_trgm(conn).await?;
    let today = super::partition_name(chrono::Utc::now().date_naive());
    let ended: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'events'::regclass AND c.relname ~ '^events_[0-9]{8}$' AND c.relname < $1 ORDER BY c.relname DESC",
    )
    .bind(today)
    .fetch_all(&mut *conn)
    .await?;
    let mut built = 0;
    for part in ended {
        let before = built;
        for (suffix, needs_trgm, definition) in INDEXES {
            if needs_trgm && !trgm {
                continue;
            }
            let name = format!("{part}_{suffix}");
            let valid: Option<bool> = sqlx::query_scalar("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)")
                .bind(&name)
                .fetch_optional(&mut *conn)
                .await?;
            match valid {
                Some(true) => continue,
                // an interrupted build
                Some(false) => {
                    sqlx::query(sqlf!("DROP INDEX CONCURRENTLY IF EXISTS {name}")).execute(&mut *conn).await?;
                }
                None => {}
            }
            sqlx::query(sqlf!("CREATE INDEX CONCURRENTLY {name} ON {part} {definition}")).execute(&mut *conn).await?;
            built += 1;
        }
        if built > before {
            // statistics of the indexed expressions; an ended partition is not analyzed by itself any more
            sqlx::query(sqlf!("ANALYZE {part}")).execute(&mut *conn).await?;
        }
    }
    Ok(built)
}

/// Is `pg_trgm` there, or can it be created?
async fn has_trgm(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    let there: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm')").fetch_one(&mut *conn).await?;
    if there {
        return Ok(true);
    }
    match sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_trgm").execute(&mut *conn).await {
        Ok(_) => Ok(true),
        Err(e @ sqlx::Error::Database(_)) => {
            tracing::info!("text search in events works without an index: the PostgreSQL extension pg_trgm cannot be created ({e})");
            Ok(false)
        }
        Err(e) => Err(e),
    }
}
