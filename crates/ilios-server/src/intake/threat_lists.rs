//! Threat lists: a scheduled download becomes threat indicators.
//!
//! The entries of a list carry its `list_id`. A download replaces them in one
//! transaction: values that left the list are deleted, new ones added, the
//! rest is not touched (a single entry switched off stays off). An empty
//! answer never counts; one that lost more than half of the entries is held
//! back until a person agrees. Entries are matched until `valid_until`, which
//! every successful download moves on, so a dead list fades out.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_notify::{DownloadError, DownloadRequest, Url, download};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::Notify;
use uuid::Uuid;

use super::list_parse::{ListFormat, ListKind, OwnServer, Parsed, parse};
use crate::audit::{self, AuditEntry};
use crate::state::AppState;

/// Largest file of a list.
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Entries of all lists together (they are held in memory).
pub const MAX_TOTAL: i64 = 1_000_000;
const TIMEOUT: Duration = Duration::from_secs(300);
/// Pause between two looks for lists that are due.
const POLL: Duration = Duration::from_secs(30);
/// Lists shorter than this may shrink as they like.
const SHRINK_FROM: i64 = 10;
/// Place of the access key in the URL.
pub const SECRET_MARK: &str = "{secret}";

/// Wakes the scheduler.
#[derive(Default)]
struct Wake(Notify);

fn waker(state: &AppState) -> Arc<Wake> {
    state.ext.get_or_insert_with(Wake::default)
}

/// Look for lists that are due now (after a list was changed).
pub fn wake(state: &AppState) {
    waker(state).0.notify_one();
}

pub fn start(state: &AppState) {
    let st = state.clone();
    state.tasks.spawn("threat.lists", move || scheduler(st.clone()));
}

async fn scheduler(state: AppState) {
    let stop = state.tasks.stop_token();
    let wake = waker(&state);
    loop {
        match due(&state).await {
            Ok(Some(id)) => {
                let run = async {
                    if let Err(e) = sync(&state, id).await {
                        tracing::warn!(list_id = %id, "threat list not updated: {e:#}");
                        // the database: do not spin
                        tokio::time::sleep(POLL).await;
                    }
                };
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = run => continue,
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!("threat lists could not be read: {e}"),
        }
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = wake.0.notified() => {}
            _ = tokio::time::sleep(POLL) => {}
        }
    }
}

async fn due(state: &AppState) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM threat_lists WHERE enabled AND next_run_at <= now() ORDER BY next_run_at LIMIT 1")
        .fetch_optional(&state.db_work)
        .await
}

/// Where a list comes from and how it is read.
#[derive(Debug, Clone)]
pub struct Source {
    pub url: String,
    pub secret: Option<String>,
    pub kind: ListKind,
    pub format: ListFormat,
    pub max_entries: usize,
}

/// Check a list address; returns it with the secret filled in.
pub fn resolve_url(url: &str, secret: Option<&str>) -> Result<Url, String> {
    let full = match (url.contains(SECRET_MARK), secret) {
        (true, Some(s)) => url.replace(SECRET_MARK, s),
        (true, None) => return Err(format!("the address contains {SECRET_MARK}, but no secret is set")),
        (false, Some(_)) => return Err(format!("the address must contain {SECRET_MARK} at the place of the secret")),
        (false, None) => url.to_string(),
    };
    let u = ilios_notify::http::parse_service_url("url", &full).map_err(|e| e.to_string().replace(&full, url))?;
    // never as the name of the server that is asked
    let without = Url::parse(&url.replace(SECRET_MARK, "x")).map_err(|e| e.to_string())?;
    if u.host_str() != without.host_str() || u.port() != without.port() {
        return Err(format!("{SECRET_MARK} is allowed only after the server name"));
    }
    Ok(u)
}

/// Names and addresses of this server as far as it can know them.
pub async fn own_server(state: &AppState) -> OwnServer {
    let host_of = |s: &str| Url::parse(s).ok().and_then(|u| u.host_str().map(str::to_string));
    let mut names = state.config.server.hostnames.clone();
    names.extend(host_of(&state.config.server.public_grpc_url));
    names.extend(host_of(&state.settings.get_string("notifications.public_base_url")));
    let mut addrs: Vec<IpAddr> = Vec::new();
    for n in &names {
        let bare = n.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = bare.parse() {
            addrs.push(ip);
        } else if let Ok(Ok(found)) = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((bare, 443))).await {
            addrs.extend(found.map(|a| a.ip()));
        }
    }
    // the address used towards the Internet; connecting a UDP socket sends nothing
    for (bind, to) in [("0.0.0.0:0", "9.9.9.9:53"), ("[::]:0", "[2620:fe::fe]:53")] {
        if let (Ok(s), Ok(to)) = (std::net::UdpSocket::bind(bind), to.parse::<SocketAddr>())
            && s.connect(to).is_ok()
            && let Ok(a) = s.local_addr()
        {
            addrs.push(a.ip());
        }
    }
    OwnServer { names, addrs }
}

/// A downloaded and checked list.
pub struct Fetched {
    pub parsed: Parsed,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// Why a list was not taken.
#[derive(Debug, thiserror::Error)]
pub enum ListError {
    #[error("{0}")]
    Download(#[from] DownloadError),
    #[error("{0}")]
    Content(String),
}

/// Download and read a list. `None` = not modified. Stores nothing.
pub async fn fetch(
    state: &AppState,
    src: &Source,
    validators: (Option<String>, Option<String>),
    timeout: Duration,
) -> Result<Option<Fetched>, ListError> {
    let url = resolve_url(&src.url, src.secret.as_deref()).map_err(ListError::Content)?;
    let policy = super::address_policy(state);
    let (etag, last_modified) = validators;
    let Some(d) = download(&DownloadRequest { url, policy, etag, last_modified, max_bytes: MAX_BYTES, timeout }).await? else {
        return Ok(None);
    };
    let (etag, last_modified) = (d.etag.clone(), d.last_modified.clone());
    let body = d.bytes().await?;
    let own = own_server(state).await;
    let (kind, format, max) = (src.kind, src.format, src.max_entries);
    let parsed = tokio::task::spawn_blocking(move || parse(&body, kind, format, &own, max))
        .await
        .map_err(|_| ListError::Content("the list could not be read".into()))?;
    if parsed.too_many {
        return Err(ListError::Content(format!("the list has more than {max} entries")));
    }
    if parsed.entries.is_empty() {
        return Err(ListError::Content(format!("the answer contains no usable entry of the kind {}", kind.as_str())));
    }
    if parsed.invalid > parsed.entries.len() + parsed.excluded {
        return Err(ListError::Content(format!(
            "most lines are not of the kind {} ({} of {}); check the kind, the format and the column",
            kind.as_str(),
            parsed.invalid,
            parsed.invalid + parsed.entries.len() + parsed.excluded
        )));
    }
    Ok(Some(Fetched { parsed, etag, last_modified }))
}

/// The secret of a list, unsealed.
pub fn open_secret(state: &AppState, id: Uuid, sealed: Option<Vec<u8>>) -> anyhow::Result<Option<String>> {
    let Some(sealed) = sealed else { return Ok(None) };
    Ok(Some(state.secrets.open_string("threat_lists", "secret_enc", &id.to_string(), &sealed)?.to_string()))
}

/// Read a row's download settings.
pub fn source_from_row(state: &AppState, r: &sqlx::postgres::PgRow) -> anyhow::Result<Source> {
    let kind: String = r.try_get("kind")?;
    let format: String = r.try_get("format")?;
    Ok(Source {
        url: r.try_get("url")?,
        secret: open_secret(state, r.try_get("id")?, r.try_get("secret_enc")?)?,
        kind: ListKind::parse(&kind).ok_or_else(|| anyhow::anyhow!("unknown kind {kind}"))?,
        format: match format.as_str() {
            "csv" => ListFormat::Csv { column: r.try_get::<Option<i32>, _>("csv_column")?.unwrap_or(1).max(1) as usize },
            _ => ListFormat::Text,
        },
        max_entries: r.try_get::<i32, _>("max_entries")?.max(1) as usize,
    })
}

/// How a run ended.
enum Outcome {
    /// Stored (or not modified); `Value` = counts.
    Stored(bool, Value),
    Held(String),
    Failed(String),
    /// Somebody changed the list meanwhile.
    Superseded,
}

/// Download one list and store it. `Err` only for database errors.
pub async fn sync(state: &AppState, id: Uuid) -> anyhow::Result<()> {
    let Some(row) = sqlx::query(
        "UPDATE threat_lists SET last_attempt_at = now() WHERE id = $1
         RETURNING id, name, url, secret_enc, kind, format, csv_column, max_entries, etag, last_modified, revision, interval_hours, failures",
    )
    .bind(id)
    .fetch_optional(&state.db_work)
    .await?
    else {
        return Ok(());
    };
    let name: String = row.try_get("name")?;
    let revision: i32 = row.try_get("revision")?;
    let failures: i32 = row.try_get("failures")?;
    let interval = Duration::from_secs(row.try_get::<i32, _>("interval_hours")?.max(1) as u64 * 3600);
    let outcome = match source_from_row(state, &row) {
        Err(e) => Outcome::Failed(format!("the settings of the list cannot be read: {e:#}")),
        Ok(src) => match fetch(state, &src, (row.try_get("etag")?, row.try_get("last_modified")?), TIMEOUT).await {
            Err(e) => Outcome::Failed(e.to_string()),
            Ok(f) => store(state, id, revision, f).await?,
        },
    };
    let (result, error, failures) = match &outcome {
        Outcome::Superseded => return Ok(()),
        Outcome::Stored(changed, counts) => {
            tracing::info!(list = %name, changed, %counts, "threat list updated");
            crate::pipeline::rule_store::reload_threat_intel(state).await?;
            return Ok(());
        }
        Outcome::Held(m) => ("held", m, failures),
        Outcome::Failed(m) => ("failed", m, failures.saturating_add(1)),
    };
    tracing::warn!(list = %name, "threat list not updated: {error}");
    let next = if result == "held" { Utc::now() + interval } else { super::retry_at(failures, interval) };
    sqlx::query(
        "UPDATE threat_lists SET last_result = $3, last_error = $4, failures = $5, next_run_at = $6 WHERE id = $1 AND revision = $2",
    )
    .bind(id)
    .bind(revision)
    .bind(result)
    .bind(error.chars().take(1000).collect::<String>())
    .bind(failures)
    .bind(next)
    .execute(&state.db_work)
    .await?;
    Ok(())
}

async fn store(state: &AppState, id: Uuid, revision: i32, fetched: Option<Fetched>) -> anyhow::Result<Outcome> {
    let mut tx = state.db_work.begin().await?;
    let Some(row) = sqlx::query(
        "SELECT name, source, severity, description, accept_shrink FROM threat_lists WHERE id = $1 AND revision = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(revision)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(Outcome::Superseded);
    };
    const DONE: &str = "UPDATE threat_lists SET last_success_at = now(), last_error = '', failures = 0, accept_shrink = false,
        valid_until = now() + make_interval(days => keep_days), next_run_at = now() + make_interval(hours => interval_hours)";
    let Some(f) = fetched else {
        sqlx::query(sqlf!("{DONE}, last_result = 'unchanged' WHERE id = $1")).bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Outcome::Stored(false, json!({})));
    };
    let new = f.parsed.entries.len() as i64;
    let counts = sqlx::query("SELECT count(*) FILTER (WHERE list_id = $1) AS own, count(*) FILTER (WHERE list_id <> $1) AS others FROM threat_indicators WHERE list_id IS NOT NULL")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    let (before, others): (i64, i64) = (counts.try_get("own")?, counts.try_get("others")?);
    if others + new > MAX_TOTAL {
        return Ok(Outcome::Failed(format!("all threat lists together would have more than {MAX_TOTAL} entries")));
    }
    if before >= SHRINK_FROM && new * 2 < before && !row.try_get::<bool, _>("accept_shrink")? {
        return Ok(Outcome::Held(format!(
            "the list shrank from {before} to {new} entries; the previous entries are kept until you accept the shorter list"
        )));
    }

    sqlx::query("CREATE TEMP TABLE new_entries (kind text NOT NULL, value text NOT NULL) ON COMMIT DROP").execute(&mut *tx).await?;
    let entries: Vec<(&'static str, String)> = f.parsed.entries.into_iter().collect();
    for chunk in entries.chunks(10_000) {
        let (kinds, values): (Vec<&str>, Vec<&str>) = chunk.iter().map(|(k, v)| (*k, v.as_str())).unzip();
        sqlx::query("INSERT INTO new_entries SELECT * FROM unnest($1::text[], $2::text[])")
            .bind(&kinds)
            .bind(&values)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("ANALYZE new_entries").execute(&mut *tx).await?;
    let removed = sqlx::query(
        "DELETE FROM threat_indicators t WHERE list_id = $1
         AND NOT EXISTS (SELECT 1 FROM new_entries n WHERE n.kind = t.kind AND n.value = t.value)",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // a value somebody entered by hand under the same source joins the list
    let added = sqlx::query(
        "INSERT INTO threat_indicators (id, kind, value, severity, source, description, list_id)
         SELECT gen_random_uuid(), n.kind, n.value, $2, $3, $4, $1 FROM new_entries n
         WHERE NOT EXISTS (SELECT 1 FROM threat_indicators t WHERE t.kind = n.kind AND t.value = n.value AND t.source = $3 AND t.list_id = $1)
         ON CONFLICT (kind, value, source) DO UPDATE SET list_id = EXCLUDED.list_id",
    )
    .bind(id)
    .bind(row.try_get::<i16, _>("severity")?)
    .bind(row.try_get::<String, _>("source")?)
    .bind(row.try_get::<String, _>("description")?)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let changed = added + removed > 0;
    let counts = json!({ "added": added, "removed": removed, "invalid": f.parsed.invalid, "excluded": f.parsed.excluded });
    sqlx::query(sqlf!(
        "{DONE}, last_result = CASE WHEN $2 THEN 'ok' ELSE 'unchanged' END, last_changed_at = CASE WHEN $2 THEN now() ELSE last_changed_at END,
            entries = $3, last_counts = $4, etag = $5, last_modified = $6 WHERE id = $1"
    ))
    .bind(id)
    .bind(changed)
    .bind(new as i32)
    .bind(&counts)
    .bind(&f.etag)
    .bind(&f.last_modified)
    .execute(&mut *tx)
    .await?;
    if changed {
        let details = json!({ "name": row.try_get::<String, _>("name")?, "entries": new, "added": added, "removed": removed });
        audit::append(&mut tx, &AuditEntry::new("threat_list.sync").target("threat_list", id).details(details)).await?;
    }
    tx.commit().await?;
    Ok(Outcome::Stored(changed, counts))
}

/// State of a scheduled download for `system_status`: `None` = fine.
pub fn trouble(name: &str, result: &str, error: &str, failures: i32, valid_until: Option<DateTime<Utc>>) -> Option<String> {
    if result == "held" {
        return Some(format!("{name}: {error}"));
    }
    // a single failure is a hiccup of the other side
    let expired = valid_until.is_some_and(|t| t <= Utc::now());
    (failures >= 3 || (failures > 0 && (expired || valid_until.is_none()))).then(|| format!("{name}: {error}"))
}

/// A well-known list an administrator may add. Nothing is enabled or
/// contacted by itself.
pub struct Suggestion {
    pub name: &'static str,
    pub url: &'static str,
    pub kind: &'static str,
    pub format: &'static str,
    pub csv_column: Option<i32>,
    pub interval_hours: i32,
    pub needs_secret: bool,
    pub license: &'static str,
    pub terms_url: &'static str,
    pub note: &'static str,
}

pub const SUGGESTIONS: [Suggestion; 5] = [
    Suggestion {
        name: "Spamhaus DROP",
        url: "https://www.spamhaus.org/drop/drop.txt",
        kind: "ip",
        format: "text",
        csv_column: None,
        interval_hours: 24,
        needs_secret: false,
        license: "Free for any use; the Spamhaus Project must be credited and its copyright text kept with the data.",
        terms_url: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        note: "Networks controlled by criminals; few false alarms. Fetch it at most once a day. Spamhaus intends to end the text format some day.",
    },
    Suggestion {
        name: "IPsum (level 3)",
        url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
        kind: "ip",
        format: "text",
        csv_column: None,
        interval_hours: 24,
        needs_secret: false,
        license: "The Unlicense (public domain).",
        terms_url: "https://github.com/stamparm/ipsum",
        note: "Addresses that appear on at least three public block lists; updated daily.",
    },
    Suggestion {
        name: "blocklist.de",
        url: "https://lists.blocklist.de/lists/all.txt",
        kind: "ip",
        format: "text",
        csv_column: None,
        interval_hours: 24,
        needs_secret: false,
        license: "No licence is named; the publisher offers the lists as they are, at your own risk.",
        terms_url: "https://www.blocklist.de/en/export.html",
        note: "Addresses that attacked other people's servers in the last 48 hours; many are hijacked private connections.",
    },
    Suggestion {
        name: "HaGeZi Threat Intelligence Feeds (mini)",
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt",
        kind: "domain",
        format: "text",
        csv_column: None,
        interval_hours: 24,
        needs_secret: false,
        license: "GNU General Public License v3.0; the sources it is made from have terms of their own.",
        terms_url: "https://github.com/hagezi/dns-blocklists",
        note: "Domains of malware, phishing and scams (more than 100000 entries). Expect some false alarms.",
    },
    Suggestion {
        name: "MalwareBazaar (recent)",
        url: "https://mb-api.abuse.ch/v2/files/exports/{secret}/recent.csv",
        kind: "sha256",
        format: "csv",
        csv_column: Some(2),
        interval_hours: 24,
        needs_secret: true,
        license: "Terms of use of abuse.ch: free within its fair use principles, commercial use may need a subscription.",
        terms_url: "https://abuse.ch/terms-of-use/",
        note: "Hashes of malware seen in the last 48 hours. Needs a free key from https://auth.abuse.ch as the secret.",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_secrets() {
        assert!(resolve_url("https://example.net/list.txt", None).is_ok());
        assert_eq!(resolve_url("https://example.net/{secret}/a.csv", Some("k3y")).unwrap().as_str(), "https://example.net/k3y/a.csv");
        for (url, secret) in [
            ("https://example.net/{secret}", None),
            ("https://example.net/list", Some("k3y")),
            ("https://{secret}.example.net/list", Some("k3y")),
            ("https://{secret}/list", Some("evil.example")),
            ("ftp://example.net/list", None),
            ("https://user:pw@example.net/list", None),
        ] {
            let e = resolve_url(url, secret).unwrap_err();
            assert!(!e.contains("k3y"), "{e}");
        }
    }

    #[test]
    fn suggestions_are_valid() {
        for s in &SUGGESTIONS {
            resolve_url(s.url, s.needs_secret.then_some("key")).unwrap();
            assert!(ListKind::parse(s.kind).is_some() && (s.format == "csv") == s.csv_column.is_some(), "{}", s.name);
            assert!(!s.license.is_empty() && s.terms_url.starts_with("https://"));
        }
    }

    #[test]
    fn single_failures_are_not_reported() {
        let later = Some(Utc::now() + chrono::Duration::days(1));
        assert_eq!(trouble("L", "ok", "", 0, later), None);
        assert_eq!(trouble("L", "failed", "x", 1, later), None);
        assert_eq!(trouble("L", "failed", "x", 3, later), Some("L: x".into()));
        assert!(trouble("L", "failed", "x", 1, None).is_some(), "never worked");
        assert!(trouble("L", "held", "x", 0, later).is_some());
    }
}
