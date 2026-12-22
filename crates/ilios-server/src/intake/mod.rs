//! Data that ILIOS fetches or receives from elsewhere, all of it off until
//! an administrator sets it up: threat lists ([`threat_lists`]), OSV
//! advisories ([`osv_sync`]) and the syslog messages of devices ([`syslog`]).

pub mod list_parse;
pub mod osv_sync;
pub mod syslog;
pub mod threat_lists;
mod zip;

use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_notify::AddressPolicy;
use serde_json::json;
use sqlx::Row;

use crate::grpc::SharedTls;
use crate::state::AppState;
use crate::system_status::{self, Component, Level};

/// Start the background work of this module. `tls`: the certificate of the
/// server.
pub fn start(state: &AppState, tls: SharedTls) {
    threat_lists::start(state);
    osv_sync::start(state);
    syslog::start(state, tls);
}

/// Which addresses downloads may contact: the rule for notification channels.
pub fn address_policy(state: &AppState) -> AddressPolicy {
    AddressPolicy { allow_private_addresses: state.settings.get_bool(crate::notify_service::K_ALLOW_PRIVATE) }
}

/// When to try again after `failures` failed downloads in a row: soon at
/// first, then as rarely as the regular interval.
pub fn retry_at(failures: i32, interval: Duration) -> DateTime<Utc> {
    let wait = Duration::from_secs(15 * 60).saturating_mul(1u32 << failures.clamp(1, 10).unsigned_abs().saturating_sub(1)).min(interval);
    Utc::now() + chrono::Duration::from_std(wait).unwrap_or(chrono::Duration::hours(24))
}

/// What this module adds to the system status. A function nobody uses is not
/// listed.
pub async fn components(state: &AppState) -> Vec<Component> {
    let mut out = Vec::new();
    match downloads(state).await {
        Ok(c) => out.extend(c),
        Err(e) => out.push(system_status::unknown(DOWNLOADS.0, DOWNLOADS.1, &e)),
    }
    out.extend(syslog::component(state));
    out
}

const DOWNLOADS: (&str, &str) = ("downloads", "Downloads");

async fn downloads(state: &AppState) -> Result<Option<Component>, sqlx::Error> {
    let rows = sqlx::query("SELECT name, last_result, last_error, failures, valid_until FROM threat_lists WHERE enabled ORDER BY name")
        .fetch_all(&state.db_work)
        .await?;
    let osv = sqlx::query("SELECT ecosystem, last_result, last_error, failures, last_success_at FROM osv_ecosystems WHERE (SELECT enabled FROM osv_sync) ORDER BY ecosystem")
        .fetch_all(&state.db_work)
        .await?;
    if rows.is_empty() && osv.is_empty() {
        return Ok(None);
    }
    let mut troubles = Vec::new();
    for r in &rows {
        let (name, result, error): (String, String, String) = (r.try_get("name")?, r.try_get("last_result")?, r.try_get("last_error")?);
        troubles.extend(threat_lists::trouble(&name, &result, &error, r.try_get("failures")?, r.try_get("valid_until")?));
    }
    for r in &osv {
        let (name, result, error): (String, String, String) =
            (r.try_get("ecosystem")?, r.try_get("last_result")?, r.try_get("last_error")?);
        let good_until = r.try_get::<Option<DateTime<Utc>>, _>("last_success_at")?.map(|t| t + chrono::Duration::days(14));
        troubles.extend(threat_lists::trouble(&format!("OSV {name}"), &result, &error, r.try_get("failures")?, good_until));
    }
    let (level, detail) = if troubles.is_empty() {
        (Level::Ok, "The scheduled downloads work.".to_string())
    } else {
        let more = troubles.len().saturating_sub(3);
        let mut text = troubles.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
        if more > 0 {
            text.push_str(&format!("; and {more} more"));
        }
        (Level::Warning, format!("Not up to date: {text}."))
    };
    let data = json!({ "threat_lists": rows.len(), "osv_ecosystems": osv.len(), "not_ok": troubles.len() });
    Ok(Some(Component { id: DOWNLOADS.0, name: DOWNLOADS.1, state: level, detail, data }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_back_off_to_the_interval() {
        let minutes = |f: i32, hours: u64| ((retry_at(f, Duration::from_secs(hours * 3600)) - Utc::now()).num_seconds() + 59) / 60;
        assert_eq!((minutes(1, 24), minutes(2, 24), minutes(4, 24)), (15, 30, 120));
        assert_eq!((minutes(4, 1), minutes(1000, 168)), (60, 7680));
    }
}
