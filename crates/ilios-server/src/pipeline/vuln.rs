//! Vulnerability advisories (OSV import) and matching against
//! `software_inventory`.
//!
//! * Import stores each advisory once (`id` = OSV id); `package` /
//!   `ecosystem` hold the first affected package, `affected` the complete
//!   OSV range list, so matching sees every affected package.
//! * Matching runs on import (all agents, against each agent's packages from
//!   its latest inventory report) and whenever an agent reports inventory
//!   (that agent, against the packages of the report). With a full report,
//!   open findings whose package/version is no longer affected become
//!   `fixed`; a finding that matches again after `fixed` is reopened.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::Severity;
use ilios_detect::vuln::AffectedPackage;
use ilios_detect::{Advisory, InstalledPackage};
use serde_json::Value;
use sqlx::{PgConnection, Row};
use tokio::sync::Notify;
use uuid::Uuid;

use super::Pipeline;
use crate::state::AppState;

/// Agents whose findings have to be re-evaluated. One at a time is matched
/// ([`matcher`]); a newer report of an agent replaces the one still waiting.
#[derive(Default)]
pub struct MatchQueue {
    /// `None` = use the inventory in the database.
    pending: Mutex<BTreeMap<Uuid, Option<Vec<InstalledPackage>>>>,
    wake: Notify,
}

impl MatchQueue {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Uuid, Option<Vec<InstalledPackage>>>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn request(&self, agent_id: Uuid, packages: Option<Vec<InstalledPackage>>) {
        self.lock().insert(agent_id, packages);
        self.wake.notify_one();
    }
}

/// Work off the [`MatchQueue`].
pub async fn matcher(state: AppState, svc: Arc<Pipeline>) {
    let stop = state.tasks.stop_token();
    loop {
        let next = svc.vuln.lock().pop_first();
        let Some((agent, packages)) = next else {
            tokio::select! {
                biased;
                _ = svc.vuln.wake.notified() => continue,
                _ = stop.cancelled() => return,
            }
        };
        let Err(e) = match_agent(&state, agent, packages.clone()).await else { continue };
        tracing::warn!(agent_id = %agent, "vulnerability matching failed: {e:#}");
        if e.downcast_ref::<sqlx::Error>().is_some_and(crate::db::is_transient) {
            // a report that arrived in the meantime is the better one
            svc.vuln.lock().entry(agent).or_insert(packages);
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }
}

/// Result of an OSV import.
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct ImportResult {
    pub imported: usize,
    pub findings_created: usize,
    pub errors: Vec<ImportError>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportError {
    pub index: usize,
    pub message: String,
}

/// Rebuild an [`Advisory`] from a `vulnerability_advisories` row.
pub fn advisory_from_row(r: &sqlx::postgres::PgRow) -> Result<Advisory, sqlx::Error> {
    let affected: Value = r.try_get("affected")?;
    let reference: String = r.try_get("reference")?;
    Ok(Advisory {
        id: r.try_get("id")?,
        aliases: Vec::new(),
        summary: r.try_get("summary")?,
        details: String::new(),
        published: r.try_get("published_at")?,
        modified: None,
        severity: Severity::from_i16(r.try_get("severity")?),
        cvss_score: None,
        severity_source: "stored".into(),
        references: if reference.is_empty() { Vec::new() } else { vec![reference] },
        affected: serde_json::from_value::<Vec<AffectedPackage>>(affected).unwrap_or_default(),
    })
}

/// Advisories that affect any of `names` (lowercase).
async fn advisories_for(conn: &mut PgConnection, names: &[String]) -> Result<Vec<Advisory>, sqlx::Error> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(
        "SELECT id, summary, published_at, severity, reference, affected FROM vulnerability_advisories v
         WHERE v.package_names && $1",
    )
    .bind(names)
    .fetch_all(&mut *conn)
    .await?;
    rows.iter().map(advisory_from_row).collect()
}

/// Upsert findings for one agent; returns `(created, keys matched)`.
async fn upsert_findings(
    conn: &mut PgConnection,
    agent_id: Uuid,
    findings: &[ilios_detect::Finding],
) -> Result<(usize, HashSet<(String, String)>), sqlx::Error> {
    let mut created = 0;
    let mut keys = HashSet::new();
    for f in findings {
        keys.insert((f.advisory_id.clone(), f.package.clone()));
        let inserted: bool = sqlx::query_scalar(
            "INSERT INTO vulnerability_findings (id, agent_id, advisory_id, package, installed_version)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (agent_id, advisory_id, package) DO UPDATE SET last_seen = now(),
                installed_version = EXCLUDED.installed_version,
                status = CASE WHEN vulnerability_findings.status = 'fixed' THEN 'open' ELSE vulnerability_findings.status END
             RETURNING (xmax = 0)",
        )
        .bind(Uuid::now_v7())
        .bind(agent_id)
        .bind(&f.advisory_id)
        .bind(&f.package)
        .bind(&f.installed_version)
        .fetch_one(&mut *conn)
        .await?;
        if inserted {
            created += 1;
        }
    }
    Ok((created, keys))
}

/// Packages of the agent's latest inventory report (rows seen within an hour
/// of the newest `last_seen`), restricted to `names` when given.
async fn current_packages(conn: &mut PgConnection, agent_id: Uuid, names: Option<&[String]>) -> Result<Vec<InstalledPackage>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT name, version, vendor, source, arch FROM software_inventory s
         WHERE agent_id = $1 AND ($2::text[] IS NULL OR lower(name) = ANY($2))
           AND last_seen >= (SELECT max(last_seen) FROM software_inventory WHERE agent_id = $1) - interval '1 hour'",
    )
    .bind(agent_id)
    .bind(names)
    .fetch_all(&mut *conn)
    .await?;
    let opt = |s: String| (!s.is_empty()).then_some(s);
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(InstalledPackage {
            name: r.try_get("name")?,
            version: r.try_get("version")?,
            ecosystem: None,
            source: opt(r.try_get("source")?),
            vendor: opt(r.try_get("vendor")?),
            arch: opt(r.try_get("arch")?),
        });
    }
    Ok(out)
}

/// Re-evaluate one agent. With `packages` (a complete inventory report) the
/// open findings that no longer match are marked `fixed`; without, the
/// agent's stored inventory is used. Returns the number of new findings.
pub async fn match_agent(state: &AppState, agent_id: Uuid, packages: Option<Vec<InstalledPackage>>) -> anyhow::Result<usize> {
    // one connection at a time: the pool may be as small as the number of matchers
    let mut conn = state.db_work.acquire().await?;
    let full_report = packages.is_some();
    let pkgs = match packages {
        Some(p) => p,
        None => current_packages(&mut conn, agent_id, None).await?,
    };
    let names: Vec<String> = pkgs.iter().map(|p| p.name.to_lowercase()).collect::<HashSet<_>>().into_iter().collect();
    let advisories = advisories_for(&mut conn, &names).await?;
    drop(conn);
    let findings = if advisories.is_empty() {
        Vec::new()
    } else {
        tokio::task::spawn_blocking(move || ilios_detect::match_packages(&pkgs, &advisories)).await?
    };
    let mut tx = state.db_work.begin().await?;
    let (created, keys) = upsert_findings(&mut tx, agent_id, &findings).await?;
    if full_report {
        let open = sqlx::query("SELECT id, advisory_id, package FROM vulnerability_findings WHERE agent_id = $1 AND status <> 'fixed'")
            .bind(agent_id)
            .fetch_all(&mut *tx)
            .await?;
        let mut fixed = Vec::new();
        for r in open {
            let k: (String, String) = (r.try_get("advisory_id")?, r.try_get("package")?);
            if !keys.contains(&k) {
                fixed.push(r.try_get::<Uuid, _>("id")?);
            }
        }
        if !fixed.is_empty() {
            sqlx::query("UPDATE vulnerability_findings SET status = 'fixed', last_seen = now() WHERE id = ANY($1)")
                .bind(&fixed)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    if created > 0 {
        tracing::info!(agent_id = %agent_id, created, "new vulnerability findings");
    }
    Ok(created)
}

fn first_package(a: &Advisory) -> (String, String) {
    a.affected.first().map(|p| (p.name.clone(), p.ecosystem.clone())).unwrap_or_default()
}

/// Every affected package name, lowercase (`package_names`).
fn package_names(a: &Advisory) -> Vec<String> {
    a.affected.iter().map(|p| p.name.to_lowercase()).collect::<std::collections::BTreeSet<_>>().into_iter().collect()
}

/// Store advisories (upsert by id) inside `conn`.
async fn store_advisories(conn: &mut PgConnection, list: &[Advisory]) -> Result<(), sqlx::Error> {
    for a in list {
        let (package, ecosystem) = first_package(a);
        let summary = if a.summary.is_empty() { a.details.chars().take(500).collect() } else { a.summary.clone() };
        sqlx::query(
            "INSERT INTO vulnerability_advisories (id, package, ecosystem, affected, fixed_version, severity, summary, reference, published_at,
                package_names)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (id) DO UPDATE SET package = EXCLUDED.package, ecosystem = EXCLUDED.ecosystem, affected = EXCLUDED.affected,
                fixed_version = EXCLUDED.fixed_version, severity = EXCLUDED.severity, summary = EXCLUDED.summary,
                reference = EXCLUDED.reference, published_at = EXCLUDED.published_at, package_names = EXCLUDED.package_names,
                imported_at = now()",
        )
        .bind(&a.id)
        .bind(&package)
        .bind(&ecosystem)
        .bind(serde_json::to_value(&a.affected).unwrap_or(Value::Array(vec![])))
        .bind(a.fixed_version(&package))
        .bind(a.severity.as_i16())
        .bind(summary)
        .bind(a.references.first().cloned().unwrap_or_default())
        .bind(a.published)
        .bind(package_names(a))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Parse an OSV document (object or array), store the valid advisories and
/// match them against every agent's current inventory. The caller's
/// transaction `tx` receives the advisory rows (audit can be appended to it);
/// matching runs after the caller commits via [`match_imported`].
pub async fn import(conn: &mut PgConnection, body: Value) -> Result<(Vec<Advisory>, Vec<ImportError>), sqlx::Error> {
    let items = match body {
        Value::Array(a) => a,
        other => vec![other],
    };
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    for (i, it) in items.into_iter().enumerate() {
        match ilios_detect::vuln::parse_osv_value(it) {
            Ok(a) => ok.push(a),
            Err(e) => errors.push(ImportError { index: i, message: e.to_string() }),
        }
    }
    // the last occurrence of an id wins
    let mut by_id: HashMap<String, Advisory> = HashMap::new();
    for a in ok {
        by_id.insert(a.id.clone(), a);
    }
    let list: Vec<Advisory> = by_id.into_values().collect();
    store_advisories(conn, &list).await?;
    Ok((list, errors))
}

/// Match freshly imported advisories against all agents. Returns the number
/// of findings created.
pub async fn match_imported(state: &AppState, advisories: Vec<Advisory>) -> anyhow::Result<usize> {
    if advisories.is_empty() || !super::module_enabled(state, "detect.vuln") {
        return Ok(0);
    }
    let names: Vec<String> =
        advisories.iter().flat_map(|a| a.affected.iter().map(|p| p.name.to_lowercase())).collect::<HashSet<_>>().into_iter().collect();
    let mut conn = state.db_work.acquire().await?;
    let agents: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT agent_id FROM software_inventory WHERE lower(name) = ANY($1)")
        .bind(&names)
        .fetch_all(&mut *conn)
        .await?;
    let advisories = Arc::new(advisories);
    let mut created = 0;
    for agent in agents {
        let pkgs = current_packages(&mut conn, agent, Some(&names)).await?;
        let adv = advisories.clone();
        let findings = tokio::task::spawn_blocking(move || ilios_detect::match_packages(&pkgs, &adv)).await?;
        let (n, _) = upsert_findings(&mut conn, agent, &findings).await?;
        created += n;
    }
    Ok(created)
}

/// Re-match every agent that reported an inventory (module `detect.vuln`
/// switched back on). Uses the stored inventory, so findings are created or
/// re-opened but nothing is marked fixed.
pub async fn match_all_agents(state: &AppState) -> anyhow::Result<usize> {
    let agents: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT agent_id FROM software_inventory").fetch_all(&state.db_work).await?;
    let mut created = 0;
    for agent in agents {
        created += match_agent(state, agent, None).await?;
    }
    Ok(created)
}

/// Finding status values.
pub const FINDING_STATUSES: [&str; 3] = ["open", "accepted", "fixed"];

/// Severity of a stored advisory as text (for API rows).
pub fn sev(v: i16) -> &'static str {
    Severity::from_i16(v).as_str()
}

/// Time helper for API rows.
pub fn ts(v: Option<DateTime<Utc>>) -> Value {
    v.map(|t| Value::String(t.to_rfc3339())).unwrap_or(Value::Null)
}
