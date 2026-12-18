//! Vulnerability matching: OSV advisories against installed packages.
//!
//! * [`parse_osv`] / [`parse_osv_many`] read OSV-format JSON
//!   (<https://ossf.github.io/osv-schema/>) into normalized [`Advisory`]
//!   values (the `affected` member serializes back in OSV range form, so it
//!   can be stored as `vulnerability_advisories.affected`).
//! * Severity: computed CVSS v3.x / v2 base score when a vector is present,
//!   else a numeric score, else `database_specific.severity`
//!   (`LOW`/`MODERATE`/`HIGH`/`CRITICAL`), else medium. CVSS v4 vectors are
//!   not scored (documented limitation); they fall through to the next source.
//! * Version ordering per ecosystem: [`VersionScheme`].
//! * [`match_packages`] evaluates `SEMVER`/`ECOSYSTEM` ranges (introduced /
//!   fixed / last_affected / limit events) and explicit `versions` lists.
//!   `GIT` ranges cannot be evaluated against installed package versions and
//!   are ignored.

mod cvss;
mod version;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ilios_core::{Event, Severity};
use serde::{Deserialize, Serialize};

pub use cvss::{cvss2_base_score, cvss3_base_score, severity_from_score};
pub use version::{VersionScheme, compare_debian, compare_generic, compare_rpm};

/// Errors while reading advisories.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VulnError {
    #[error("invalid OSV JSON: {0}")]
    Json(String),
    #[error("invalid advisory: {0}")]
    Invalid(String),
    #[error("input too large ({0} bytes)")]
    TooLarge(usize),
}

/// One range event (serializes as in OSV: `{"introduced": "1.0"}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeEvent {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

impl RangeEvent {
    fn version(&self) -> &str {
        match self {
            RangeEvent::Introduced(v) | RangeEvent::Fixed(v) | RangeEvent::LastAffected(v) | RangeEvent::Limit(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RangeKind {
    Semver,
    Ecosystem,
    Git,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedRange {
    #[serde(rename = "type")]
    pub kind: RangeKind,
    pub events: Vec<RangeEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedPackage {
    pub ecosystem: String,
    pub name: String,
    #[serde(default)]
    pub ranges: Vec<AffectedRange>,
    /// Explicitly enumerated affected versions.
    #[serde(default)]
    pub versions: Vec<String>,
}

/// A normalized advisory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub details: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Utc>>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f32>,
    /// `cvss_v3`, `cvss_v2`, `score`, `database_specific` or `default`.
    pub severity_source: String,
    #[serde(default)]
    pub references: Vec<String>,
    pub affected: Vec<AffectedPackage>,
}

impl Advisory {
    /// Lowest `fixed` version across ranges of the given package (for the
    /// `fixed_version` column).
    pub fn fixed_version(&self, package: &str) -> Option<String> {
        let mut best: Option<(VersionScheme, String)> = None;
        for a in self.affected.iter().filter(|a| a.name.eq_ignore_ascii_case(package)) {
            let scheme = VersionScheme::for_ecosystem(&a.ecosystem);
            for r in a.ranges.iter().filter(|r| r.kind != RangeKind::Git) {
                for e in &r.events {
                    if let RangeEvent::Fixed(v) = e {
                        let better = best.as_ref().is_none_or(|(s, b)| s.compare(v, b) == Ordering::Less);
                        if better {
                            best = Some((scheme, v.clone()));
                        }
                    }
                }
            }
        }
        best.map(|(_, v)| v)
    }
}

// --- OSV wire format ---------------------------------------------------------

#[derive(Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct OsvPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct OsvRange {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct OsvAffected {
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct OsvReference {
    #[serde(default)]
    url: String,
}

#[derive(Deserialize)]
struct OsvDoc {
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    references: Vec<OsvReference>,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
}

const MAX_INPUT: usize = 64 * 1024 * 1024;

/// Parse one OSV advisory.
pub fn parse_osv(json: &str) -> Result<Advisory, VulnError> {
    if json.len() > MAX_INPUT {
        return Err(VulnError::TooLarge(json.len()));
    }
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| VulnError::Json(e.to_string()))?;
    parse_osv_value(v)
}

/// Parse a JSON array of OSV advisories (or a single object). Invalid
/// entries are returned as errors with their index; valid ones are kept.
pub fn parse_osv_many(json: &str) -> (Vec<Advisory>, Vec<(usize, VulnError)>) {
    if json.len() > MAX_INPUT {
        return (Vec::new(), vec![(0, VulnError::TooLarge(json.len()))]);
    }
    let v: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => return (Vec::new(), vec![(0, VulnError::Json(e.to_string()))]),
    };
    let items = match v {
        serde_json::Value::Array(a) => a,
        other => vec![other],
    };
    let mut ok = Vec::new();
    let mut errs = Vec::new();
    for (i, it) in items.into_iter().enumerate() {
        match parse_osv_value(it) {
            Ok(a) => ok.push(a),
            Err(e) => errs.push((i, e)),
        }
    }
    (ok, errs)
}

fn parse_time(s: &Option<String>) -> Option<DateTime<Utc>> {
    s.as_deref().and_then(|t| DateTime::parse_from_rfc3339(t).ok()).map(|t| t.with_timezone(&Utc))
}

fn db_severity(v: &Option<serde_json::Value>) -> Option<Severity> {
    let s = v.as_ref()?.get("severity")?.as_str()?;
    s.parse::<Severity>().ok()
}

fn score_of(list: &[OsvSeverity]) -> Option<(f32, &'static str)> {
    let mut best: Option<(f32, &'static str)> = None;
    for s in list {
        let r = match s.kind.as_str() {
            "CVSS_V3" => cvss3_base_score(&s.score).map(|x| (x, "cvss_v3")),
            "CVSS_V2" => cvss2_base_score(&s.score).map(|x| (x, "cvss_v2")),
            _ => None,
        }
        .or_else(|| s.score.trim().parse::<f32>().ok().filter(|x| (0.0..=10.0).contains(x)).map(|x| (x, "score")));
        // Prefer v3 over v2 over plain scores.
        let rank = |src: &str| match src {
            "cvss_v3" => 3,
            "cvss_v2" => 2,
            _ => 1,
        };
        if let Some(r) = r
            && best.is_none_or(|b| rank(r.1) > rank(b.1))
        {
            best = Some(r);
        }
    }
    best
}

/// Parse one OSV advisory from a JSON value.
pub fn parse_osv_value(v: serde_json::Value) -> Result<Advisory, VulnError> {
    let doc: OsvDoc = serde_json::from_value(v).map_err(|e| VulnError::Json(e.to_string()))?;
    if doc.id.trim().is_empty() || doc.id.len() > 200 {
        return Err(VulnError::Invalid("missing or invalid id".into()));
    }
    let mut affected = Vec::new();
    let mut aff_scores = Vec::new();
    let mut aff_db = None;
    for a in &doc.affected {
        let Some(p) = &a.package else { continue };
        if p.name.trim().is_empty() {
            continue;
        }
        let mut ranges = Vec::new();
        for r in &a.ranges {
            let kind = match r.kind.as_str() {
                "SEMVER" => RangeKind::Semver,
                "ECOSYSTEM" => RangeKind::Ecosystem,
                "GIT" => RangeKind::Git,
                other => return Err(VulnError::Invalid(format!("unknown range type {other:?}"))),
            };
            let mut events = Vec::new();
            for e in &r.events {
                for (k, val) in e {
                    let ev = match k.as_str() {
                        "introduced" => RangeEvent::Introduced(val.clone()),
                        "fixed" => RangeEvent::Fixed(val.clone()),
                        "last_affected" => RangeEvent::LastAffected(val.clone()),
                        "limit" => RangeEvent::Limit(val.clone()),
                        other => return Err(VulnError::Invalid(format!("unknown range event {other:?}"))),
                    };
                    events.push(ev);
                }
            }
            ranges.push(AffectedRange { kind, events });
        }
        if let Some(s) = score_of(&a.severity) {
            aff_scores.push(s);
        }
        if aff_db.is_none() {
            aff_db = db_severity(&a.database_specific);
        }
        affected.push(AffectedPackage { ecosystem: p.ecosystem.clone(), name: p.name.clone(), ranges, versions: a.versions.clone() });
    }
    if affected.is_empty() {
        return Err(VulnError::Invalid(format!("{}: no affected packages", doc.id)));
    }
    let top = score_of(&doc.severity).or_else(|| aff_scores.iter().copied().max_by(|a, b| a.0.total_cmp(&b.0)));
    let (severity, cvss_score, source) = match top {
        Some((s, src)) => (severity_from_score(s), Some(s), src.to_string()),
        None => match db_severity(&doc.database_specific).or(aff_db) {
            Some(s) => (s, None, "database_specific".to_string()),
            None => (Severity::Medium, None, "default".to_string()),
        },
    };
    Ok(Advisory {
        id: doc.id.clone(),
        aliases: doc.aliases.clone(),
        summary: doc.summary.clone(),
        details: doc.details.clone(),
        published: parse_time(&doc.published),
        modified: parse_time(&doc.modified),
        severity,
        cvss_score,
        severity_source: source,
        references: doc.references.iter().map(|r| r.url.clone()).filter(|u| !u.is_empty()).collect(),
        affected,
    })
}

// --- Matching ----------------------------------------------------------------

/// One installed package (as found in `fields.packages` of
/// `inventory/software_inventory` events).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    /// OSV ecosystem (`Debian:12`, `Red Hat`, `PyPI` ...) when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Package source as reported by the inventory collector (`dpkg`, `rpm`,
    /// `registry`, `msi`, `pip` ...); used to infer the ecosystem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

impl InstalledPackage {
    /// Read `fields.packages` of an inventory event. Malformed entries are skipped.
    pub fn from_event(ev: &Event) -> Vec<InstalledPackage> {
        let Some(serde_json::Value::Array(items)) = ev.fields.get("packages") else { return Vec::new() };
        items
            .iter()
            .filter_map(|v| serde_json::from_value::<InstalledPackage>(v.clone()).ok())
            .filter(|p| !p.name.is_empty() && !p.version.is_empty())
            .collect()
    }

    /// Ecosystem family used for matching (lowercase base name).
    fn family(&self) -> Option<String> {
        if let Some(e) = &self.ecosystem {
            return Some(family_of(e));
        }
        let s = self.source.as_deref()?.to_ascii_lowercase();
        Some(
            match s.as_str() {
                "dpkg" | "apt" | "deb" | "debian" => "debian",
                "ubuntu" => "ubuntu",
                "rpm" | "yum" | "dnf" | "zypper" => "rpm",
                "pip" | "pypi" | "python" => "pypi",
                "npm" | "node" => "npm",
                "gem" | "rubygems" => "rubygems",
                "cargo" | "crates.io" => "crates.io",
                "go" | "golang" => "go",
                "maven" => "maven",
                "nuget" => "nuget",
                "apk" | "alpine" => "alpine",
                "registry" | "msi" | "windows" | "winget" | "appx" => "windows",
                _ => return None,
            }
            .to_string(),
        )
    }
}

fn family_of(ecosystem: &str) -> String {
    let base = ecosystem.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
    match VersionScheme::for_ecosystem(&base) {
        VersionScheme::Rpm => "rpm".into(),
        _ => base,
    }
}

/// A package affected by an advisory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub advisory_id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub package: String,
    pub installed_version: String,
    /// Ecosystem of the advisory entry that matched.
    pub ecosystem: String,
    /// Lowest fixed version above the installed one, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f32>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub reference: String,
    /// `exact` when the package ecosystem was known and matched, `assumed`
    /// when the package had no ecosystem/source and matched by name only.
    pub ecosystem_match: String,
}

/// Whether `version` is affected by one range; returns the fixed version
/// above it when affected.
fn eval_range(scheme: VersionScheme, version: &str, events: &[RangeEvent]) -> (bool, Option<String>) {
    let mut evs: Vec<&RangeEvent> = events.iter().collect();
    evs.sort_by(|a, b| {
        let zero = |e: &RangeEvent| matches!(e, RangeEvent::Introduced(v) if v == "0");
        match (zero(a), zero(b)) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => scheme.compare(a.version(), b.version()),
        }
    });
    let mut affected = false;
    let mut fixed = None;
    for e in evs {
        match e {
            RangeEvent::Introduced(x) => {
                if x == "0" || scheme.compare(version, x) != Ordering::Less {
                    affected = true;
                }
            }
            RangeEvent::Fixed(x) => {
                if scheme.compare(version, x) != Ordering::Less {
                    affected = false;
                } else if affected && fixed.is_none() {
                    fixed = Some(x.clone());
                }
            }
            RangeEvent::LastAffected(x) => {
                if scheme.compare(version, x) == Ordering::Greater {
                    affected = false;
                }
            }
            RangeEvent::Limit(x) => {
                if scheme.compare(version, x) != Ordering::Less {
                    affected = false;
                }
            }
        }
    }
    (affected, if affected { fixed } else { None })
}

/// Match installed packages against advisories. Output is sorted by package
/// name, version and advisory id; at most one finding per (package, advisory).
pub fn match_packages(packages: &[InstalledPackage], advisories: &[Advisory]) -> Vec<Finding> {
    // Index advisories by lowercase package name.
    let mut by_name: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    for (ai, adv) in advisories.iter().enumerate() {
        for (pi, p) in adv.affected.iter().enumerate() {
            by_name.entry(p.name.to_lowercase()).or_default().push((ai, pi));
        }
    }
    let mut out: BTreeMap<(String, String, String), Finding> = BTreeMap::new();
    for pkg in packages {
        let Some(cands) = by_name.get(&pkg.name.to_lowercase()) else { continue };
        let fam = pkg.family();
        let pkg_release = pkg.ecosystem.as_deref().and_then(|e| e.split_once(':')).map(|(_, r)| r.to_ascii_lowercase());
        for &(ai, pi) in cands {
            let adv = &advisories[ai];
            let ap = &adv.affected[pi];
            if let Some(f) = &fam {
                if *f != family_of(&ap.ecosystem) {
                    continue;
                }
                let adv_release = ap.ecosystem.split_once(':').map(|(_, r)| r.to_ascii_lowercase());
                if let (Some(p), Some(a)) = (&pkg_release, &adv_release)
                    && p != a
                {
                    continue;
                }
            }
            let scheme = VersionScheme::for_ecosystem(&ap.ecosystem);
            let mut hit = ap.versions.iter().any(|v| scheme.compare(v, &pkg.version) == Ordering::Equal);
            let mut fixed = None;
            for r in ap.ranges.iter().filter(|r| r.kind != RangeKind::Git) {
                let r_scheme = if r.kind == RangeKind::Semver { VersionScheme::Generic } else { scheme };
                let (a, f) = eval_range(r_scheme, &pkg.version, &r.events);
                if a {
                    hit = true;
                    if fixed.is_none() {
                        fixed = f;
                    }
                }
            }
            if !hit {
                continue;
            }
            let key = (pkg.name.to_lowercase(), pkg.version.clone(), adv.id.clone());
            out.entry(key).or_insert_with(|| Finding {
                advisory_id: adv.id.clone(),
                aliases: adv.aliases.clone(),
                package: pkg.name.clone(),
                installed_version: pkg.version.clone(),
                ecosystem: ap.ecosystem.clone(),
                fixed_version: fixed,
                severity: adv.severity,
                cvss_score: adv.cvss_score,
                summary: adv.summary.clone(),
                reference: adv.references.first().cloned().unwrap_or_default(),
                ecosystem_match: if fam.is_some() { "exact".into() } else { "assumed".into() },
            });
        }
    }
    out.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OSV: &str = r#"{
      "id": "DSA-0000-1",
      "aliases": ["CVE-2099-0001"],
      "summary": "openssl: remote crash",
      "published": "2026-01-01T00:00:00Z",
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
      "affected": [
        {"package": {"ecosystem": "Debian:12", "name": "openssl"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}]},
        {"package": {"ecosystem": "npm", "name": "left-pad"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"},
                                                  {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]}],
         "versions": ["0.9.0"]},
        {"package": {"ecosystem": "AlmaLinux:9", "name": "kernel"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.14.0-362.8.1.el9_3"}]}]},
        {"package": {"ecosystem": "GIT", "name": "repo"},
         "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]}
      ],
      "references": [{"type": "ADVISORY", "url": "https://example.invalid/DSA-0000-1"}]
    }"#;

    fn pkg(name: &str, version: &str, eco: Option<&str>, source: Option<&str>) -> InstalledPackage {
        InstalledPackage {
            name: name.into(),
            version: version.into(),
            ecosystem: eco.map(Into::into),
            source: source.map(Into::into),
            vendor: None,
            arch: None,
        }
    }

    #[test]
    fn parse_and_severity() {
        let a = parse_osv(OSV).unwrap();
        assert_eq!(a.id, "DSA-0000-1");
        assert_eq!(a.cvss_score, Some(7.5));
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.severity_source, "cvss_v3");
        assert_eq!(a.affected.len(), 4);
        assert_eq!(a.fixed_version("openssl").as_deref(), Some("3.0.11-1~deb12u2"));
        // `affected` round-trips in OSV form.
        let j = serde_json::to_value(&a.affected[0].ranges).unwrap();
        assert_eq!(j[0]["type"], "ECOSYSTEM");
        assert_eq!(j[0]["events"][1]["fixed"], "3.0.11-1~deb12u2");
    }

    #[test]
    fn severity_fallbacks() {
        let a = parse_osv(
            r#"{"id":"G-1","database_specific":{"severity":"MODERATE"},
            "affected":[{"package":{"ecosystem":"PyPI","name":"x"},"versions":["1.0"]}]}"#,
        )
        .unwrap();
        assert_eq!((a.severity, a.severity_source.as_str()), (Severity::Medium, "database_specific"));
        let a = parse_osv(
            r#"{"id":"G-2","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
            "affected":[{"package":{"ecosystem":"PyPI","name":"x"},"versions":["1.0"]}]}"#,
        )
        .unwrap();
        assert_eq!(a.severity_source, "default");
        let a = parse_osv(
            r#"{"id":"G-3","severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:C/I:C/A:C"}],
            "affected":[{"package":{"ecosystem":"PyPI","name":"x"},"versions":["1.0"]}]}"#,
        )
        .unwrap();
        assert_eq!((a.severity, a.cvss_score), (Severity::Critical, Some(10.0)));
        assert!(parse_osv(r#"{"id":"G-4","affected":[]}"#).is_err());
        assert!(parse_osv("not json").is_err());
        let (ok, errs) = parse_osv_many(&format!("[{OSV}, {{\"id\": \"\"}}]"));
        assert_eq!((ok.len(), errs.len()), (1, 1));
    }

    #[test]
    fn matching() {
        let a = parse_osv(OSV).unwrap();
        let pkgs = vec![
            pkg("openssl", "3.0.11-1~deb12u1", Some("Debian:12"), None), // affected
            pkg("openssl", "3.0.11-1~deb12u2", None, Some("dpkg")),      // fixed
            pkg("OpenSSL", "3.0.9", None, Some("registry")),             // other ecosystem
            pkg("openssl", "3.0.10-1", Some("Debian:11"), None),         // other release
            pkg("left-pad", "1.1.9", Some("npm"), None),                 // affected, fixed 1.2.0
            pkg("left-pad", "1.2.0", Some("npm"), None),                 // fixed
            pkg("left-pad", "2.1.0", Some("npm"), None),                 // last_affected
            pkg("left-pad", "2.1.1", Some("npm"), None),                 // after last_affected
            pkg("left-pad", "0.9.0", None, None),                        // explicit versions, assumed eco
            pkg("kernel", "5.14.0-284.30.1.el9_2", None, Some("rpm")),   // affected
            pkg("kernel", "5.14.0-362.8.1.el9_3", None, Some("rpm")),    // fixed
        ];
        let f = match_packages(&pkgs, &[a]);
        let got: Vec<(String, String, Option<String>)> =
            f.iter().map(|x| (x.package.clone(), x.installed_version.clone(), x.fixed_version.clone())).collect();
        assert_eq!(
            got,
            vec![
                ("kernel".into(), "5.14.0-284.30.1.el9_2".into(), Some("5.14.0-362.8.1.el9_3".into())),
                ("left-pad".into(), "0.9.0".into(), None),
                ("left-pad".into(), "1.1.9".into(), Some("1.2.0".into())),
                ("left-pad".into(), "2.1.0".into(), None),
                ("openssl".into(), "3.0.11-1~deb12u1".into(), Some("3.0.11-1~deb12u2".into())),
            ]
        );
        assert_eq!(f[1].ecosystem_match, "assumed");
        assert_eq!(f[0].ecosystem_match, "exact");
        assert_eq!(f[4].severity, Severity::High);
    }

    #[test]
    fn packages_from_inventory_event() {
        let ev = Event::new("t", ilios_core::EventCategory::Inventory, "software_inventory").field(
            "packages",
            serde_json::json!([{"name": "openssl", "version": "3.0.11", "source": "dpkg", "arch": "amd64"},
                               {"name": "broken"}, 5]),
        );
        let p = InstalledPackage::from_event(&ev);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].family().as_deref(), Some("debian"));
    }
}
