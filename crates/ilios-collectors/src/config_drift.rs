//! `agent.config_drift` — configuration drift against an accepted baseline.
//!
//! Watches configuration files/directories, keeps the *accepted baseline*
//! and the *last observed* state of every file (content stored only after
//! secret redaction, size-capped) and reports:
//!
//! * `config_change` — every change relative to the last observed state;
//! * `config_drift`  — the moment a file starts to differ from the baseline.
//!
//! Bumping `revision` in the settings accepts the current state as the new
//! baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, FileInfo, ModuleKind, ModuleManifest,
    OsFamily, ProbeEnv, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use similar::{ChangeTag, TextDiff};

use crate::protected;
use crate::secrets::redact_secrets;
use crate::util::{self, GlobFilter};
use crate::watch::{self, Debouncer, FsWatcher};

/// Module id.
pub const ID: &str = "agent.config_drift";
const STATE_FILE: &str = "config_drift_state.json";

/// Typed settings of `agent.config_drift`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DriftSettings {
    /// Configuration files or directories (recursive); env vars expanded.
    pub paths: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    /// Bump to accept the current state as the new baseline.
    pub revision: u64,
    /// Attach a unified diff (after secret redaction) to events.
    pub include_diff: bool,
    pub max_diff_bytes: usize,
    /// Larger files are compared by hash only (no diff).
    pub max_file_size_bytes: u64,
    /// Upper bound of tracked files.
    pub max_files: usize,
    /// Rescan period in seconds.
    pub interval_secs: u64,
    pub watch: bool,
    pub debounce_ms: u64,
}

impl Default for DriftSettings {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        DriftSettings {
            paths: if cfg!(windows) {
                s(&[r"%SystemRoot%\System32\drivers\etc\hosts", r"%ProgramData%\ssh\sshd_config"])
            } else {
                s(&[
                    "/etc/ssh/sshd_config",
                    "/etc/ssh/sshd_config.d",
                    "/etc/sudoers",
                    "/etc/sudoers.d",
                    "/etc/pam.d",
                    "/etc/hosts",
                    "/etc/resolv.conf",
                    "/etc/fstab",
                    "/etc/crontab",
                    "/etc/systemd/system",
                    "/etc/security",
                    "/etc/nginx",
                    "/etc/apache2",
                    "/etc/postgresql",
                    "/etc/mysql",
                ])
            },
            include: Vec::new(),
            exclude: s(&["**/*.swp", "**/*~", "**/*.bak", "**/*.dpkg-*"]),
            revision: 0,
            include_diff: true,
            max_diff_bytes: 8192,
            max_file_size_bytes: 1024 * 1024,
            max_files: 20_000,
            interval_secs: 300,
            watch: true,
            debounce_ms: 1000,
        }
    }
}

impl DriftSettings {
    fn validate(&self) -> Result<GlobFilter, CollectorError> {
        if self.paths.is_empty() {
            return Err(util::config_err(ID, "paths must not be empty"));
        }
        if self.interval_secs == 0 && !self.watch {
            return Err(util::config_err(ID, "interval_secs = 0 requires watch = true"));
        }
        if self.max_files == 0 {
            return Err(util::config_err(ID, "max_files must be > 0"));
        }
        GlobFilter::new(&self.include, &self.exclude).map_err(|e| util::config_err(ID, e))
    }
}

/// Snapshot of one configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snap {
    pub sha256: String,
    pub size: u64,
    /// Redacted text (absent for binary or oversized files).
    #[serde(default)]
    pub text: Option<String>,
    /// The text is absent because the file holds secrets ([`crate::protected`]).
    #[serde(default)]
    pub withheld: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    revision: Option<u64>,
    baseline: BTreeMap<String, Snap>,
    last: BTreeMap<String, Snap>,
    /// Watched paths at the last run (absent in states written before 0.2).
    #[serde(default)]
    roots: Option<BTreeSet<String>>,
}

/// Line-level difference summary.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub diff: Option<String>,
    pub truncated: bool,
}

/// Compare two (redacted) texts.
pub fn diff_texts(old: &str, new: &str, max_bytes: usize, with_diff: bool, old_name: &str, new_name: &str) -> DiffSummary {
    let d = TextDiff::from_lines(old, new);
    let mut s = DiffSummary::default();
    for c in d.iter_all_changes() {
        match c.tag() {
            ChangeTag::Insert => s.added += 1,
            ChangeTag::Delete => s.removed += 1,
            ChangeTag::Equal => {}
        }
    }
    if with_diff && (s.added + s.removed) > 0 {
        let text = d.unified_diff().context_radius(2).header(old_name, new_name).to_string();
        s.truncated = text.len() > max_bytes;
        s.diff = Some(util::truncate(&text, max_bytes));
    }
    s
}

struct Engine {
    cfg: DriftSettings,
    filter: GlobFilter,
    roots: Vec<PathBuf>,
    state: State,
    state_dir: PathBuf,
    errors: BTreeMap<String, String>,
}

impl Engine {
    fn new(cfg: DriftSettings, state_dir: PathBuf) -> Result<Self, CollectorError> {
        let filter = cfg.validate()?;
        let roots = cfg.paths.iter().map(|p| util::canonical_or_same(Path::new(&util::expand_env(p)))).collect();
        let state = util::load_state(&state_dir, STATE_FILE).unwrap_or_default();
        Ok(Engine { cfg, filter, roots, state, state_dir, errors: BTreeMap::new() })
    }

    fn persist(&self) -> std::io::Result<()> {
        util::save_state(&self.state_dir, STATE_FILE, &self.state)
    }

    fn snap(&mut self, path: &Path) -> Option<Snap> {
        let md = match std::fs::metadata(path) {
            Ok(m) if m.is_file() => m,
            Ok(_) => return None,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    self.errors.insert(util::path_key(path), e.to_string());
                }
                return None;
            }
        };
        if md.len() > self.cfg.max_file_size_bytes {
            return match util::sha256_file(path) {
                Ok(h) => Some(Snap { sha256: h, size: md.len(), text: None, withheld: false }),
                Err(e) => {
                    self.errors.insert(util::path_key(path), e.to_string());
                    None
                }
            };
        }
        let read = protected::open(path).and_then(|(mut f, why)| {
            let mut data = Vec::new();
            f.read_to_end(&mut data)?;
            Ok((data, why))
        });
        match read {
            Ok((data, why)) => {
                let sha256 = util::sha256_hex(&data);
                let size = data.len() as u64;
                if data[..data.len().min(8192)].contains(&0) {
                    return Some(Snap { sha256, size, text: None, withheld: why.is_some() });
                }
                let text = String::from_utf8_lossy(&data);
                let withheld = why.is_some() || protected::secret_text(&text).is_some();
                Some(Snap { sha256, size, text: (!withheld).then(|| redact_secrets(&text)), withheld })
            }
            Err(e) => {
                self.errors.insert(util::path_key(path), e.to_string());
                None
            }
        }
    }

    /// Current snapshots of every file under the roots.
    fn collect(&mut self) -> BTreeMap<String, Snap> {
        self.errors.clear();
        let mut out = BTreeMap::new();
        for root in self.roots.clone() {
            let filter = self.filter.clone();
            let it =
                walkdir::WalkDir::new(&root).follow_links(false).into_iter().filter_entry(|e| e.depth() == 0 || !filter.excludes(e.path()));
            for entry in it {
                let entry = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        if let (Some(p), Some(io)) = (err.path(), err.io_error())
                            && io.kind() != std::io::ErrorKind::NotFound
                        {
                            self.errors.insert(util::path_key(p), io.to_string());
                        }
                        continue;
                    }
                };
                if !entry.file_type().is_file() || !self.filter.allows(entry.path()) {
                    continue;
                }
                if out.len() >= self.cfg.max_files {
                    break;
                }
                if let Some(s) = self.snap(entry.path()) {
                    out.insert(util::path_key(entry.path()), s);
                }
            }
        }
        out
    }

    fn in_scope(&self, p: &Path) -> bool {
        self.roots.iter().any(|r| util::is_under(p, r)) && self.filter.allows(p)
    }

    /// Paths added to the settings since the last run: their files become part
    /// of the baseline as they are. Nothing changed on the host, so nothing is
    /// reported, and in particular not the whole content as a "new file".
    fn adopt_new_roots(&mut self, current: &BTreeMap<String, Snap>) {
        let now: BTreeSet<String> = self.roots.iter().map(|r| util::path_key(r)).collect();
        if let Some(before) = self.state.roots.replace(now.clone()) {
            let known = |p: &Path| before.iter().any(|r| util::is_under(p, Path::new(r)));
            for (k, s) in current.iter().filter(|(k, _)| !known(Path::new(k.as_str()))) {
                if !self.state.last.contains_key(k) && !self.state.baseline.contains_key(k) {
                    self.state.baseline.insert(k.clone(), s.clone());
                    self.state.last.insert(k.clone(), s.clone());
                }
            }
            if before != now
                && let Err(e) = self.persist()
            {
                self.errors.insert(STATE_FILE.into(), e.to_string());
            }
        }
    }

    /// Accept `current` as the baseline when the revision changed or on the
    /// first run. Returns the event to emit, if any.
    fn maybe_accept(&mut self, current: &BTreeMap<String, Snap>) -> Option<Event> {
        if self.state.revision == Some(self.cfg.revision) {
            return None;
        }
        let first = self.state.revision.is_none();
        self.state.revision = Some(self.cfg.revision);
        self.state.baseline = current.clone();
        self.state.last = current.clone();
        let msg = if first {
            format!("configuration baseline created ({} files)", current.len())
        } else {
            format!("configuration baseline accepted at revision {} ({} files)", self.cfg.revision, current.len())
        };
        Some(
            Event::new(ID, EventCategory::Configuration, "config_change")
                .severity(Severity::Info)
                .message(msg)
                .field("config.baseline_accepted", true)
                .field("config.baseline_revision", self.cfg.revision)
                .field("config.files", current.len()),
        )
    }

    /// Compare observations for `paths` (current values given) and update state.
    fn apply(&mut self, observed: BTreeMap<String, Option<Snap>>) -> Vec<Event> {
        let mut evs = Vec::new();
        for (path, cur) in observed {
            let prev = self.state.last.get(&path).cloned();
            if prev.as_ref().map(|s| &s.sha256) == cur.as_ref().map(|s| &s.sha256) {
                continue;
            }
            let base = self.state.baseline.get(&path).cloned();
            let was_drifted = base.as_ref().map(|s| &s.sha256) != prev.as_ref().map(|s| &s.sha256);
            let drifted = base.as_ref().map(|s| &s.sha256) != cur.as_ref().map(|s| &s.sha256);
            evs.push(self.event("config_change", &path, prev.as_ref(), cur.as_ref(), drifted, was_drifted && !drifted));
            if drifted && !was_drifted {
                evs.push(self.event("config_drift", &path, base.as_ref(), cur.as_ref(), true, false));
            }
            match cur {
                Some(s) => {
                    self.state.last.insert(path, s);
                }
                None => {
                    self.state.last.remove(&path);
                }
            }
        }
        evs
    }

    fn event(&self, action: &str, path: &str, old: Option<&Snap>, new: Option<&Snap>, drift: bool, resolved: bool) -> Event {
        let change_type = match (old, new) {
            (None, Some(_)) => "created",
            (Some(_), None) => "deleted",
            _ => "modified",
        };
        let (old_name, new_name) = if action == "config_drift" { ("baseline", "current") } else { ("previous", "current") };
        let empty = String::new();
        let old_text = old.map(|s| s.text.as_ref());
        let new_text = new.map(|s| s.text.as_ref());
        let texts_known = !matches!(old_text, Some(None)) && !matches!(new_text, Some(None));
        let summary = texts_known.then(|| {
            diff_texts(
                old_text.flatten().unwrap_or(&empty),
                new_text.flatten().unwrap_or(&empty),
                self.cfg.max_diff_bytes,
                self.cfg.include_diff,
                old_name,
                new_name,
            )
        });
        let sev = match (action, resolved) {
            ("config_drift", _) => Severity::Medium,
            (_, true) => Severity::Info,
            _ => Severity::Low,
        };
        let msg = match (action, resolved) {
            ("config_drift", _) => format!("configuration drift from baseline: {path} ({change_type})"),
            (_, true) => format!("configuration back to baseline: {path}"),
            _ => format!("configuration file {change_type}: {path}"),
        };
        let mut ev = Event::new(ID, EventCategory::Configuration, action)
            .severity(sev)
            .message(msg)
            .file(FileInfo {
                path: path.to_string(),
                size: new.map(|s| s.size),
                sha256: new.map(|s| s.sha256.clone()),
                old_sha256: old.map(|s| s.sha256.clone()),
                ..Default::default()
            })
            .source(EventSource { kind: "file".into(), name: Some(path.to_string()), ..Default::default() })
            .field("config.change_type", change_type)
            .field("config.drift", drift)
            .field("config.baseline_revision", self.cfg.revision);
        if resolved {
            ev = ev.field("config.drift_resolved", true);
        }
        match summary {
            Some(s) => {
                ev = ev.field("config.added_lines", s.added).field("config.removed_lines", s.removed);
                if s.added + s.removed == 0 && old.is_some() && new.is_some() {
                    // content differs only inside redacted secret values
                    ev = ev.field("config.secret_values_changed", true);
                }
                if let Some(d) = s.diff {
                    ev = ev.field("config.diff", d).field("config.diff_truncated", s.truncated);
                }
            }
            None if old.is_some_and(|s| s.withheld) || new.is_some_and(|s| s.withheld) => ev = ev.field("config.content_withheld", true),
            None => ev = ev.field("config.binary_or_large", true),
        }
        ev
    }
}

/// The `agent.config_drift` collector.
#[derive(Debug, Default)]
pub struct ConfigDriftCollector;

#[async_trait]
impl Collector for ConfigDriftCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Configuration drift",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "Detects changes and drift of configuration files against an accepted baseline, with redacted diffs.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.enabled_by_default = true;
        m.capabilities = ["config.drift", "config.diff", "config.realtime"].iter().map(|s| s.to_string()).collect();
        m.permissions = vec!["read:configured paths (root/Administrator for e.g. /etc/sudoers)".into()];
        let strs = json!({"type": "array", "items": {"type": "string"}});
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "include": strs.clone(),
                "exclude": strs,
                "revision": {"type": "integer", "minimum": 0, "default": 0, "description": "Bump to accept the current state as the baseline"},
                "include_diff": {"type": "boolean", "default": true},
                "max_diff_bytes": {"type": "integer", "minimum": 0, "default": 8192},
                "max_file_size_bytes": {"type": "integer", "minimum": 1, "default": 1048576},
                "max_files": {"type": "integer", "minimum": 1, "default": 20000},
                "interval_secs": {"type": "integer", "minimum": 0, "default": 300},
                "watch": {"type": "boolean", "default": true},
                "debounce_ms": {"type": "integer", "minimum": 0, "default": 1000}
            }
        });
        let d = DriftSettings::default();
        m.default_settings = json!({
            "paths": d.paths, "include": d.include, "exclude": d.exclude, "revision": d.revision,
            "include_diff": d.include_diff, "max_diff_bytes": d.max_diff_bytes,
            "max_file_size_bytes": d.max_file_size_bytes, "max_files": d.max_files,
            "interval_secs": d.interval_secs, "watch": d.watch, "debounce_ms": d.debounce_ms
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: DriftSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("config.drift", e.to_string())],
        };
        let mut denied = Vec::new();
        let mut present = 0;
        for p in &cfg.paths {
            let p = PathBuf::from(util::expand_env(p));
            let r = if p.is_dir() { std::fs::read_dir(&p).map(|_| ()) } else { std::fs::File::open(&p).map(|_| ()) };
            match r {
                Ok(()) => present += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => denied.push(format!("{} ({e})", p.display())),
            }
        }
        vec![
            if !denied.is_empty() {
                Capability::limited("config.drift", "sha256+diff", format!("unreadable: {}", denied.join(", "))).privileged()
            } else if present == 0 {
                Capability::limited("config.drift", "sha256+diff", "none of the configured paths exists on this host")
            } else {
                Capability::supported("config.drift", "sha256+diff")
            },
            if cfg.include_diff {
                Capability::supported("config.diff", "unified-diff+redaction")
            } else {
                Capability::unavailable("config.diff", "disabled by settings (include_diff = false)")
            },
            if cfg.watch {
                Capability::supported("config.realtime", watch::mechanism())
            } else {
                Capability::unavailable("config.realtime", "disabled by settings (watch = false); polling only")
            },
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: DriftSettings = util::parse_settings(ID, &ctx.settings)?;
        let interval = (cfg.interval_secs > 0).then(|| Duration::from_secs(cfg.interval_secs));
        let debounce = Duration::from_millis(cfg.debounce_ms);
        let engine = Engine::new(cfg, ctx.state_dir.clone())?;
        let mut watcher = if engine.cfg.watch {
            match FsWatcher::start(&engine.roots, true) {
                Ok(w) => Some(w),
                Err(e) => {
                    ctx.health.error(format!("watcher unavailable: {e}"));
                    None
                }
            }
        } else {
            None
        };
        let mut engine = engine;
        let mut deb = Debouncer::new(debounce);
        let mut next_scan = Some(tokio::time::Instant::now());
        loop {
            if watcher.as_ref().is_some_and(|w| w.take_overflow()) {
                next_scan = Some(tokio::time::Instant::now());
            }
            tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(()),
                msg = async { match watcher.as_mut() { Some(w) => w.recv().await, None => std::future::pending().await } } => {
                    match msg { Some(c) => deb.push(c), None => watcher = None }
                }
                _ = watch::sleep_until_opt(deb.deadline()) => {
                    let (mut paths, renames) = deb.take();
                    for (a, b) in renames { paths.insert(a); paths.insert(b); }
                    let (e, evs) = blocking(engine, move |e| {
                        // a changed directory means: look at everything we know below it plus its files
                        let mut keys: BTreeSet<String> = BTreeSet::new();
                        let roots = e.roots.clone();
                        let mut all: Option<BTreeMap<String, Snap>> = None;
                        for p in paths.iter().filter(|p| roots.iter().any(|r| util::is_under(p, r))) {
                            if p.is_dir() {
                                let all = all.get_or_insert_with(|| e.collect());
                                for k in all.keys().filter(|k| util::is_under(Path::new(k.as_str()), p)) {
                                    keys.insert(k.clone());
                                }
                            } else if e.in_scope(p) {
                                keys.insert(util::path_key(p));
                            }
                            for k in e.state.last.keys().filter(|k| util::is_under(Path::new(k.as_str()), p)) {
                                keys.insert(k.clone());
                            }
                        }
                        let obs = keys.into_iter().map(|k| { let s = e.snap(Path::new(&k)); (k, s) }).collect();
                        e.apply(obs)
                    }).await?;
                    engine = e;
                    emit(&ctx, &engine, evs).await?;
                }
                _ = watch::sleep_until_opt(next_scan) => {
                    let (e, evs) = blocking(engine, |e| {
                        let current = e.collect();
                        e.adopt_new_roots(&current);
                        if let Some(ev) = e.maybe_accept(&current) {
                            return vec![ev];
                        }
                        let mut obs: BTreeMap<String, Option<Snap>> =
                            current.into_iter().map(|(k, v)| (k, Some(v))).collect();
                        for k in e.state.last.keys() {
                            // unreadable is not deleted
                            if !obs.contains_key(k) && !e.errors.contains_key(k) {
                                obs.insert(k.clone(), None);
                            }
                        }
                        e.apply(obs)
                    }).await?;
                    engine = e;
                    emit(&ctx, &engine, evs).await?;
                    if engine.errors.is_empty() {
                        ctx.health.healthy();
                    } else {
                        let ex: Vec<_> = engine.errors.iter().take(3).map(|(p, e)| format!("{p}: {e}")).collect();
                        ctx.health.degraded(format!("{} path(s) unreadable (e.g. {})", engine.errors.len(), ex.join("; ")));
                    }
                    next_scan = interval.map(|d| tokio::time::Instant::now() + d);
                }
            }
        }
    }
}

async fn blocking<R: Send + 'static>(
    mut e: Engine,
    f: impl FnOnce(&mut Engine) -> R + Send + 'static,
) -> Result<(Engine, R), CollectorError> {
    tokio::task::spawn_blocking(move || {
        let r = f(&mut e);
        (e, r)
    })
    .await
    .map_err(CollectorError::other)
}

async fn emit(ctx: &CollectorContext, e: &Engine, evs: Vec<Event>) -> Result<(), CollectorError> {
    if evs.is_empty() {
        return Ok(());
    }
    for ev in evs {
        ctx.sink.emit(ev).await?;
    }
    if let Err(err) = e.persist() {
        ctx.health.error(format!("cannot persist state: {err}"));
    }
    Ok(())
}

const DOCS: &str = r#"# Configuration drift (`agent.config_drift`)

Watches the configured files/directories (native watcher + rescan every
`interval_secs`). The first run records the **baseline**; afterwards:

* `configuration/config_change` — any change relative to the last observed
  state (`fields.config.change_type` = created/modified/deleted,
  `config.added_lines`, `config.removed_lines`, `config.diff`,
  `config.drift` = whether the file now differs from the baseline,
  `config.drift_resolved` when it returned to the baseline).
* `configuration/config_drift` — emitted once when a file starts to differ
  from the baseline, with the diff *baseline → current*.

Diffs are unified diffs (2 lines of context, at most `max_diff_bytes`),
computed on content that has passed through secret redaction (passwords,
tokens, keys, URL credentials → `[REDACTED]`); unredacted content is never
stored or emitted. When only secret values changed,
`config.secret_values_changed = true`. Binary files and files larger than
`max_file_size_bytes` are compared by SHA-256 only.

**Accepting changes:** increase `revision`; on the next start the current
state becomes the baseline and a `config_change` event with
`config.baseline_accepted = true` records it.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_counts_and_truncation() {
        let s = diff_texts("a\nb\nc\n", "a\nB\nc\nd\n", 1000, true, "baseline", "current");
        assert_eq!((s.added, s.removed), (2, 1));
        let d = s.diff.unwrap();
        assert!(d.contains("-b") && d.contains("+B") && d.contains("+d"), "{d}");
        let s = diff_texts("a\n", "b\n", 10, true, "x", "y");
        assert!(s.truncated);
        let s = diff_texts("a\n", "a\n", 10, true, "x", "y");
        assert_eq!((s.added, s.removed, s.diff), (0, 0, None));
    }

    #[test]
    fn drift_state_machine() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DriftSettings { paths: vec![util::path_key(dir.path())], ..Default::default() };
        let mut e = Engine::new(cfg, dir.path().join("state")).unwrap();
        let snap = |t: &str| Snap { sha256: util::sha256_hex(t.as_bytes()), size: t.len() as u64, text: Some(t.into()), withheld: false };
        let mut cur = BTreeMap::new();
        cur.insert("f".to_string(), snap("x=1\n"));
        assert!(e.maybe_accept(&cur).is_some());
        assert!(e.maybe_accept(&cur).is_none());
        let obs = |t: Option<&str>| BTreeMap::from([("f".to_string(), t.map(snap))]);
        // change → change + drift
        let evs = e.apply(obs(Some("x=2\n")));
        let acts: Vec<_> = evs.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(acts, ["config_change", "config_drift"]);
        // further change while drifted → change only
        let evs = e.apply(obs(Some("x=3\n")));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].fields["config.drift"], true);
        // back to baseline → resolved
        let evs = e.apply(obs(Some("x=1\n")));
        assert_eq!(evs[0].fields["config.drift_resolved"], true);
        // deletion
        let evs = e.apply(obs(None));
        assert_eq!(evs[0].fields["config.change_type"], "deleted");
        assert_eq!(evs[1].action, "config_drift");
    }

    #[test]
    fn settings() {
        let m = ConfigDriftCollector.manifest();
        m.validate().unwrap();
        let d: DriftSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        assert!(util::parse_settings::<DriftSettings>(ID, &json!({"revison": 1})).is_err());
    }
}
