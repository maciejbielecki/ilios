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
use std::sync::Arc;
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
    /// Upper bound of the text kept for diffs, over all files. Files beyond it
    /// are compared by hash only.
    pub max_total_bytes: u64,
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
            max_total_bytes: 32 * 1024 * 1024,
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
    #[serde(default, with = "shared_text")]
    pub text: Option<Arc<str>>,
    /// The text is absent because the file holds secrets ([`crate::protected`]).
    #[serde(default)]
    pub withheld: bool,
}

/// The baseline and the last state of an unchanged file share their text.
mod shared_text {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(t: &Option<Arc<str>>, s: S) -> Result<S::Ok, S::Error> {
        t.as_deref().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Arc<str>>, D::Error> {
        Ok(Option::<String>::deserialize(d)?.map(Arc::from))
    }
}

/// The settings that select the tracked files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Scope {
    paths: Vec<String>,
    include: Vec<String>,
    exclude: Vec<String>,
    max_files: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    revision: Option<u64>,
    baseline: BTreeMap<String, Snap>,
    last: BTreeMap<String, Snap>,
    /// Watched paths at the last run (absent in states written before 0.2).
    #[serde(default)]
    roots: Option<BTreeSet<String>>,
    /// The settings at the last run (absent in the state of 0.1.3 and earlier).
    #[serde(default)]
    scope: Option<Scope>,
    /// The last scan reached `max_files`: there are files nobody has looked at,
    /// so one that is not known is not necessarily new.
    #[serde(default)]
    incomplete: bool,
}

impl State {
    /// Bytes of text held in memory (shared texts count once).
    fn text_bytes(&self) -> u64 {
        let last: usize = self.last.values().filter_map(|s| s.text.as_deref()).map(str::len).sum();
        let own = |k: &String, t: &Arc<str>| self.last.get(k).and_then(|l| l.text.as_ref()).is_none_or(|l| !Arc::ptr_eq(l, t));
        let baseline: usize = self.baseline.iter().filter_map(|(k, s)| s.text.as_ref().filter(|t| own(k, t))).map(|t| t.len()).sum();
        (last + baseline) as u64
    }

    /// Share equal texts and drop those beyond `max` (a state written with
    /// other settings, or before there was a limit).
    fn compact(&mut self, max: u64) {
        let mut held = 0;
        let mut keep = |s: &mut Snap| {
            let len = s.text.as_deref().map_or(0, str::len) as u64;
            if held + len > max {
                s.text = None;
            } else {
                held += len;
            }
        };
        self.last.values_mut().for_each(&mut keep);
        for (k, b) in &mut self.baseline {
            match self.last.get(k) {
                Some(l) if l.sha256 == b.sha256 => *b = l.clone(),
                _ => keep(b),
            }
        }
    }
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
    /// Configured paths that are not watched, with the reason.
    refused: BTreeMap<String, String>,
    /// Bytes of text held, including what the running scan has read.
    held: u64,
    /// Files of the last scan compared by hash only because of `max_total_bytes`.
    over_budget: usize,
    /// The state differs from the file on disk.
    dirty: bool,
}

/// What became of a path.
enum Seen {
    File(Snap),
    /// Gone, or no regular file any more.
    Gone,
    /// Exists but cannot be read, which is not a change.
    Unreadable,
}

impl Engine {
    fn new(cfg: DriftSettings, state_dir: PathBuf) -> Result<Self, CollectorError> {
        let filter = cfg.validate()?;
        let mut refused = BTreeMap::new();
        let roots = util::local_roots(&cfg.paths, &mut refused);
        let mut state: State = util::load_state(&state_dir, STATE_FILE).unwrap_or_default();
        state.compact(cfg.max_total_bytes);
        Ok(Engine { cfg, filter, roots, state, state_dir, errors: BTreeMap::new(), refused, held: 0, over_budget: 0, dirty: false })
    }

    fn persist(&mut self) -> std::io::Result<()> {
        util::save_state(&self.state_dir, STATE_FILE, &self.state)?;
        self.dirty = false;
        Ok(())
    }

    fn snap(&mut self, path: &Path) -> Seen {
        let key = util::path_key(path);
        self.errors.remove(&key);
        match self.read(&key, path) {
            Ok(s) => Seen::File(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || util::is_not_regular(&e) => Seen::Gone,
            Err(e) => {
                self.errors.insert(key, e.to_string());
                Seen::Unreadable
            }
        }
    }

    fn read(&mut self, key: &str, path: &Path) -> std::io::Result<Snap> {
        // Not beyond the total either: the file is read into memory.
        let max = self.cfg.max_file_size_bytes.min(self.cfg.max_total_bytes);
        let (f, why) = protected::open(path)?;
        let size = f.metadata()?.len();
        let mut data = Vec::new();
        if size <= max {
            // one byte more than allowed: the file may be growing
            f.take(max.saturating_add(1)).read_to_end(&mut data)?;
        }
        if size > max || data.len() as u64 > max {
            return Ok(Snap { sha256: util::sha256_file(path)?, size, text: None, withheld: why.is_some() });
        }
        let sha256 = util::sha256_hex(&data);
        let size = data.len() as u64;
        // The common case of an unchanged file: no second copy, no redaction.
        if why.is_none()
            && let Some(l) = self.state.last.get(key)
            && l.sha256 == sha256
            && l.text.is_some()
        {
            return Ok(l.clone());
        }
        if data[..data.len().min(8192)].contains(&0) {
            return Ok(Snap { sha256, size, text: None, withheld: why.is_some() });
        }
        let text = String::from_utf8_lossy(&data);
        if why.is_some() || protected::secret_text(&text).is_some() {
            return Ok(Snap { sha256, size, text: None, withheld: true });
        }
        let text = redact_secrets(&text);
        if self.held + text.len() as u64 > self.cfg.max_total_bytes {
            self.over_budget += 1;
            return Ok(Snap { sha256, size, text: None, withheld: false });
        }
        self.held += text.len() as u64;
        Ok(Snap { sha256, size, text: Some(text.into()), withheld: false })
    }

    /// Current snapshots of every file under the roots.
    fn collect(&mut self) -> BTreeMap<String, Snap> {
        self.errors.clear();
        self.held = self.state.text_bytes();
        self.over_budget = 0;
        let mut out = BTreeMap::new();
        let mut unreadable = BTreeSet::new();
        let mut tracked = self.state.last.len();
        let mut full = false;
        'roots: for root in self.roots.clone() {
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
                let key = util::path_key(entry.path());
                if out.contains_key(&key) {
                    continue; // below two of the roots
                }
                if !self.state.last.contains_key(&key) {
                    if tracked >= self.cfg.max_files {
                        full = true;
                        break 'roots;
                    }
                    tracked += 1;
                }
                match self.snap(entry.path()) {
                    Seen::File(s) => {
                        out.insert(key, s);
                    }
                    Seen::Gone => {}
                    Seen::Unreadable => {
                        unreadable.insert(key);
                    }
                }
            }
        }
        if full {
            // The walk ended early: look at the known files it did not get to.
            let rest: Vec<String> = self.state.last.keys().filter(|k| !out.contains_key(*k) && !unreadable.contains(*k)).cloned().collect();
            for k in rest {
                if self.in_scope(Path::new(&k))
                    && let Seen::File(s) = self.snap(Path::new(&k))
                {
                    out.insert(k, s);
                }
            }
        }
        if full || self.state.incomplete {
            // Files that were beyond the limit until now are new to the
            // baseline, not to the host.
            let unknown: Vec<String> = out.keys().filter(|k| self.state.incomplete && self.unknown(k)).cloned().collect();
            for k in unknown {
                self.adopt(&k, &out[&k].clone());
            }
            self.dirty |= self.state.incomplete != full;
            self.state.incomplete = full;
        }
        out
    }

    fn unknown(&self, key: &str) -> bool {
        !self.state.last.contains_key(key) && !self.state.baseline.contains_key(key)
    }

    /// Take a file into the baseline as it is, without reporting anything.
    fn adopt(&mut self, key: &str, s: &Snap) {
        self.state.baseline.insert(key.to_string(), s.clone());
        self.state.last.insert(key.to_string(), s.clone());
        self.dirty = true;
    }

    /// Everything known and everything found, as input of [`Engine::apply`].
    fn observe(&self, current: BTreeMap<String, Snap>) -> BTreeMap<String, Option<Snap>> {
        let mut obs: BTreeMap<String, Option<Snap>> = current.into_iter().map(|(k, v)| (k, Some(v))).collect();
        for k in self.state.last.keys() {
            // unreadable, itself or a folder above it, is not deleted
            if !obs.contains_key(k) && !self.errors.keys().any(|e| util::is_under(Path::new(k), Path::new(e))) {
                obs.insert(k.clone(), None);
            }
        }
        obs
    }

    /// One full scan: the events to report.
    fn scan(&mut self) -> Vec<Event> {
        self.rescope_known();
        let current = self.collect();
        self.rescope_found(&current);
        if let Some(ev) = self.maybe_accept(&current) {
            return vec![ev];
        }
        let obs = self.observe(current);
        self.apply(obs)
    }

    /// Look at the paths the watcher named: the events to report.
    fn check(&mut self, paths: &BTreeSet<PathBuf>) -> Vec<Event> {
        self.held = self.state.text_bytes();
        let mut obs: BTreeMap<String, Option<Snap>> = BTreeMap::new();
        let mut all: Option<BTreeMap<String, Option<Snap>>> = None;
        let mut tracked = self.state.last.len();
        let paths: Vec<&PathBuf> = paths.iter().filter(|p| self.roots.iter().any(|r| util::is_under(p, r))).collect();
        for p in paths {
            // a changed folder means: look at everything below it
            if p.is_dir() {
                if all.is_none() {
                    let current = self.collect();
                    all = Some(self.observe(current));
                }
                for (k, s) in all.iter().flatten().filter(|(k, _)| util::is_under(Path::new(k.as_str()), p)) {
                    obs.insert(k.clone(), s.clone());
                }
                continue;
            }
            let mut keys: BTreeSet<String> = self.state.last.keys().filter(|k| util::is_under(Path::new(k.as_str()), p)).cloned().collect();
            let key = util::path_key(p);
            if self.in_scope(p) && !keys.contains(&key) {
                if tracked >= self.cfg.max_files && !self.state.incomplete {
                    self.state.incomplete = true;
                    self.dirty = true;
                }
                // With files beyond the limit, an unknown one is not necessarily new.
                if !self.state.incomplete || !self.unknown(&key) {
                    tracked += 1;
                    keys.insert(key);
                }
            }
            for k in keys {
                match self.snap(Path::new(&k)) {
                    Seen::File(s) => obs.insert(k, Some(s)),
                    Seen::Gone => obs.insert(k, None),
                    Seen::Unreadable => None,
                };
            }
        }
        self.apply(obs)
    }

    fn in_scope(&self, p: &Path) -> bool {
        self.roots.iter().any(|r| self.filter.covers(r, p))
    }

    fn scope(&self) -> Scope {
        Scope {
            paths: self.cfg.paths.clone(),
            include: self.cfg.include.clone(),
            exclude: self.cfg.exclude.clone(),
            max_files: self.cfg.max_files,
        }
    }

    /// When the settings have changed since the last run, forget the files they
    /// leave out now. Nothing changed on the host, so nothing is reported.
    fn rescope_known(&mut self) {
        if self.state.scope.as_ref() == Some(&self.scope()) {
            return;
        }
        // Taken out while `in_scope` borrows self.
        let mut last = std::mem::take(&mut self.state.last);
        let mut baseline = std::mem::take(&mut self.state.baseline);
        last.retain(|k, _| self.in_scope(Path::new(k)));
        baseline.retain(|k, _| self.in_scope(Path::new(k)));
        while last.len() > self.cfg.max_files
            && let Some((k, _)) = last.pop_last()
        {
            baseline.remove(&k);
            self.state.incomplete = true;
        }
        self.state.last = last;
        self.state.baseline = baseline;
        self.dirty = true;
    }

    /// Files that the settings of the last run left out become part of the
    /// baseline as they are: they are not new on the host, and in particular
    /// their whole content is not to be reported as a "new file".
    fn rescope_found(&mut self, current: &BTreeMap<String, Snap>) {
        let now: BTreeSet<String> = self.roots.iter().map(|r| util::path_key(r)).collect();
        let roots = self.state.roots.replace(now.clone());
        let scope = self.state.scope.replace(self.scope());
        if roots.as_ref() == Some(&now) && scope == self.state.scope {
            return;
        }
        self.dirty = true;
        let Some(roots) = roots else { return };
        let filter = scope.and_then(|s| GlobFilter::new(&s.include, &s.exclude).ok());
        let covered = |p: &Path| {
            roots.iter().any(|r| match &filter {
                Some(f) => f.covers(Path::new(r), p),
                None => util::is_under(p, Path::new(r)),
            })
        };
        for (k, s) in current {
            if self.unknown(k) && !covered(Path::new(k)) {
                self.adopt(k, s);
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
        self.dirty = true;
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
                // The same content, but its text may be kept now (there is room
                // again) or must not be any more (recognised as secret).
                if let (Some(p), Some(c)) = (prev, cur)
                    && ((p.text.is_none() && c.text.is_some()) || (c.withheld && !p.withheld))
                {
                    if let Some(b) = self.state.baseline.get_mut(&path).filter(|b| b.sha256 == c.sha256) {
                        *b = c.clone();
                    }
                    self.state.last.insert(path, c);
                    self.dirty = true;
                }
                continue;
            }
            self.dirty = true;
            let base = self.state.baseline.get(&path).cloned();
            let was_drifted = base.as_ref().map(|s| &s.sha256) != prev.as_ref().map(|s| &s.sha256);
            let drifted = base.as_ref().map(|s| &s.sha256) != cur.as_ref().map(|s| &s.sha256);
            evs.push(self.event("config_change", &path, prev.as_ref(), cur.as_ref(), drifted, was_drifted && !drifted));
            if drifted && !was_drifted {
                evs.push(self.event("config_drift", &path, base.as_ref(), cur.as_ref(), true, false));
            }
            match cur {
                Some(s) => {
                    // back to the baseline: share its text
                    let s = base.filter(|b| b.sha256 == s.sha256 && (b.text.is_some() || s.text.is_none())).unwrap_or(s);
                    self.state.last.insert(path, s);
                }
                None => {
                    self.state.last.remove(&path);
                }
            }
        }
        evs
    }

    /// What an administrator should know about the last scan.
    fn problems(&self) -> Option<String> {
        let mut out: Vec<String> = self.refused.iter().map(|(p, e)| format!("{p}: {e}")).collect();
        if !self.errors.is_empty() {
            let ex: Vec<_> = self.errors.iter().take(3).map(|(p, e)| format!("{p}: {e}")).collect();
            out.push(format!("{} path(s) unreadable (e.g. {})", self.errors.len(), ex.join("; ")));
        }
        if self.state.incomplete {
            out.push(format!("max_files ({}) reached; some files are not tracked", self.cfg.max_files));
        }
        if self.over_budget > 0 {
            out.push(format!(
                "max_total_bytes ({}) reached; the text of {} file(s) is not tracked, they are compared by hash only",
                self.cfg.max_total_bytes, self.over_budget
            ));
        }
        (!out.is_empty()).then(|| out.join(" | "))
    }

    fn event(&self, action: &str, path: &str, old: Option<&Snap>, new: Option<&Snap>, drift: bool, resolved: bool) -> Event {
        let change_type = match (old, new) {
            (None, Some(_)) => "created",
            (Some(_), None) => "deleted",
            _ => "modified",
        };
        let (old_name, new_name) = if action == "config_drift" { ("baseline", "current") } else { ("previous", "current") };
        let old_text = old.map(|s| s.text.as_deref());
        let new_text = new.map(|s| s.text.as_deref());
        let texts_known = !matches!(old_text, Some(None)) && !matches!(new_text, Some(None));
        let summary = texts_known.then(|| {
            diff_texts(
                old_text.flatten().unwrap_or_default(),
                new_text.flatten().unwrap_or_default(),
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
                "max_total_bytes": {"type": "integer", "minimum": 0, "default": 33554432, "description": "Text kept for diffs over all files; files beyond it are compared by hash only"},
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
            "max_total_bytes": d.max_total_bytes,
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
            let e = util::expand_env(p);
            match util::check_local(&e).and_then(|()| util::probe_readable(Path::new(&e)).map_err(|e| e.to_string())) {
                Ok(true) => present += 1,
                Ok(false) => {}
                Err(why) => denied.push(format!("{e} ({why})")),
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
                    let (e, evs) = blocking(engine, move |e| e.check(&paths)).await?;
                    engine = e;
                    emit(&ctx, &mut engine, evs).await?;
                }
                _ = watch::sleep_until_opt(next_scan) => {
                    let (e, evs) = blocking(engine, Engine::scan).await?;
                    engine = e;
                    emit(&ctx, &mut engine, evs).await?;
                    match engine.problems() {
                        None => ctx.health.healthy(),
                        Some(p) => ctx.health.degraded(p),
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

async fn emit(ctx: &CollectorContext, e: &mut Engine, evs: Vec<Event>) -> Result<(), CollectorError> {
    for ev in evs {
        ctx.sink.emit(ev).await?;
    }
    if e.dirty
        && let Err(err) = e.persist()
    {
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
`max_file_size_bytes` are compared by SHA-256 only, and so are the files for
which the text of all files together would exceed `max_total_bytes` (the
module is then `degraded` and says how many).

Changing `paths`, `include`, `exclude` or `max_files` is not a change on the
host: files that become part of the selection join the baseline silently and
files that leave it are forgotten.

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

    type Change<'a> = &'a dyn Fn(&mut DriftSettings);

    /// A folder with the given files and a function that makes an engine as
    /// after a restart of the agent, with the settings changed by `f`.
    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, impl Fn(Change) -> Engine + use<>) {
        let dir = tempfile::tempdir().unwrap();
        let root = util::canonical_or_same(dir.path()).join("conf");
        for (name, text) in files {
            let p = root.join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        let (r, state) = (root.clone(), dir.path().join("state"));
        let start = move |f: Change| {
            let mut cfg = DriftSettings { paths: vec![util::path_key(&r)], exclude: vec![], ..Default::default() };
            f(&mut cfg);
            Engine::new(cfg, state.clone()).unwrap()
        };
        (dir, root, start)
    }

    fn summary(evs: &[Event]) -> Vec<String> {
        evs.iter().filter(|e| e.action == "config_change").map(|e| e.message.clone()).collect()
    }

    #[test]
    fn changed_filters_report_nothing() {
        let (_d, root, start) = fixture(&[("a.conf", "a=1\n"), ("b.txt", "b=1\n"), ("skip/c.conf", "c=1\n")]);
        let mut e = start(&|_| {});
        assert_eq!(e.scan().len(), 1, "the baseline");
        e.persist().unwrap();

        // Narrower: the files left out are forgotten, not "deleted".
        let mut e = start(&|c| {
            c.include = vec!["**/*.conf".into()];
            c.exclude = vec!["**/skip".into()];
        });
        assert_eq!(summary(&e.scan()), [""; 0]);
        assert_eq!(e.state.last.len(), 1);
        assert!(e.dirty);
        e.persist().unwrap();
        // The watcher still sees them.
        assert_eq!(summary(&e.check(&BTreeSet::from([root.join("b.txt"), root.join("skip").join("c.conf")]))), [""; 0]);

        // Wider again, with a real change of a file that was covered all the time.
        std::fs::write(root.join("a.conf"), "a=2\n").unwrap();
        let mut e = start(&|_| {});
        let evs = e.scan();
        assert_eq!(summary(&evs).len(), 1, "{:?}", summary(&evs));
        assert!(evs[0].message.contains("a.conf") && evs[0].message.contains("modified"), "{}", evs[0].message);
        assert_eq!((e.state.last.len(), e.state.baseline.len()), (3, 3));
        e.persist().unwrap();

        // With unchanged settings a new and a deleted file are still reported.
        std::fs::write(root.join("new.conf"), "n=1\n").unwrap();
        std::fs::remove_file(root.join("b.txt")).unwrap();
        let mut e = start(&|_| {});
        let evs = summary(&e.scan());
        assert!(evs.len() == 2 && evs.iter().any(|m| m.contains("created")) && evs.iter().any(|m| m.contains("deleted")), "{evs:?}");
    }

    #[test]
    fn state_of_an_older_agent_is_taken_over() {
        let (_d, root, start) = fixture(&[("a.conf", "a=1\n")]);
        let mut e = start(&|_| {});
        e.scan();
        let mut old = serde_json::to_value(&e.state).unwrap();
        old.as_object_mut().unwrap().retain(|k, _| k != "scope" && k != "incomplete");
        util::save_state(&e.state_dir, STATE_FILE, &old).unwrap();
        std::fs::write(root.join("a.conf"), "a=2\n").unwrap();
        assert_eq!(summary(&start(&|_| {}).scan()).len(), 1, "a change while the agent was upgraded is reported");
    }

    #[test]
    fn file_limit_makes_no_false_reports() {
        let (_d, root, start) = fixture(&[("a", "1\n"), ("b", "1\n"), ("c", "1\n"), ("d", "1\n")]);
        let mut e = start(&|c| c.max_files = 2);
        assert_eq!(e.scan().len(), 1);
        assert_eq!(e.state.last.len(), 2);
        assert!(e.problems().unwrap().contains("max_files (2) reached"));
        assert_eq!(summary(&e.scan()), [""; 0]);
        // A change of a file nobody tracks is not a "new file" ...
        let untracked: Vec<PathBuf> = ["a", "b", "c", "d"].iter().map(|n| root.join(n)).filter(|p| e.unknown(&util::path_key(p))).collect();
        std::fs::write(&untracked[0], "2\n").unwrap();
        assert_eq!(summary(&e.check(&BTreeSet::from([untracked[0].clone()]))), [""; 0]);
        // ... and a deletion that makes room for one reports the deletion only.
        let tracked = PathBuf::from(e.state.last.keys().next().unwrap());
        std::fs::remove_file(&tracked).unwrap();
        let mut evs = summary(&e.scan());
        evs.extend(summary(&e.scan()));
        assert!(evs.len() == 1 && evs[0].contains("deleted"), "{evs:?}");
        assert_eq!(e.state.last.len(), 2);
        e.persist().unwrap();
        // A higher limit.
        let mut e = start(&|_| {});
        assert_eq!(summary(&e.scan()), [""; 0]);
        assert_eq!((e.state.last.len(), e.state.incomplete, e.problems()), (3, false, None));
    }

    #[test]
    fn total_text_is_bounded() {
        let text = |c: char| format!("{}{c}\n", format!("{c} ").repeat(49));
        let (_d, root, start) = fixture(&[("a", &text('a')), ("b", &text('b')), ("c", &text('c'))]);
        let mut e = start(&|c| c.max_total_bytes = 250);
        e.scan();
        assert_eq!(e.state.text_bytes(), 200, "baseline and last state share their texts");
        assert!(e.problems().unwrap().contains("max_total_bytes (250) reached; the text of 1 file(s) is not tracked"));
        // Files without text are still compared.
        for (n, c) in [("a", 'x'), ("b", 'y'), ("c", 'z')] {
            std::fs::write(root.join(n), text(c)).unwrap();
        }
        assert_eq!(summary(&e.scan()).len(), 3);
        assert!(e.state.text_bytes() <= 250);
        e.persist().unwrap();

        // Enough room: the missing texts are filled in without a report.
        let mut e = start(&|_| {});
        assert_eq!(summary(&e.scan()), [""; 0]);
        assert!(e.state.last.values().all(|s| s.text.is_some()));
        assert_eq!(e.problems(), None);
        e.persist().unwrap();

        // A lower limit also applies to a state that is loaded.
        let mut e = start(&|c| c.max_total_bytes = 100);
        assert!(e.state.text_bytes() <= 100);
        assert_eq!(summary(&e.scan()), [""; 0]);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_or_replaced_files() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, root, start) = fixture(&[("sub/a", "1\n"), ("b", "1\n")]);
        let mut e = start(&|_| {});
        e.scan();
        // A link or FIFO in place of a file: the file is gone, nothing hangs.
        std::fs::remove_file(root.join("b")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("b")).unwrap();
        let evs = summary(&e.check(&BTreeSet::from([root.join("b")])));
        assert!(evs.len() == 1 && evs[0].contains("deleted"), "{evs:?}");
        // A folder that cannot be read (root can read it anyway).
        std::fs::set_permissions(root.join("sub"), std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(summary(&e.scan()), [""; 0], "unreadable is not deleted");
        std::fs::set_permissions(root.join("sub"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn network_paths_are_refused() {
        let (_d, _root, start) = fixture(&[("a", "1\n")]);
        let mut e = start(&|c| c.paths.push("//host/share".into()));
        e.scan();
        assert_eq!(e.state.last.len(), 1, "the other paths work");
        assert_eq!(e.problems().is_some_and(|p| p.contains(util::REMOTE_PATH)), cfg!(windows));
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
