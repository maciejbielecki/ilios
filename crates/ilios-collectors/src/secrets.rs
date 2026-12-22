//! `agent.secrets` — credentials left in files.
//!
//! Scans configured directories on a schedule and on change for private key
//! blocks, cloud access keys, platform tokens, password/secret assignments
//! (with an entropy gate) and world-readable `.env`-style files. Findings are
//! reported as `configuration/secret_detected` with the path, line, secret
//! type and a salted, non-reversible fingerprint — never the secret itself.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, FileInfo, ModuleKind, ModuleManifest,
    OsFamily, ProbeEnv, Severity,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::util::{self, GlobFilter};
use crate::watch::{self, Debouncer, FsWatcher};

/// Module id.
pub const ID: &str = "agent.secrets";
const STATE_FILE: &str = "secrets_state.json";

/// Typed settings of `agent.secrets`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecretsSettings {
    /// Directories (or files) to scan; env vars expanded.
    pub paths: Vec<String>,
    /// Only files matching one of these globs are scanned (empty = all text files).
    pub include: Vec<String>,
    /// Files/directories to skip.
    pub exclude: Vec<String>,
    /// Larger files are skipped.
    pub max_file_size_bytes: u64,
    /// Upper bound of files read per full scan.
    pub max_files_per_scan: usize,
    /// Full scan period in seconds.
    pub scan_interval_secs: u64,
    /// Re-scan changed files through the native watcher.
    pub watch: bool,
    pub debounce_ms: u64,
    /// Minimum Shannon entropy (bits/char) for generic password/secret assignments.
    pub entropy_threshold: f64,
    /// Minimum length of a generic secret value.
    pub min_secret_length: usize,
    /// Report world-readable `.env`-style files (Unix).
    pub check_env_permissions: bool,
}

impl Default for SecretsSettings {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        SecretsSettings {
            paths: if cfg!(windows) {
                s(&[r"%SystemDrive%\inetpub", r"%SystemDrive%\Users"])
            } else {
                s(&["/etc", "/root", "/home", "/opt", "/srv", "/var/www"])
            },
            include: s(&[
                "**/.env",
                "**/.env.*",
                "**/*.env",
                "**/*.{conf,cfg,config,cnf,ini,json,yaml,yml,toml,xml,properties,pem,key,ppk,tfvars,sh,ps1,py,js,ts,php,rb}",
                "**/id_rsa",
                "**/id_dsa",
                "**/id_ecdsa",
                "**/id_ed25519",
                "**/.npmrc",
                "**/.pypirc",
                "**/.netrc",
                "**/.git-credentials",
                "**/credentials",
            ]),
            exclude: s(&[
                "**/.git/**",
                "**/node_modules/**",
                "**/site-packages/**",
                "**/.cache/**",
                "**/AppData/Local/**",
                "**/*.min.js",
                "/etc/ssh/ssh_host_*",
                "/etc/ssl/private/**",
                "/etc/ssl/certs/**",
            ]),
            max_file_size_bytes: 1024 * 1024,
            max_files_per_scan: 100_000,
            scan_interval_secs: 21_600,
            watch: true,
            debounce_ms: 2000,
            entropy_threshold: 3.0,
            min_secret_length: 8,
            check_env_permissions: true,
        }
    }
}

impl SecretsSettings {
    fn validate(&self) -> Result<GlobFilter, CollectorError> {
        if self.paths.is_empty() {
            return Err(util::config_err(ID, "paths must not be empty"));
        }
        if self.scan_interval_secs == 0 && !self.watch {
            return Err(util::config_err(ID, "scan_interval_secs = 0 requires watch = true"));
        }
        if !(0.0..=8.0).contains(&self.entropy_threshold) {
            return Err(util::config_err(ID, "entropy_threshold must be between 0 and 8"));
        }
        GlobFilter::new(&self.include, &self.exclude).map_err(|e| util::config_err(ID, e))
    }
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

struct Detector {
    kind: &'static str,
    label: &'static str,
    re: Regex,
    /// Capture group holding the secret value (0 = whole match).
    group: usize,
    severity: Severity,
    /// Apply the entropy/placeholder gate.
    gated: bool,
}

fn det(kind: &'static str, label: &'static str, re: &str, group: usize, severity: Severity, gated: bool) -> Detector {
    // Patterns are compile-time constants covered by tests.
    #[allow(clippy::unwrap_used)]
    let re = Regex::new(re).unwrap();
    Detector { kind, label, re, group, severity, gated }
}

static DETECTORS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    use Severity::*;
    vec![
        det(
            "private_key",
            "private key",
            r"(?s)-----BEGIN ((?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY( BLOCK)?-----|\z)",
            0,
            High,
            false,
        ),
        det("aws_access_key_id", "AWS access key id", r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b", 1, High, false),
        det(
            "aws_secret_access_key",
            "AWS secret access key",
            r#"(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b"#,
            1,
            High,
            false,
        ),
        det("azure_storage_key", "Azure storage account key", r"(?i)AccountKey=([A-Za-z0-9+/]{86,88}={0,2})", 1, High, false),
        det("gcp_api_key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", 1, High, false),
        det(
            "github_token",
            "GitHub token",
            r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b",
            1,
            High,
            false,
        ),
        det("gitlab_token", "GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", 1, High, false),
        det("slack_token", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9-]{10,})\b", 1, High, false),
        det(
            "slack_webhook",
            "Slack webhook URL",
            r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)",
            1,
            Medium,
            false,
        ),
        det("stripe_key", "Stripe live key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{24,})\b", 1, High, false),
        det("anthropic_key", "Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{20,})", 1, High, false),
        det("openai_key", "OpenAI API key", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})", 1, High, false),
        det("npm_token", "npm token", r"\b(npm_[A-Za-z0-9]{36})\b", 1, High, false),
        det("telegram_bot_token", "Telegram bot token", r"\b(\d{8,10}:AA[0-9A-Za-z_\-]{33})\b", 1, Medium, false),
        det("jwt", "JSON web token", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", 1, Medium, false),
        det(
            "url_credentials",
            "credentials in URL",
            r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@'\x22]+:([^/\s@'\x22]{3,})@[^\s/'\x22]+",
            1,
            Medium,
            true,
        ),
        det(
            "password_assignment",
            "password/secret assignment",
            r#"(?i)\b[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret|auth[_\-]?key)[a-z0-9_.\-]*["']?\s*(?::=|=>|[:=])\s*["']?([^\s"',;<>]{1,512})"#,
            1,
            Medium,
            true,
        ),
    ]
});

const PLACEHOLDERS: &[&str] = &[
    "changeme",
    "change_me",
    "password",
    "secret",
    "example",
    "xxxx",
    "****",
    "your_",
    "your-",
    "<",
    "placeholder",
    "dummy",
    "redacted",
    "null",
    "none",
    "true",
    "false",
    "todo",
    "replace",
    "insert",
    "sample",
    "test",
    "*****",
];

fn looks_like_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.starts_with('$')
        || l.starts_with('%')
        || l.starts_with("{{")
        || l.starts_with("${")
        || l.contains("env(")
        || l.chars().all(|c| c == l.chars().next().unwrap_or('x'))
        || PLACEHOLDERS.iter().any(|p| l.contains(p))
}

/// One finding. `secret` is kept in memory only to compute the fingerprint.
#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: &'static str,
    pub label: &'static str,
    pub line: usize,
    pub severity: Severity,
    secret: String,
}

impl Finding {
    /// Salted SHA-256 fingerprint prefix (16 hex chars).
    pub fn fingerprint(&self, salt: &str) -> String {
        let h = util::sha256_hex(format!("{salt}\x00{}\x00{}", self.kind, self.secret).as_bytes());
        h[..16].to_string()
    }
}

/// Line number (1-based) of a byte offset.
fn line_of(starts: &[usize], off: usize) -> usize {
    match starts.binary_search(&off) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

/// Scan text for secrets.
pub fn scan_text(text: &str, entropy_threshold: f64, min_len: usize) -> Vec<Finding> {
    let mut starts = vec![0usize];
    starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    let mut out: Vec<Finding> = Vec::new();
    let mut covered: Vec<(usize, usize)> = Vec::new();
    for d in DETECTORS.iter() {
        for caps in d.re.captures_iter(text) {
            let Some(m) = caps.get(d.group) else { continue };
            let whole = caps.get(0).map(|m| (m.start(), m.end())).unwrap_or((m.start(), m.end()));
            // a more specific detector already claimed this span
            if covered.iter().any(|&(s, e)| whole.0 < e && s < whole.1) {
                continue;
            }
            let v = m.as_str();
            if d.gated && (v.len() < min_len || looks_like_placeholder(v) || util::shannon_entropy(v) < entropy_threshold) {
                continue;
            }
            covered.push(whole);
            out.push(Finding {
                kind: d.kind,
                label: d.label,
                line: line_of(&starts, whole.0),
                severity: d.severity,
                secret: v.to_string(),
            });
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

static ASSIGN_ANY: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    Regex::new(
        r#"(?i)(\b[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret|auth[_\-]?key|credential)[a-z0-9_.\-]*["']?\s*(?::=|=>|[:=]|\s)\s*["']?)([^\s"'#,;]+)"#,
    )
    .unwrap()
});

/// Redact every secret-looking value in `text` (aggressive: assignments to
/// secret-named keys are redacted regardless of entropy). Used for diffs.
pub fn redact_secrets(text: &str) -> String {
    let mut s = text.to_string();
    for d in DETECTORS.iter() {
        if d.gated {
            continue;
        }
        s = d.re.replace_all(&s, format!("[REDACTED:{}]", d.kind).as_str()).into_owned();
    }
    s = ASSIGN_ANY.replace_all(&s, "${1}[REDACTED]").into_owned();
    // URL credentials
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        #[allow(clippy::unwrap_used)]
        Regex::new(r"(?i)(://[^/\s:@]+:)[^/\s@]+@").unwrap()
    });
    URL.replace_all(&s, "${1}[REDACTED]@").into_owned()
}

fn is_env_style(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    name == ".env" || name.starts_with(".env.") || name.ends_with(".env")
}

// ---------------------------------------------------------------------------
// Scanner state
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    salt: String,
    /// path → set of `kind:fingerprint`.
    findings: BTreeMap<String, BTreeSet<String>>,
}

struct Scanner {
    cfg: SecretsSettings,
    filter: GlobFilter,
    roots: Vec<PathBuf>,
    /// Configured paths that are not scanned, with the reason.
    refused: BTreeMap<String, String>,
    state: State,
    state_dir: PathBuf,
    errors: BTreeMap<String, String>,
    truncated: bool,
}

/// A finding ready to be emitted.
struct Report {
    path: PathBuf,
    finding: Finding,
    fp: String,
    meta: Option<util::FileMeta>,
}

impl Scanner {
    fn new(cfg: SecretsSettings, state_dir: PathBuf) -> Result<Self, CollectorError> {
        let filter = cfg.validate()?;
        let mut refused = BTreeMap::new();
        let roots = util::local_roots(&cfg.paths, &mut refused);
        let mut state: State = util::load_state(&state_dir, STATE_FILE).unwrap_or_default();
        if state.salt.is_empty() {
            state.salt = hex::encode(rand::random::<[u8; 32]>());
        }
        Ok(Scanner { cfg, filter, roots, refused, state, state_dir, errors: BTreeMap::new(), truncated: false })
    }

    fn persist(&self) -> std::io::Result<()> {
        util::save_state(&self.state_dir, STATE_FILE, &self.state)
    }

    fn in_scope(&self, p: &Path) -> bool {
        self.roots.iter().any(|r| util::is_under(p, r)) && !util::is_under(p, &self.state_dir)
    }

    /// Scan one file; returns new findings (not previously reported).
    fn scan_file(&mut self, path: &Path) -> Vec<Report> {
        let key = util::path_key(path);
        let meta = match util::file_meta(path) {
            Ok(m) if !m.is_dir && !m.is_symlink => m,
            Ok(_) => return Vec::new(),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    self.state.findings.remove(&key);
                } else {
                    self.errors.insert(key, e.to_string());
                }
                return Vec::new();
            }
        };
        if !self.filter.allows(path) || meta.size > self.cfg.max_file_size_bytes {
            self.state.findings.remove(&key);
            return Vec::new();
        }
        let mut data = Vec::new();
        // one byte more than allowed: the file may have grown since
        let read = util::open_regular(path).and_then(|f| f.take(self.cfg.max_file_size_bytes.saturating_add(1)).read_to_end(&mut data));
        match read {
            Ok(n) if n as u64 > self.cfg.max_file_size_bytes => {
                self.state.findings.remove(&key);
                return Vec::new();
            }
            Ok(_) => {}
            Err(e) if util::is_not_regular(&e) => {
                self.state.findings.remove(&key);
                return Vec::new();
            }
            Err(e) => {
                self.errors.insert(key, e.to_string());
                return Vec::new();
            }
        }
        let mut findings = Vec::new();
        if !data[..data.len().min(8192)].contains(&0) {
            let text = String::from_utf8_lossy(&data);
            findings = scan_text(&text, self.cfg.entropy_threshold, self.cfg.min_secret_length);
        }
        if self.cfg.check_env_permissions && cfg!(unix) && meta.world_readable && is_env_style(path) {
            findings.push(Finding {
                kind: "world_readable_env_file",
                label: "world-readable .env file",
                line: 0,
                severity: Severity::Medium,
                secret: key.clone(),
            });
        }
        let mut current = BTreeSet::new();
        let mut reports = Vec::new();
        let prev = self.state.findings.get(&key).cloned().unwrap_or_default();
        for f in findings {
            let fp = f.fingerprint(&self.state.salt);
            let id = format!("{}:{fp}", f.kind);
            if current.insert(id.clone()) && !prev.contains(&id) {
                reports.push(Report { path: path.to_path_buf(), finding: f, fp, meta: Some(meta.clone()) });
            }
        }
        if current.is_empty() {
            self.state.findings.remove(&key);
        } else {
            self.state.findings.insert(key, current);
        }
        reports
    }

    fn full_scan(&mut self) -> Vec<Report> {
        self.errors.clear();
        self.truncated = false;
        let mut reports = Vec::new();
        let mut seen = BTreeSet::new();
        let mut count = 0usize;
        let roots = self.roots.clone();
        for root in &roots {
            let filter = self.filter.clone();
            let state_dir = self.state_dir.clone();
            let it = walkdir::WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| e.depth() == 0 || (!filter.excludes(e.path()) && !util::is_under(e.path(), &state_dir)));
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
                count += 1;
                if count > self.cfg.max_files_per_scan {
                    self.truncated = true;
                    break;
                }
                seen.insert(util::path_key(entry.path()));
                reports.extend(self.scan_file(entry.path()));
            }
        }
        if !self.truncated {
            self.state.findings.retain(|k, _| seen.contains(k));
        }
        reports
    }

    fn event(&self, r: &Report) -> Event {
        let f = &r.finding;
        let path = util::path_key(&r.path);
        let msg = if f.line > 0 { format!("{} found in {}:{}", f.label, path, f.line) } else { format!("{} at {}", f.label, path) };
        let mut info = FileInfo { path: path.clone(), ..Default::default() };
        if let Some(m) = &r.meta {
            info.size = Some(m.size);
            info.mode = m.mode.clone();
            info.owner = m.owner.clone();
            info.mtime = m.mtime;
        }
        let mut ev = Event::new(ID, EventCategory::Configuration, "secret_detected")
            .severity(f.severity)
            .message(msg)
            .file(info)
            .source(EventSource { kind: "file".into(), name: Some(path), ..Default::default() })
            .field("secret.type", f.kind)
            .field("secret.fingerprint", r.fp.clone())
            .tag("secret")
            .tag(f.kind);
        if f.line > 0 {
            ev = ev.field("secret.line", f.line);
        }
        if r.meta.as_ref().is_some_and(|m| m.world_readable) {
            ev = ev.tag("world_readable");
        }
        ev
    }
}

/// The `agent.secrets` collector.
#[derive(Debug, Default)]
pub struct SecretsCollector;

#[async_trait]
impl Collector for SecretsCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Secrets detection",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "Finds private keys, cloud/platform tokens, hard-coded passwords and world-readable .env files; \
             reports a salted fingerprint, never the secret.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.capabilities = ["secrets.scan", "secrets.realtime", "secrets.env_permissions"].iter().map(|s| s.to_string()).collect();
        m.permissions = vec!["read:configured paths".into()];
        let strs = json!({"type": "array", "items": {"type": "string"}});
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "include": strs.clone(),
                "exclude": strs,
                "max_file_size_bytes": {"type": "integer", "minimum": 1, "default": 1048576},
                "max_files_per_scan": {"type": "integer", "minimum": 1, "default": 100000},
                "scan_interval_secs": {"type": "integer", "minimum": 0, "default": 21600},
                "watch": {"type": "boolean", "default": true},
                "debounce_ms": {"type": "integer", "minimum": 0, "default": 2000},
                "entropy_threshold": {"type": "number", "minimum": 0, "maximum": 8, "default": 3.0},
                "min_secret_length": {"type": "integer", "minimum": 1, "default": 8},
                "check_env_permissions": {"type": "boolean", "default": true}
            }
        });
        let d = SecretsSettings::default();
        m.default_settings = json!({
            "paths": d.paths, "include": d.include, "exclude": d.exclude,
            "max_file_size_bytes": d.max_file_size_bytes, "max_files_per_scan": d.max_files_per_scan,
            "scan_interval_secs": d.scan_interval_secs, "watch": d.watch, "debounce_ms": d.debounce_ms,
            "entropy_threshold": d.entropy_threshold, "min_secret_length": d.min_secret_length,
            "check_env_permissions": d.check_env_permissions
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: SecretsSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("secrets.scan", e.to_string())],
        };
        let mut denied = Vec::new();
        let mut ok = 0;
        for p in &cfg.paths {
            let e = util::expand_env(p);
            match util::check_local(&e).and_then(|()| util::probe_readable(Path::new(&e)).map_err(|e| e.to_string())) {
                Ok(true) => ok += 1,
                Ok(false) => {}
                Err(why) => denied.push(format!("{e} ({why})")),
            }
        }
        vec![
            if ok == 0 && !denied.is_empty() {
                Capability::unavailable("secrets.scan", format!("no configured path readable: {}", denied.join(", ")))
            } else if !denied.is_empty() {
                Capability::limited("secrets.scan", "regex+entropy", format!("unreadable: {}", denied.join(", "))).privileged()
            } else if ok == 0 {
                Capability::limited("secrets.scan", "regex+entropy", "none of the configured paths exists on this host")
            } else {
                Capability::supported("secrets.scan", "regex+entropy")
            },
            if cfg.watch {
                Capability::supported("secrets.realtime", watch::mechanism())
            } else {
                Capability::unavailable("secrets.realtime", "disabled by settings (watch = false)")
            },
            if cfg!(unix) {
                Capability::supported("secrets.env_permissions", "stat")
            } else {
                Capability::unavailable(
                    "secrets.env_permissions",
                    "world-readable detection needs ACL inspection on Windows (not implemented in the cross-platform module)",
                )
            },
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: SecretsSettings = util::parse_settings(ID, &ctx.settings)?;
        let interval = (cfg.scan_interval_secs > 0).then(|| Duration::from_secs(cfg.scan_interval_secs));
        let debounce = Duration::from_millis(cfg.debounce_ms);
        let scanner = Scanner::new(cfg, ctx.state_dir.clone())?;
        let mut watcher = if scanner.cfg.watch {
            match FsWatcher::start(&scanner.roots, true) {
                Ok(w) => Some(w),
                Err(e) => {
                    ctx.health.error(format!("watcher unavailable: {e}"));
                    None
                }
            }
        } else {
            None
        };
        let mut scanner = scanner;
        let mut deb = Debouncer::new(debounce);
        let mut next_scan = Some(tokio::time::Instant::now());
        loop {
            if watcher.as_ref().is_some_and(|w| w.take_overflow()) {
                next_scan = Some(tokio::time::Instant::now());
            }
            tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(()),
                msg = async { match watcher.as_mut() { Some(w) => w.recv().await, None => std::future::pending().await } } => {
                    match msg {
                        Some(c) => deb.push(c),
                        None => watcher = None,
                    }
                }
                _ = watch::sleep_until_opt(deb.deadline()) => {
                    let (mut paths, renames) = deb.take();
                    for (a, b) in renames { paths.insert(a); paths.insert(b); }
                    let (s, reports) = run_blocking(scanner, move |s| {
                        let mut out = Vec::new();
                        let scoped: Vec<_> = paths.into_iter().filter(|p| s.in_scope(p)).collect();
                        for p in scoped {
                            out.extend(s.scan_file(&p));
                        }
                        out
                    }).await?;
                    scanner = s;
                    emit(&ctx, &scanner, &reports).await?;
                }
                _ = watch::sleep_until_opt(next_scan) => {
                    let (s, reports) = run_blocking(scanner, |s| s.full_scan()).await?;
                    scanner = s;
                    emit(&ctx, &scanner, &reports).await?;
                    let mut problems: Vec<String> = scanner.refused.iter().map(|(p, e)| format!("{p}: {e}")).collect();
                    if !scanner.errors.is_empty() {
                        let ex: Vec<_> = scanner.errors.iter().take(3).map(|(p, e)| format!("{p}: {e}")).collect();
                        problems.push(format!("{} path(s) unreadable (e.g. {})", scanner.errors.len(), ex.join("; ")));
                    }
                    if scanner.truncated {
                        problems.push(format!("max_files_per_scan ({}) reached", scanner.cfg.max_files_per_scan));
                    }
                    if problems.is_empty() { ctx.health.healthy() } else { ctx.health.degraded(problems.join(" | ")) }
                    next_scan = interval.map(|d| tokio::time::Instant::now() + d);
                }
            }
        }
    }
}

async fn run_blocking<R: Send + 'static>(
    mut s: Scanner,
    f: impl FnOnce(&mut Scanner) -> R + Send + 'static,
) -> Result<(Scanner, R), CollectorError> {
    tokio::task::spawn_blocking(move || {
        let r = f(&mut s);
        (s, r)
    })
    .await
    .map_err(CollectorError::other)
}

async fn emit(ctx: &CollectorContext, s: &Scanner, reports: &[Report]) -> Result<(), CollectorError> {
    for r in reports {
        ctx.sink.emit(s.event(r)).await?;
    }
    if let Err(e) = s.persist() {
        ctx.health.error(format!("cannot persist state: {e}"));
    }
    Ok(())
}

const DOCS: &str = r#"# Secrets detection (`agent.secrets`)

Scans text files under `paths` (filtered by `include`/`exclude`, at most
`max_file_size_bytes` each) every `scan_interval_secs` and, with `watch`,
whenever a file changes. Detectors:

* private key blocks (RSA/DSA/EC/OpenSSH/PGP/encrypted PKCS#8)
* AWS access key ids and secret keys, Azure storage keys, Google API keys
* GitHub, GitLab, Slack (tokens and webhooks), Stripe live, npm, Telegram,
  OpenAI and Anthropic API keys, JWTs
* credentials embedded in URLs and `password|secret|token|api_key… = value`
  assignments, gated by `min_secret_length`, a placeholder filter and
  `entropy_threshold` (Shannon bits/char)
* world-readable `.env`, `.env.*`, `*.env` files (Unix)

Each finding is one `configuration/secret_detected` event with `file.path`,
`fields.secret.type`, `fields.secret.line` and `fields.secret.fingerprint`
(first 16 hex chars of SHA-256 over a per-agent random salt, the type and the
value). **The secret value is never emitted** — not in `message`, `fields`
or `raw`. Findings are de-duplicated across scans and restarts through the
state directory; a finding that disappears and comes back is reported again.

Host keys in `/etc/ssh/ssh_host_*` and `/etc/ssl/private` are excluded by
default because keys are expected there.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detectors_table() {
        let fake_aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
        let cases: Vec<(String, Option<&str>)> = vec![
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----".into(), Some("private_key")),
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----".into(), Some("private_key")),
            ("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----".into(), None),
            (format!("aws_access_key_id = {fake_aws}"), Some("aws_access_key_id")),
            ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(), Some("aws_secret_access_key")),
            (format!("token: ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"), Some("github_token")),
            (format!("x = glpat-{}", "Ab3dEf6hIj9kLm2nOp5q"), Some("gitlab_token")),
            (format!("SLACK={}", "xoxb-123456789012-abcdefABCDEF"), Some("slack_token")),
            // Assembled at run time so the source holds no literal a secret scanner would flag.
            (format!("k=sk_live_{}", "4eC39HqLyjWDarjtT1zdp7dc"), Some("stripe_key")),
            (format!("key: AIza{}", "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"), Some("gcp_api_key")),
            ("DB_PASSWORD=Xk9#mQ2$vL7pR4wZ".into(), Some("password_assignment")),
            ("DB_PASSWORD=changeme".into(), None),
            ("password = ${DB_PASSWORD}".into(), None),
            ("password: aaaaaaaaaaaa".into(), None),
            ("api_key = short".into(), None),
            ("postgres://app:S3cr3tPassw0rd!@db:5432/app".into(), Some("url_credentials")),
            ("https://example.com/path".into(), None),
            ("just a normal config line".into(), None),
        ];
        for (text, want) in cases {
            let got = scan_text(&text, 3.0, 8);
            assert_eq!(got.first().map(|f| f.kind), want, "{text}");
        }
    }

    #[test]
    fn line_numbers_and_fingerprints() {
        let text = "a=1\nb=2\nDB_PASSWORD=Xk9#mQ2$vL7pR4wZ\n";
        let f = scan_text(text, 3.0, 8);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, 3);
        let fp1 = f[0].fingerprint("salt1");
        assert_eq!(fp1.len(), 16);
        assert_ne!(fp1, f[0].fingerprint("salt2"));
        assert!(!fp1.contains("Xk9"));
    }

    #[test]
    fn redaction_removes_values() {
        let t = "password = hunter2\nurl=https://u:p4ss@host/x\nkey=AKIAIOSFODNN7EXAMPLE\nport = 5432";
        let r = redact_secrets(t);
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains("p4ss"), "{r}");
        assert!(!r.contains("AKIAIOSFODNN7EXAMPLE"), "{r}");
        assert!(r.contains("port = 5432"));
    }

    #[test]
    fn settings() {
        let m = SecretsCollector.manifest();
        m.validate().unwrap();
        let d: SecretsSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        assert!(util::parse_settings::<SecretsSettings>(ID, &json!({"pathz": []})).is_err());
    }
}
