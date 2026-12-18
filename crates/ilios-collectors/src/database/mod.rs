//! `agent.database` — database security from audit and server logs.
//!
//! The core of the module is engine independent: it tails log files
//! (rotation aware, persisted offsets), groups multi-line records and hands
//! each record to a [`DatabaseAdapter`]. Adapters turn records into
//! [`DbAuditRecord`]s; the module classifies statements into the event
//! vocabulary (`db_login_failed`, `db_user_create`, `db_permission_change`,
//! `db_schema_change`, `db_admin_operation`, `db_bulk_read`, `db_query` …),
//! adds unusual-query tags and masks literal values.
//!
//! New engines are added by implementing [`DatabaseAdapter`] and listing it
//! in [`adapters`]; nothing else changes.

pub mod mongodb;
pub mod mssql;
pub mod mysql;
pub mod postgres;
pub mod sql;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ilios_core::{
    Actor, AuthInfo, Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleKind,
    ModuleManifest, NetworkInfo, OsFamily, Outcome, ProbeEnv, Severity,
};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;

use crate::logparse::Multiline;
use crate::tail::{Cursor, EncodingSetting, FileSet};
use crate::util;

/// Module id.
pub const ID: &str = "agent.database";
const STATE_FILE: &str = "database_cursors.json";

/// What a database log record describes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RecordKind {
    /// A SQL statement / database command (see `statement`).
    Statement,
    /// Failed authentication.
    LoginFailed,
    /// Successful authentication (not emitted; kept for completeness).
    LoginSuccess,
    /// Connection / disconnection bookkeeping (not emitted).
    Connection,
    /// Administrative server message (configuration change, backup, start/stop…).
    AdminMessage,
    /// A permission error (e.g. `permission denied for table`).
    PermissionDenied,
    /// Anything else (ignored).
    #[default]
    Other,
}

/// Normalized database audit record produced by an adapter.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DbAuditRecord {
    pub ts: Option<DateTime<Utc>>,
    pub kind: RecordKind,
    pub user: Option<String>,
    pub database: Option<String>,
    /// Client address (`ip` or `ip:port`).
    pub client: Option<String>,
    pub application: Option<String>,
    /// Raw statement text (masked by the module before it is emitted).
    pub statement: Option<String>,
    /// Adapter-provided command (e.g. pgaudit class/command, MongoDB command).
    pub command: Option<String>,
    pub object: Option<String>,
    pub rows: Option<u64>,
    pub session: Option<String>,
    pub duration_ms: Option<f64>,
    /// Failure reason / error text.
    pub reason: Option<String>,
    /// For `AdminMessage`/`Statement` from non-SQL engines: a fixed action.
    pub action_override: Option<&'static str>,
    pub severity_hint: Option<Severity>,
    /// Extra tags from the adapter.
    pub tags: Vec<&'static str>,
    /// Authentication mechanism, when known.
    pub mechanism: Option<String>,
}

/// A database engine adapter.
pub trait DatabaseAdapter: Send + Sync {
    /// Engine id used in settings (`postgresql`, `mysql`, `mssql`, `mongodb`).
    fn id(&self) -> &'static str;
    /// Human-readable engine name.
    fn name(&self) -> &'static str;
    /// Default log file globs on the current OS.
    fn default_log_locations(&self) -> Vec<String>;
    /// Regex matching the first line of a record (multi-line grouping).
    fn record_start(&self) -> Regex;
    /// Parse one record; `None` when the record is irrelevant or unparsable.
    fn parse(&self, record: &str) -> Option<DbAuditRecord>;
}

/// The adapter registry. Add new engines here.
pub fn adapters() -> Vec<Arc<dyn DatabaseAdapter>> {
    vec![Arc::new(postgres::Postgres), Arc::new(mysql::Mysql::default()), Arc::new(mssql::Mssql), Arc::new(mongodb::Mongodb)]
}

/// Find an adapter by id (aliases: `postgres`, `mariadb`, `sqlserver`, `mongo`).
pub fn adapter(id: &str) -> Option<Arc<dyn DatabaseAdapter>> {
    let id = match id.to_ascii_lowercase().as_str() {
        "postgres" | "pg" => "postgresql".to_string(),
        "mariadb" => "mysql".to_string(),
        "sqlserver" | "mssqlserver" => "mssql".to_string(),
        "mongo" => "mongodb".to_string(),
        o => o.to_string(),
    };
    adapters().into_iter().find(|a| a.id() == id)
}

/// Split one CSV line/record (`"` quoting with `""` escapes, or `'` quoting
/// with backslash escapes when `quote = '\''`).
pub fn split_csv(s: &str, quote: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if inq {
            if quote == '\'' && c == '\\' {
                if let Some(n) = it.next() {
                    cur.push(n);
                }
            } else if c == quote {
                if it.peek() == Some(&quote) {
                    cur.push(quote);
                    it.next();
                } else {
                    inq = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == quote {
            inq = true;
        } else if c == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Strip a quoted identifier: `"bob"` / `'bob'` / `` `bob` ``.
pub fn unquote(s: &str) -> String {
    s.trim().trim_matches(['"', '\'', '`']).to_string()
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim).filter(|s| !s.is_empty() && *s != "[unknown]" && *s != "-").map(str::to_string)
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// Typed settings of `agent.database`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DbSettings {
    /// Explicit sources. When empty and `auto_discover` is set, every engine
    /// whose default log locations exist on this host is monitored.
    pub sources: Vec<DbSource>,
    pub auto_discover: bool,
    /// Replace literal values in statements with `?` (passwords are always redacted).
    pub mask_literals: bool,
    /// Fraction (0..=1) of ordinary `db_query` statements to emit.
    pub query_sample_rate: f64,
    /// Tables whose unbounded `SELECT` counts as a bulk read (`schema.table` or `table`).
    pub sensitive_tables: Vec<String>,
    /// Logged row counts at or above this are bulk reads (0 = off).
    pub bulk_row_threshold: u64,
    /// Client application names of dump tools (bulk reads).
    pub dump_applications: Vec<String>,
    pub max_statement_length: usize,
    pub poll_interval_ms: u64,
    pub glob_refresh_secs: u64,
}

/// One database log source.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbSource {
    /// `postgresql`, `mysql` (MariaDB too), `mssql`, `mongodb`.
    pub engine: String,
    /// Log file globs; empty = the adapter's default locations.
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Start new files at the end (default) or the beginning.
    #[serde(default = "yes")]
    pub start_at_end: bool,
    #[serde(default)]
    pub encoding: EncodingSetting,
}

fn yes() -> bool {
    true
}

impl Default for DbSettings {
    fn default() -> Self {
        DbSettings {
            sources: Vec::new(),
            auto_discover: true,
            mask_literals: true,
            query_sample_rate: 0.0,
            sensitive_tables: Vec::new(),
            bulk_row_threshold: 10_000,
            dump_applications: [
                "pg_dump",
                "pg_dumpall",
                "mysqldump",
                "mysqlpump",
                "mydumper",
                "mongodump",
                "mongoexport",
                "bcp",
                "sqlpackage",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            max_statement_length: 4096,
            poll_interval_ms: 1000,
            glob_refresh_secs: 30,
        }
    }
}

impl DbSettings {
    fn validate(&self) -> Result<(), CollectorError> {
        if !(0.0..=1.0).contains(&self.query_sample_rate) {
            return Err(util::config_err(ID, "query_sample_rate must be between 0 and 1"));
        }
        if self.poll_interval_ms < 50 {
            return Err(util::config_err(ID, "poll_interval_ms must be >= 50"));
        }
        for (i, s) in self.sources.iter().enumerate() {
            if adapter(&s.engine).is_none() {
                let ids: Vec<_> = adapters().iter().map(|a| a.id()).collect();
                return Err(util::config_err(ID, format!("sources[{i}]: unknown engine {:?} (known: {})", s.engine, ids.join(", "))));
            }
            FileSet::new(&s.paths, &s.exclude, true, s.encoding, 65536).map_err(|e| util::config_err(ID, format!("sources[{i}]: {e}")))?;
        }
        Ok(())
    }

    fn classify_cfg(&self) -> sql::ClassifyCfg {
        sql::ClassifyCfg {
            sensitive_tables: self.sensitive_tables.iter().map(|t| t.to_ascii_lowercase()).collect(),
            bulk_row_threshold: self.bulk_row_threshold,
            dump_applications: self.dump_applications.iter().map(|t| t.to_ascii_lowercase()).collect(),
        }
    }

    /// Effective sources (explicit, or auto-discovered).
    pub fn effective_sources(&self) -> Vec<DbSource> {
        if !self.sources.is_empty() || !self.auto_discover {
            return self.sources.clone();
        }
        adapters()
            .into_iter()
            .filter_map(|a| {
                let paths = a.default_log_locations();
                let mut fs = FileSet::new(&paths, &[], true, EncodingSetting::Auto, 65536).ok()?;
                (!fs.matching().is_empty()).then(|| DbSource {
                    engine: a.id().to_string(),
                    paths,
                    exclude: Vec::new(),
                    start_at_end: true,
                    encoding: EncodingSetting::Auto,
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Record → event
// ---------------------------------------------------------------------------

/// Turns adapter records into events (classification, masking, sampling).
pub struct Classifier {
    cfg: DbSettings,
    ccfg: sql::ClassifyCfg,
    sample_acc: f64,
}

impl Classifier {
    pub fn new(cfg: DbSettings) -> Self {
        let ccfg = cfg.classify_cfg();
        Classifier { cfg, ccfg, sample_acc: 0.0 }
    }

    fn mask(&self, s: &str) -> String {
        let s = if self.cfg.mask_literals { sql::mask_literals(s) } else { sql::redact_passwords(s) };
        util::truncate(&s, self.cfg.max_statement_length)
    }

    /// Build the event for a record, or `None` when it is not reported.
    pub fn event(
        &mut self,
        engine: &dyn DatabaseAdapter,
        rec: DbAuditRecord,
        raw: &str,
        privacy: &ilios_core::PrivacyPolicy,
    ) -> Option<Event> {
        let (action, mut sev, mut tags, command) = match rec.kind {
            RecordKind::LoginFailed => ("db_login_failed", Severity::Medium, Vec::new(), None),
            RecordKind::AdminMessage => (
                rec.action_override.unwrap_or("db_admin_operation"),
                rec.severity_hint.unwrap_or(Severity::Low),
                Vec::new(),
                rec.command.clone(),
            ),
            RecordKind::PermissionDenied => ("db_query", Severity::Low, vec!["permission_denied"], rec.command.clone()),
            RecordKind::Statement => {
                let stmt = rec.statement.as_deref().unwrap_or("");
                let c = sql::classify(stmt, rec.application.as_deref(), rec.rows, &self.ccfg);
                let (action, sev) = match rec.action_override {
                    Some(a) => (a, rec.severity_hint.unwrap_or(c.severity).max(c.severity)),
                    None => (c.action, c.severity),
                };
                let cmd = rec.command.clone().or_else(|| (!c.command.is_empty()).then(|| c.command.clone()));
                (action, sev, c.tags, cmd)
            }
            RecordKind::LoginSuccess | RecordKind::Connection | RecordKind::Other => return None,
        };
        for t in &rec.tags {
            if !tags.contains(t) {
                tags.push(t);
            }
        }
        if rec.tags.contains(&"sqli_suspected") {
            sev = sev.max(Severity::High);
        }
        if let Some(h) = rec.severity_hint {
            sev = sev.max(h);
        }
        if action == "db_query" && tags.is_empty() {
            // ordinary statements are sampled
            self.sample_acc += self.cfg.query_sample_rate;
            if self.sample_acc < 1.0 {
                return None;
            }
            self.sample_acc -= 1.0;
        }
        let who = rec.user.clone().unwrap_or_else(|| "?".into());
        let db = rec.database.clone().map(|d| format!(" on {d}")).unwrap_or_default();
        let msg = match action {
            "db_login_failed" => format!(
                "{}: failed login for {who}{}{}",
                engine.name(),
                rec.client.as_ref().map(|c| format!(" from {c}")).unwrap_or_default(),
                rec.reason.as_ref().map(|r| format!(" ({})", util::truncate(r, 200))).unwrap_or_default()
            ),
            _ => format!(
                "{}: {} by {who}{db}",
                engine.name(),
                command.clone().or_else(|| rec.reason.clone()).unwrap_or_else(|| action.to_string())
            ),
        };
        let mut ev = Event::new(ID, EventCategory::Database, action)
            .severity(sev)
            .outcome(if action == "db_login_failed" || rec.kind == RecordKind::PermissionDenied {
                Outcome::Failure
            } else {
                Outcome::Unknown
            })
            .message(util::truncate(&msg, privacy.max_field_len))
            .source(EventSource { kind: "file".into(), provider: Some(engine.id().into()), ..Default::default() })
            .field("db.engine", engine.id())
            .field("db.statement_class", statement_class(action, rec.statement.as_deref()));
        if let Some(ts) = rec.ts {
            ev = ev.at(ts.min(Utc::now()));
        }
        let ip = rec.client.as_deref().map(client_ip);
        if let Some(u) = &rec.user {
            ev = ev.actor(Actor { user: Some(u.clone()), ..Default::default() }).field("db.user", u.clone());
        }
        if action == "db_login_failed" {
            ev = ev.auth(AuthInfo {
                user: rec.user.clone(),
                method: rec.mechanism.clone(),
                service: Some(engine.id().into()),
                src_ip: ip.clone(),
                reason: rec.reason.as_ref().map(|r| util::truncate(r, 512)),
                ..Default::default()
            });
        }
        if let Some(ip) = ip {
            ev = ev.network(NetworkInfo { src_ip: Some(ip), direction: Some("inbound".into()), ..Default::default() });
        }
        let opt = |e: Event, k: &str, v: &Option<String>| match v {
            Some(v) => e.field(k, v.clone()),
            None => e,
        };
        ev = opt(ev, "db.database", &rec.database);
        ev = opt(ev, "db.client", &rec.client);
        ev = opt(ev, "db.application", &rec.application);
        ev = opt(ev, "db.command", &command);
        ev = opt(ev, "db.object", &rec.object);
        ev = opt(ev, "db.session", &rec.session);
        if let Some(r) = &rec.reason
            && action != "db_login_failed"
        {
            ev = ev.field("db.error", util::truncate(r, 512));
        }
        if let Some(s) = &rec.statement {
            ev = ev.field("db.statement", self.mask(s));
            ev = ev.field("db.literals_masked", self.cfg.mask_literals);
        }
        if let Some(r) = rec.rows {
            ev = ev.field("db.rows", r);
        }
        if let Some(d) = rec.duration_ms {
            ev = ev.field("db.duration_ms", d);
        }
        for t in tags {
            ev = ev.tag(t);
        }
        // raw records contain unmasked literals: only with raw collection on and masking off
        if privacy.collect_raw && !self.cfg.mask_literals {
            ev = ev.raw(util::truncate(&sql::redact_passwords(raw), privacy.max_field_len));
        }
        Some(ev)
    }
}

/// Coarse statement class used by detection rules: `auth`, `dcl`, `ddl`,
/// `admin`, `read`, `write` or `other`.
pub fn statement_class(action: &str, statement: Option<&str>) -> &'static str {
    match action {
        "db_login_failed" => "auth",
        "db_user_create" | "db_user_delete" | "db_permission_change" => "dcl",
        "db_schema_change" => "ddl",
        "db_admin_operation" => "admin",
        "db_bulk_read" => "read",
        _ => {
            let first = statement
                .unwrap_or("")
                .trim_start_matches(|c: char| c.is_whitespace() || c == '(')
                .split(|c: char| !c.is_ascii_alphabetic())
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            match first.as_str() {
                "select" | "with" | "show" | "find" | "aggregate" | "count" | "distinct" | "explain" | "describe" | "desc" | "values"
                | "table" => "read",
                "insert" | "update" | "delete" | "merge" | "replace" | "upsert" | "call" | "exec" | "execute" | "copy" | "load"
                | "findandmodify" => "write",
                _ => "other",
            }
        }
    }
}

fn client_ip(c: &str) -> String {
    let c = c.trim().trim_start_matches('[');
    // ip:port, [v6]:port, v6, host(port)
    if let Some((h, _)) = c.split_once("]:") {
        return h.to_string();
    }
    if c.matches(':').count() == 1 {
        return c.split(':').next().unwrap_or(c).to_string();
    }
    if let Some((h, _)) = c.split_once('(') {
        return h.to_string();
    }
    c.trim_end_matches(']').to_string()
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

struct Source {
    adapter: Arc<dyn DatabaseAdapter>,
    files: FileSet,
    groups: BTreeMap<String, Multiline>,
}

/// The `agent.database` collector.
#[derive(Debug, Default)]
pub struct DatabaseCollector;

#[async_trait]
impl Collector for DatabaseCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Database security",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "Failed logins, user/permission/schema changes, admin operations, bulk reads and suspicious queries \
             from PostgreSQL, MySQL/MariaDB, SQL Server and MongoDB logs.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.capabilities = adapters().iter().map(|a| format!("database.{}", a.id())).chain(["database.classification".to_string()]).collect();
        m.permissions = vec!["read:database log files (e.g. membership in the postgres/mysql/adm group)".into()];
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "sources": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["engine"],
                        "properties": {
                            "engine": {"type": "string", "enum": ["postgresql", "mysql", "mariadb", "mssql", "mongodb"]},
                            "paths": {"type": "array", "items": {"type": "string"}, "description": "Log globs; empty = engine defaults"},
                            "exclude": {"type": "array", "items": {"type": "string"}},
                            "start_at_end": {"type": "boolean", "default": true},
                            "encoding": {"type": "string", "enum": ["auto", "utf8", "utf16le", "utf16be"], "default": "auto"}
                        }
                    }
                },
                "auto_discover": {"type": "boolean", "default": true},
                "mask_literals": {"type": "boolean", "default": true},
                "query_sample_rate": {"type": "number", "minimum": 0, "maximum": 1, "default": 0},
                "sensitive_tables": {"type": "array", "items": {"type": "string"}},
                "bulk_row_threshold": {"type": "integer", "minimum": 0, "default": 10000},
                "dump_applications": {"type": "array", "items": {"type": "string"}},
                "max_statement_length": {"type": "integer", "minimum": 64, "default": 4096},
                "poll_interval_ms": {"type": "integer", "minimum": 50, "default": 1000},
                "glob_refresh_secs": {"type": "integer", "minimum": 1, "default": 30}
            }
        });
        let d = DbSettings::default();
        m.default_settings = json!({
            "sources": [], "auto_discover": d.auto_discover, "mask_literals": d.mask_literals,
            "query_sample_rate": d.query_sample_rate, "sensitive_tables": d.sensitive_tables,
            "bulk_row_threshold": d.bulk_row_threshold, "dump_applications": d.dump_applications,
            "max_statement_length": d.max_statement_length, "poll_interval_ms": d.poll_interval_ms,
            "glob_refresh_secs": d.glob_refresh_secs
        });
        m.docs = docs();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: DbSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("database.classification", e.to_string())],
        };
        let sources = tokio::task::spawn_blocking(move || {
            cfg.effective_sources()
                .into_iter()
                .map(|s| {
                    let paths = if s.paths.is_empty() {
                        adapter(&s.engine).map(|a| a.default_log_locations()).unwrap_or_default()
                    } else {
                        s.paths.clone()
                    };
                    let mut readable = 0;
                    let mut denied = Vec::new();
                    if let Ok(mut fs) = FileSet::new(&paths, &s.exclude, true, s.encoding, 65536) {
                        for p in fs.matching() {
                            match std::fs::File::open(&p) {
                                Ok(_) => readable += 1,
                                Err(e) => denied.push(format!("{} ({e})", p.display())),
                            }
                        }
                        denied.extend(fs.errors.iter().map(|(p, e)| format!("{p} ({e})")));
                    }
                    (s.engine.clone(), readable, denied)
                })
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        let mut caps = Vec::new();
        for a in adapters() {
            let id = format!("database.{}", a.id());
            let mine: Vec<_> = sources.iter().filter(|(e, _, _)| adapter(e).is_some_and(|x| x.id() == a.id())).collect();
            let cap = if mine.is_empty() {
                Capability::unavailable(id, format!("no {} logs configured or found at the default locations", a.name()))
            } else {
                let readable: usize = mine.iter().map(|m| m.1).sum();
                let denied: Vec<String> = mine.iter().flat_map(|m| m.2.clone()).collect();
                if !denied.is_empty() {
                    Capability::limited(id, "log-file", format!("unreadable: {}", denied.join(", "))).privileged()
                } else if readable == 0 {
                    Capability::limited(id, "log-file", "configured, but no log file matches yet")
                } else {
                    Capability::supported(id, "log-file")
                }
            };
            caps.push(cap);
        }
        caps.push(Capability::supported("database.classification", "sql-heuristics"));
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: DbSettings = util::parse_settings(ID, &ctx.settings)?;
        cfg.validate()?;
        let srcs = {
            let c = cfg.clone();
            tokio::task::spawn_blocking(move || c.effective_sources()).await.map_err(CollectorError::other)?
        };
        let mut sources = Vec::new();
        for s in &srcs {
            let Some(a) = adapter(&s.engine) else { continue };
            let paths = if s.paths.is_empty() { a.default_log_locations() } else { s.paths.clone() };
            sources.push(Source {
                files: FileSet::new(&paths, &s.exclude, s.start_at_end, s.encoding, 256 * 1024).map_err(|e| util::config_err(ID, e))?,
                adapter: a,
                groups: BTreeMap::new(),
            });
        }
        if sources.is_empty() {
            ctx.health.degraded("no database logs configured or discovered");
        }
        let mut classifier = Classifier::new(cfg.clone());
        let mut cursors: BTreeMap<String, Cursor> = util::load_state(&ctx.state_dir, STATE_FILE).unwrap_or_default();
        let poll = Duration::from_millis(cfg.poll_interval_ms);
        let refresh_every = Duration::from_secs(cfg.glob_refresh_secs.max(1));
        let mut last_refresh: Option<Instant> = None;
        let mut last_save = Instant::now();
        loop {
            let refresh = last_refresh.is_none_or(|t| t.elapsed() >= refresh_every);
            let c2 = cursors.clone();
            let (s, batches) = tokio::task::spawn_blocking(move || {
                let mut sources: Vec<Source> = sources;
                let mut batches = Vec::new();
                for s in sources.iter_mut() {
                    if refresh {
                        s.files.refresh(&c2);
                    }
                    let mut lines = Vec::new();
                    s.files.poll(&mut lines, 4 * 1024 * 1024);
                    let mut records = Vec::new();
                    for l in lines {
                        let key = util::path_key(&l.path);
                        let adapter = s.adapter.clone();
                        let g = s.groups.entry(key.clone()).or_insert_with(|| Multiline::with_start(adapter.record_start(), 256 * 1024));
                        let mut out = Vec::new();
                        g.push(l.text, &mut out);
                        records.extend(out.into_iter().map(|r| (key.clone(), r)));
                    }
                    for (key, g) in s.groups.iter_mut() {
                        let mut out = Vec::new();
                        g.flush(false, &mut out);
                        records.extend(out.into_iter().map(|r| (key.clone(), r)));
                    }
                    let parsed: Vec<_> = records.into_iter().filter_map(|(k, r)| s.adapter.parse(&r).map(|p| (k, r, p))).collect();
                    batches.push(parsed);
                }
                (sources, batches)
            })
            .await
            .map_err(CollectorError::other)?;
            sources = s;
            if refresh {
                last_refresh = Some(Instant::now());
            }
            for (s, recs) in sources.iter().zip(batches) {
                for (path, raw, rec) in recs {
                    if let Some(mut ev) = classifier.event(s.adapter.as_ref(), rec, &raw, &ctx.privacy) {
                        if let Some(src) = ev.source.as_mut() {
                            src.name = Some(path.clone());
                        }
                        ctx.sink.emit(ev).await?;
                    }
                }
            }
            for s in &sources {
                s.files.cursors(&mut cursors);
            }
            if last_save.elapsed() >= Duration::from_secs(5) {
                if let Err(e) = util::save_state(&ctx.state_dir, STATE_FILE, &cursors) {
                    ctx.health.error(format!("cannot persist offsets: {e}"));
                }
                last_save = Instant::now();
                let errs: Vec<String> =
                    sources.iter().flat_map(|s| s.files.errors.iter().map(|(p, e)| format!("{p}: {e}"))).take(5).collect();
                if !errs.is_empty() {
                    ctx.health.degraded(format!("unreadable: {}", errs.join("; ")));
                } else if !sources.is_empty() {
                    ctx.health.healthy();
                }
            }
            if util::sleep_or_cancel(&ctx.cancel, poll).await {
                let _ = util::save_state(&ctx.state_dir, STATE_FILE, &cursors);
                return Ok(());
            }
        }
    }
}

fn docs() -> String {
    let mut d = String::from(DOCS);
    d.push_str("\n## Default log locations on this platform\n\n");
    for a in adapters() {
        d.push_str(&format!("* **{}** (`{}`): {}\n", a.name(), a.id(), a.default_log_locations().join(", ")));
    }
    d
}

const DOCS: &str = r#"# Database security (`agent.database`)

Reads database server/audit logs through engine adapters and emits
`category = database` events:

| action | from |
|---|---|
| `db_login_failed` | authentication failures (all engines) |
| `db_user_create` / `db_user_delete` | `CREATE/DROP USER|ROLE|LOGIN`, `sp_addlogin`, MongoDB `createUser`/`dropUser` |
| `db_permission_change` | `GRANT`, `REVOKE`, `DENY`, `ALTER ROLE/USER/LOGIN`, `sp_addsrvrolemember`, MongoDB role grants |
| `db_schema_change` | DDL (`CREATE/ALTER/DROP TABLE…`, `TRUNCATE`), MongoDB `drop`/`dropDatabase`/`createIndexes` |
| `db_admin_operation` | `ALTER SYSTEM`, `SET GLOBAL`, `sp_configure`, backups/restores, start/stop, `KILL`, … |
| `db_bulk_read` | `COPY … TO`, `INTO OUTFILE`, dump tools (`dump_applications`), unbounded `SELECT` on `sensitive_tables`, row counts ≥ `bulk_row_threshold` |
| `db_query` | statements with suspicious tags (always) and a `query_sample_rate` sample of the rest |

Tags: `sqli_suspected` (stacked queries, UNION-based patterns, tautologies,
time-based functions, comment evasion, `information_schema` together with
UNION), `stacked_query`, `schema_probe`, `privilege_probe` (`pg_shadow`,
`mysql.user`, `sys.sql_logins`, `SHOW GRANTS`, …), `command_execution`
(`xp_cmdshell`, `COPY … PROGRAM`, …), `file_access`, `dump_tool`,
`sensitive_table`, `permission_denied`.

Fields (dotted keys, flat in `fields`): `db.engine`, `db.statement_class`
(`auth`, `dcl`, `ddl`, `admin`, `read`, `write`, `other`), `db.user`,
`db.database`, `db.client`, `db.application`, `db.command`, `db.object`,
`db.statement`, `db.rows`, `db.duration_ms`, `db.session`, `db.error`,
`db.literals_masked`; failed logins also fill `auth`.

**Privacy:** literal values in statements are replaced by `?` by default
(`mask_literals`); password clauses (`PASSWORD '…'`, `IDENTIFIED BY '…'`) are
always redacted. `raw` is attached only when the privacy policy allows raw
records **and** `mask_literals` is off.

**Engines and log formats**

* PostgreSQL: stderr log (any `log_line_prefix` containing `%m`/`%t`; `%u@%d`,
  `user=`, `db=`, `app=`, `client=`/`host=` are recognised), `csvlog`,
  `jsonlog`; `log_statement`, `log_min_duration_statement`,
  `log_connections`, pgaudit `AUDIT:` lines, authentication failures,
  `permission denied` errors.
* MySQL/MariaDB: general query log (5.x and 8.x formats), MySQL Enterprise
  audit JSON, Percona audit JSON, MariaDB `server_audit` CSV, error-log
  `Access denied` lines.
* SQL Server: `ERRORLOG` (UTF-16, auto-detected) login failures,
  `sp_configure` changes (`xp_cmdshell` etc. → high), backup/restore, DBCC,
  start/stop, error-log cycling.
* MongoDB: structured JSON log (4.4+): authentication failures, slow-query /
  command entries (user and role commands, drops, admin commands), and the
  Enterprise/Percona JSON audit log (`atype`).

With no `sources` and `auto_discover = true`, engines whose default log
files exist are monitored automatically.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_and_client() {
        assert_eq!(split_csv(r#"a,"b,c","d""e",,"x"#, '"'), ["a", "b,c", "d\"e", "", "x"]);
        assert_eq!(split_csv(r"1,'it\'s',2", '\''), ["1", "it's", "2"]);
        assert_eq!(client_ip("10.0.0.5:5432"), "10.0.0.5");
        assert_eq!(client_ip("[::1]:5432"), "::1");
        assert_eq!(client_ip("fe80::1"), "fe80::1");
        assert_eq!(client_ip("10.0.0.5(51234)"), "10.0.0.5");
    }

    #[test]
    fn registry_and_settings() {
        assert!(adapter("postgres").is_some() && adapter("mariadb").is_some() && adapter("sqlserver").is_some());
        assert!(adapter("oracle").is_none());
        let m = DatabaseCollector.manifest();
        m.validate().unwrap();
        let d: DbSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        let s: DbSettings = util::parse_settings(ID, &json!({"sources": [{"engine": "oracle"}]})).unwrap();
        assert!(s.validate().unwrap_err().to_string().contains("unknown engine"));
        assert!(util::parse_settings::<DbSettings>(ID, &json!({"mask": true})).is_err());
    }

    #[test]
    fn masking_sampling_and_password_redaction() {
        let pg = postgres::Postgres;
        let privacy = ilios_core::PrivacyPolicy { collect_raw: true, ..Default::default() };
        let rec = DbAuditRecord {
            kind: RecordKind::Statement,
            user: Some("alice".into()),
            statement: Some("CREATE USER bob WITH PASSWORD 'hunter2'".into()),
            ..Default::default()
        };
        let mut c = Classifier::new(DbSettings::default());
        let e = c.event(&pg, rec.clone(), "raw", &privacy).unwrap();
        assert_eq!(e.action, "db_user_create");
        assert_eq!(e.fields["db.statement_class"], "dcl");
        assert_eq!(statement_class("db_query", Some(" (SELECT 1)")), "read");
        assert_eq!(statement_class("db_query", Some("UPDATE t SET a = 1")), "write");
        let s = serde_json::to_string(&e).unwrap();
        assert!(!s.contains("hunter2"), "{s}");
        assert!(e.raw.is_none(), "raw must not be attached while literals are masked");
        let mut c = Classifier::new(DbSettings { mask_literals: false, ..Default::default() });
        let e = c.event(&pg, rec, "CREATE USER bob WITH PASSWORD 'hunter2'", &privacy).unwrap();
        let s = serde_json::to_string(&e).unwrap();
        assert!(!s.contains("hunter2"), "password must be redacted even unmasked: {s}");

        // sampling of plain queries
        let q = DbAuditRecord { kind: RecordKind::Statement, statement: Some("SELECT 1".into()), ..Default::default() };
        let mut c = Classifier::new(DbSettings { query_sample_rate: 0.25, ..Default::default() });
        let n = (0..100).filter(|_| c.event(&pg, q.clone(), "", &privacy).is_some()).count();
        assert_eq!(n, 25);
        let mut c = Classifier::new(DbSettings::default());
        assert!(c.event(&pg, q, "", &privacy).is_none());
    }
}
