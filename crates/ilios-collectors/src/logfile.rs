//! `agent.logfile` — application log collection.
//!
//! Tails files matched by globs (rotation/truncation aware, persisted
//! offsets), groups multiline records, parses them (presets, JSON lines,
//! regex with named groups), maps levels to severities and emits
//! `log/log_record` or — for error-level records — `application/app_error`.
//! Each source has its own token-bucket rate limit; when it kicks in a
//! `log/log_rate_limited` summary event is emitted.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleKind, ModuleManifest, NetworkInfo,
    OsFamily, ProbeEnv, Severity,
};
use serde::Deserialize;
use serde_json::json;

use crate::logparse::{self, Multiline, MultilineSettings, Parser, ParserKind, RateLimiter};
use crate::tail::{Cursor, EncodingSetting, FileSet, Groups, Line};
use crate::util;

/// Module id.
pub const ID: &str = "agent.logfile";
const STATE_FILE: &str = "logfile_cursors.json";

/// Typed settings of `agent.logfile`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogfileSettings {
    pub sources: Vec<SourceSettings>,
    /// How often files are polled for new data.
    pub poll_interval_ms: u64,
    /// How often globs are re-expanded to find new files.
    pub glob_refresh_secs: u64,
    /// Longer lines are truncated.
    pub max_line_bytes: usize,
    /// Interval of rate-limit summary events while limiting is active.
    pub rate_limit_summary_secs: u64,
}

impl Default for LogfileSettings {
    fn default() -> Self {
        LogfileSettings {
            sources: Vec::new(),
            poll_interval_ms: 500,
            glob_refresh_secs: 10,
            max_line_bytes: 64 * 1024,
            rate_limit_summary_secs: 60,
        }
    }
}

/// Where new files start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartAt {
    #[default]
    End,
    Beginning,
}

/// Output category policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CategoryPolicy {
    /// error-level → `application/app_error`, others → `log/log_record`.
    #[default]
    Auto,
    Log,
    Application,
}

/// One log source.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSettings {
    /// Unique source name (reported as `fields.log.source`).
    pub name: String,
    /// File globs (env vars expanded), e.g. `/var/log/nginx/*.log`.
    pub paths: Vec<String>,
    #[serde(default = "d_exclude")]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub parser: ParserKind,
    /// Regex with named groups (`time`, `level`, `message`, any other → field).
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub multiline: Option<MultilineSettings>,
    #[serde(default)]
    pub start_at: StartAt,
    #[serde(default)]
    pub category: CategoryPolicy,
    /// Drop records below this level (`debug`, `info`, `warning`, `error`, `critical`).
    #[serde(default)]
    pub min_level: Option<String>,
    /// Records per second (0 = unlimited).
    #[serde(default = "d_rate")]
    pub rate_limit_per_sec: f64,
    #[serde(default = "d_burst")]
    pub burst: u64,
    #[serde(default)]
    pub encoding: EncodingSetting,
    /// Extra tags added to every event of this source.
    #[serde(default)]
    pub tags: Vec<String>,
}

fn d_exclude() -> Vec<String> {
    ["**/*.gz", "**/*.zip", "**/*.bz2", "**/*.xz", "**/*.zst"].iter().map(|s| s.to_string()).collect()
}
fn d_rate() -> f64 {
    200.0
}
fn d_burst() -> u64 {
    1000
}

fn level_rank(l: &str) -> u8 {
    match logparse::normalize_level(l).as_str() {
        "trace" => 0,
        "debug" => 1,
        "info" | "notice" => 2,
        "warning" => 3,
        "error" => 4,
        _ => 5,
    }
}

impl LogfileSettings {
    fn validate(&self) -> Result<(), CollectorError> {
        if self.poll_interval_ms < 50 || self.poll_interval_ms > 60_000 {
            return Err(util::config_err(ID, "poll_interval_ms must be between 50 and 60000"));
        }
        if self.max_line_bytes < 256 {
            return Err(util::config_err(ID, "max_line_bytes must be >= 256"));
        }
        let mut names = std::collections::BTreeSet::new();
        for (i, s) in self.sources.iter().enumerate() {
            let at = format!("sources[{i}] ({:?})", s.name);
            if s.name.trim().is_empty() || !names.insert(s.name.clone()) {
                return Err(util::config_err(ID, format!("{at}: name must be non-empty and unique")));
            }
            if s.paths.is_empty() {
                return Err(util::config_err(ID, format!("{at}: paths must not be empty")));
            }
            Parser::new(s.parser, s.pattern.as_deref()).map_err(|e| util::config_err(ID, format!("{at}: {e}")))?;
            Multiline::new(s.multiline.as_ref(), self.max_line_bytes).map_err(|e| util::config_err(ID, format!("{at}: {e}")))?;
            if let Some(l) = &s.min_level
                && !["trace", "debug", "info", "notice", "warning", "warn", "error", "critical", "fatal"]
                    .contains(&l.to_ascii_lowercase().as_str())
            {
                return Err(util::config_err(ID, format!("{at}: unknown min_level {l:?}")));
            }
            if s.rate_limit_per_sec < 0.0 {
                return Err(util::config_err(ID, format!("{at}: rate_limit_per_sec must be >= 0")));
            }
            FileSet::new(&s.paths, &s.exclude, true, s.encoding, self.max_line_bytes)
                .map_err(|e| util::config_err(ID, format!("{at}: {e}")))?;
        }
        Ok(())
    }
}

/// Runtime state of one source.
struct Source {
    cfg: SourceSettings,
    files: FileSet,
    parser: Parser,
    /// One multiline grouper per file.
    groups: Groups,
    limiter: RateLimiter,
    last_summary: Instant,
}

/// Build the event for one parsed record.
#[allow(clippy::too_many_arguments)]
pub fn record_event(
    module: &str,
    source: &str,
    path: &str,
    record: &str,
    parsed: logparse::Parsed,
    policy: CategoryPolicy,
    privacy: &ilios_core::PrivacyPolicy,
    tags: &[String],
) -> Event {
    let level = parsed.level.clone();
    let sev = level.as_deref().map(logparse::level_severity).unwrap_or(Severity::Info);
    let error = level.as_deref().is_some_and(logparse::is_error_level);
    let (cat, action) = match policy {
        CategoryPolicy::Auto if error => (EventCategory::Application, "app_error"),
        CategoryPolicy::Auto | CategoryPolicy::Log => (EventCategory::Log, "log_record"),
        CategoryPolicy::Application => (EventCategory::Application, if error { "app_error" } else { "log_record" }),
    };
    let mut ev = Event::new(module, cat, action)
        .severity(sev)
        .message(util::truncate(&parsed.message, privacy.max_field_len))
        .source(EventSource { kind: "file".into(), name: Some(path.to_string()), provider: Some(source.to_string()), ..Default::default() })
        .field("log.source", source)
        .field("log.path", path);
    if let Some(ts) = parsed.ts {
        // never let a parsed timestamp lie in the future
        ev = ev.at(ts.min(Utc::now()));
    }
    if let Some(l) = &level {
        ev = ev.field("log.level", l.clone());
    }
    if let Some(ip) = parsed.fields.get("client_ip").and_then(|v| v.as_str()) {
        ev = ev.network(NetworkInfo { src_ip: Some(ip.to_string()), protocol: Some("http".into()), ..Default::default() });
    }
    for (k, v) in parsed.fields {
        let v = match v {
            serde_json::Value::String(s) => serde_json::Value::String(util::truncate(&s, privacy.max_field_len)),
            o => o,
        };
        ev.fields.entry(k).or_insert(v);
    }
    for t in tags {
        ev = ev.tag(t.clone());
    }
    if privacy.collect_raw {
        ev = ev.raw(util::truncate(record, privacy.max_field_len));
    }
    ev
}

/// The `agent.logfile` collector.
#[derive(Debug, Default)]
pub struct LogfileCollector;

#[async_trait]
impl Collector for LogfileCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Application log files",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "Tails application log files (rotation aware) and parses nginx/apache/syslog/JSON/regex formats into \
             log and application-error events.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.capabilities =
            ["log.file_tail", "log.rotation", "log.multiline", "log.parsing", "log.rate_limit"].iter().map(|s| s.to_string()).collect();
        m.permissions = vec!["read:configured log files".into()];
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "poll_interval_ms": {"type": "integer", "minimum": 50, "maximum": 60000, "default": 500},
                "glob_refresh_secs": {"type": "integer", "minimum": 1, "default": 10},
                "max_line_bytes": {"type": "integer", "minimum": 256, "default": 65536},
                "rate_limit_summary_secs": {"type": "integer", "minimum": 1, "default": 60},
                "sources": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name", "paths"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "File globs"},
                            "exclude": {"type": "array", "items": {"type": "string"}},
                            "parser": {"type": "string", "enum": ["raw", "json", "regex", "nginx_access", "nginx_error", "apache_access", "apache_error", "syslog", "level_message"], "default": "raw"},
                            "pattern": {"type": ["string", "null"], "description": "Regex with named groups (parser = regex)"},
                            "multiline": {
                                "type": ["object", "null"],
                                "additionalProperties": false,
                                "properties": {
                                    "start_pattern": {"type": ["string", "null"]},
                                    "continuation_pattern": {"type": ["string", "null"]},
                                    "max_lines": {"type": "integer", "minimum": 1, "default": 200},
                                    "timeout_ms": {"type": "integer", "minimum": 0, "default": 1500}
                                }
                            },
                            "start_at": {"type": "string", "enum": ["end", "beginning"], "default": "end"},
                            "category": {"type": "string", "enum": ["auto", "log", "application"], "default": "auto"},
                            "min_level": {"type": ["string", "null"], "enum": [null, "trace", "debug", "info", "notice", "warning", "error", "critical"]},
                            "rate_limit_per_sec": {"type": "number", "minimum": 0, "default": 200},
                            "burst": {"type": "integer", "minimum": 1, "default": 1000},
                            "encoding": {"type": "string", "enum": ["auto", "utf8", "utf16le", "utf16be"], "default": "auto"},
                            "tags": {"type": "array", "items": {"type": "string"}}
                        }
                    }
                }
            }
        });
        let d = LogfileSettings::default();
        m.default_settings = json!({
            "sources": [],
            "poll_interval_ms": d.poll_interval_ms,
            "glob_refresh_secs": d.glob_refresh_secs,
            "max_line_bytes": d.max_line_bytes,
            "rate_limit_summary_secs": d.rate_limit_summary_secs
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: LogfileSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("log.file_tail", e.to_string())],
        };
        if cfg.sources.is_empty() {
            return vec![Capability::unavailable("log.file_tail", "no log sources configured")];
        }
        let mut found = 0;
        let mut errors = Vec::new();
        for s in &cfg.sources {
            match FileSet::new(&s.paths, &s.exclude, true, s.encoding, cfg.max_line_bytes) {
                Ok(mut fs) => {
                    for p in fs.matching() {
                        match util::open_regular_follow(&p) {
                            Ok(_) => found += 1,
                            Err(e) => errors.push(format!("{} ({e})", p.display())),
                        }
                    }
                    errors.extend(fs.errors.iter().map(|(p, e)| format!("{p} ({e})")));
                }
                Err(e) => errors.push(format!("{}: {e}", s.name)),
            }
        }
        let rotation = if cfg!(unix) { "inode" } else { "head-fingerprint" };
        vec![
            if !errors.is_empty() {
                Capability::limited("log.file_tail", "polling", format!("unreadable: {}", errors.join(", "))).privileged()
            } else if found == 0 {
                Capability::limited("log.file_tail", "polling", "no file matches the configured globs yet")
            } else {
                Capability::supported("log.file_tail", "polling")
            },
            Capability::supported("log.rotation", rotation),
            Capability::supported("log.multiline", "regex"),
            Capability::supported("log.parsing", "presets+json+regex"),
            Capability::supported("log.rate_limit", "token-bucket"),
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: LogfileSettings = util::parse_settings(ID, &ctx.settings)?;
        cfg.validate()?;
        if cfg.sources.is_empty() {
            ctx.health.degraded("no log sources configured");
        }
        let mut cursors: BTreeMap<String, Cursor> = util::load_state(&ctx.state_dir, STATE_FILE).unwrap_or_default();
        let mut keeper = util::keep_state(&ctx, STATE_FILE);
        let mut sources = Vec::new();
        for s in &cfg.sources {
            sources.push(Source {
                files: FileSet::new(&s.paths, &s.exclude, s.start_at == StartAt::End, s.encoding, cfg.max_line_bytes)
                    .map_err(|e| util::config_err(ID, e))?,
                parser: Parser::new(s.parser, s.pattern.as_deref()).map_err(|e| util::config_err(ID, e))?,
                groups: Groups::default(),
                limiter: RateLimiter::new(s.rate_limit_per_sec, s.burst),
                last_summary: Instant::now(),
                cfg: s.clone(),
            });
        }
        let poll = Duration::from_millis(cfg.poll_interval_ms);
        let refresh_every = Duration::from_secs(cfg.glob_refresh_secs.max(1));
        let summary_every = Duration::from_secs(cfg.rate_limit_summary_secs.max(1));
        let mut last_refresh: Option<Instant> = None;
        let mut last_report = Instant::now();
        loop {
            let refresh = last_refresh.is_none_or(|t| t.elapsed() >= refresh_every);
            let c2 = cursors.clone();
            let max_line = cfg.max_line_bytes;
            let (srcs, batches) = tokio::task::spawn_blocking(move || {
                let mut srcs: Vec<Source> = sources;
                let mut batches: Vec<Vec<(String, String)>> = Vec::new();
                for s in srcs.iter_mut() {
                    if refresh {
                        s.files.refresh(&c2);
                    }
                    let mut lines: Vec<Line> = Vec::new();
                    s.files.poll(&mut lines, 4 * 1024 * 1024);
                    let mut records = Vec::new();
                    let multiline = s.cfg.multiline.as_ref();
                    let new_group = || {
                        Multiline::new(multiline, max_line).unwrap_or_else(|_| {
                            // validated at startup; fall back to single-line
                            #[allow(clippy::unwrap_used)]
                            Multiline::new(None, max_line).unwrap()
                        })
                    };
                    for l in lines {
                        s.groups.push(l, new_group, &mut records);
                    }
                    s.groups.flush(false, &mut records);
                    batches.push(records);
                }
                (srcs, batches)
            })
            .await
            .map_err(CollectorError::other)?;
            sources = srcs;
            if refresh {
                last_refresh = Some(Instant::now());
            }
            let known = cursors.len();
            sources.iter().for_each(|s| Groups::began(&s.files, &mut cursors));
            if cursors.len() > known {
                keeper.push(cursors.clone());
                keeper.save_now();
            }

            for (s, records) in sources.iter_mut().zip(batches) {
                for (path, rec) in records {
                    let parsed = s.parser.parse(&rec);
                    if let (Some(min), Some(l)) = (&s.cfg.min_level, &parsed.level)
                        && level_rank(l) < level_rank(min)
                    {
                        continue;
                    }
                    match s.limiter.check_at(Instant::now()) {
                        Ok(true) => {}
                        Ok(false) => continue,
                        Err(()) => {
                            ctx.sink.emit(rate_event(&s.cfg.name, 0, true, s.cfg.rate_limit_per_sec)).await?;
                            s.last_summary = Instant::now();
                            continue;
                        }
                    }
                    let ev = record_event(ID, &s.cfg.name, &path, &rec, parsed, s.cfg.category, &ctx.privacy, &s.cfg.tags);
                    ctx.sink.emit(ev).await?;
                }
                if s.limiter.active && s.last_summary.elapsed() >= summary_every {
                    let n = std::mem::take(&mut s.limiter.suppressed);
                    ctx.sink.emit(rate_event(&s.cfg.name, n, false, s.cfg.rate_limit_per_sec)).await?;
                    s.last_summary = Instant::now();
                    if n == 0 {
                        s.limiter.active = false;
                    }
                }
            }

            for s in &sources {
                s.groups.cursors(&s.files, &mut cursors);
            }
            keeper.push(cursors.clone());
            keeper.tick();
            if last_report.elapsed() >= Duration::from_secs(5) {
                last_report = Instant::now();
                report_health(&ctx, &sources);
            }
            if util::sleep_or_cancel(&ctx.cancel, poll).await {
                // Report the records that are still open; one that is not accepted
                // is read again at the next start, from the cursor pushed above.
                for s in sources.iter_mut() {
                    let mut out = Vec::new();
                    s.groups.flush(true, &mut out);
                    let mut done = BTreeMap::new();
                    s.groups.cursors(&s.files, &mut done);
                    for (path, rec) in out {
                        let parsed = s.parser.parse(&rec);
                        let ev = record_event(ID, &s.cfg.name, &path, &rec, parsed, s.cfg.category, &ctx.privacy, &s.cfg.tags);
                        if ctx.sink.try_emit(ev)
                            && let Some(c) = done.remove(&path)
                        {
                            cursors.insert(path, c);
                        }
                    }
                }
                keeper.push(cursors);
                keeper.finish().await;
                return Ok(());
            }
        }
    }
}

fn rate_event(source: &str, suppressed: u64, started: bool, rate: f64) -> Event {
    let msg = if started {
        format!("log source {source:?} exceeded {rate} records/s; suppressing further records")
    } else {
        format!("log source {source:?}: {suppressed} records suppressed by rate limiting")
    };
    Event::new(ID, EventCategory::Log, "log_rate_limited")
        .severity(Severity::Low)
        .message(msg)
        .field("log.source", source)
        .field("log.suppressed", suppressed)
        .field("log.rate_limit_per_sec", rate)
        .field("log.rate_limit_state", if started { "started" } else { "summary" })
}

fn report_health(ctx: &CollectorContext, sources: &[Source]) {
    let errors: Vec<String> =
        sources.iter().flat_map(|s| s.files.errors.iter().map(move |(p, e)| format!("{}: {p}: {e}", s.cfg.name))).take(5).collect();
    let empty: Vec<&str> = sources.iter().filter(|s| s.files.tailers.is_empty()).map(|s| s.cfg.name.as_str()).collect();
    if !errors.is_empty() {
        ctx.health.degraded(format!("unreadable: {}", errors.join("; ")));
    } else if !empty.is_empty() && empty.len() == sources.len() {
        ctx.health.degraded(format!("no files match yet for: {}", empty.join(", ")));
    } else if !sources.is_empty() {
        ctx.health.healthy();
    }
}

const DOCS: &str = r#"# Application log files (`agent.logfile`)

Each entry of `sources` tails the files matching its `paths` globs
(re-expanded every `glob_refresh_secs`). Offsets are persisted in the state
directory once the events before them are stored, so nothing is lost or
duplicated across agent restarts; after a crash the last records can be
reported twice. Rotation
by rename (logrotate `create`) is handled by draining the old file before
switching; `copytruncate` is detected by the size shrinking below the offset.
UTF-8 and UTF-16 (BOM-detected) files are supported. Compressed rotated files
(`*.gz`, …) are excluded by default. `start_at = end` (default) skips the
existing content of files present at the first start; files created later are
always read from the beginning.

**Parsers:** `raw`, `json` (keys `level|severity`, `msg|message`,
`time|timestamp|@timestamp`), `regex` (`pattern` with named groups; `time`,
`level`, `message` are special, others become fields), presets
`nginx_access`, `apache_access` (combined format; 5xx → error, 4xx → warning),
`nginx_error`, `apache_error`, `syslog` (RFC 3164 and ISO timestamps,
`<PRI>` → level) and `level_message` (`[ts] LEVEL message`).

**Multiline:** `multiline.start_pattern` (a matching line starts a record) or
`multiline.continuation_pattern` (a matching line continues the previous
one), bounded by `max_lines` and flushed after `timeout_ms` of inactivity.

**Events:** `log/log_record`, or `application/app_error` for error-level and
worse records (`category = auto`). Severity: warning → low, error → medium,
critical/fatal/alert/emergency → high. Fields: `log.source`, `log.path`,
`log.level` plus parsed fields. `raw` is only attached when the privacy
policy allows raw collection.

**Rate limiting:** per source token bucket (`rate_limit_per_sec`, `burst`);
when it kicks in a `log/log_rate_limited` event (`log.rate_limit_state =
started`) is emitted, followed by summaries with `log.suppressed` every
`rate_limit_summary_secs` while limiting lasts.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_validation() {
        let m = LogfileCollector.manifest();
        m.validate().unwrap();
        let d: LogfileSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        let bad = [
            json!({"sources": [{"name": "a", "paths": []}]}),
            json!({"sources": [{"name": "a", "paths": ["/x"]}, {"name": "a", "paths": ["/y"]}]}),
            json!({"sources": [{"name": "a", "paths": ["/x"], "parser": "regex"}]}),
            json!({"sources": [{"name": "a", "paths": ["/x"], "min_level": "loud"}]}),
            json!({"sources": [{"name": "a", "paths": ["/x"], "multiline": {"max_lines": 3}}]}),
        ];
        for b in bad {
            let s: LogfileSettings = util::parse_settings(ID, &b).unwrap();
            assert!(s.validate().is_err(), "{b}");
        }
        let unknown = util::parse_settings::<LogfileSettings>(ID, &json!({"sources": [{"name": "a", "paths": ["/x"], "parsr": "raw"}]}));
        assert!(unknown.unwrap_err().to_string().contains("parsr"));
        let unknown_parser =
            util::parse_settings::<LogfileSettings>(ID, &json!({"sources": [{"name": "a", "paths": ["/x"], "parser": "iis"}]}));
        assert!(unknown_parser.unwrap_err().to_string().contains("iis"));
    }

    #[test]
    fn event_mapping() {
        let privacy = ilios_core::PrivacyPolicy::default();
        let p = Parser::new(ParserKind::LevelMessage, None).unwrap();
        let e = record_event(ID, "app", "/l", "ERROR boom", p.parse("ERROR boom"), CategoryPolicy::Auto, &privacy, &[]);
        assert_eq!((e.category, e.action.as_str(), e.severity), (EventCategory::Application, "app_error", Severity::Medium));
        assert!(e.raw.is_none(), "raw only with collect_raw");
        let e = record_event(ID, "app", "/l", "INFO ok", p.parse("INFO ok"), CategoryPolicy::Auto, &privacy, &[]);
        assert_eq!((e.category, e.action.as_str()), (EventCategory::Log, "log_record"));
        let raw_ok = ilios_core::PrivacyPolicy { collect_raw: true, ..Default::default() };
        let e = record_event(ID, "app", "/l", "INFO ok", p.parse("INFO ok"), CategoryPolicy::Log, &raw_ok, &["x".into()]);
        assert_eq!(e.raw.as_deref(), Some("INFO ok"));
        assert_eq!(e.tags, ["x"]);
        assert!(level_rank("warn") > level_rank("info"));
    }
}
