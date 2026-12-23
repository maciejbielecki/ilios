//! Log record parsing for `agent.logfile`: presets, JSON lines, custom
//! regexes, level → severity mapping, multiline grouping and rate limiting.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, NaiveDateTime, TimeZone, Utc};
use ilios_core::Severity;
use regex::Regex;
use serde::Deserialize;

/// Parser selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    /// Whole line as message, level guessed from a leading level token.
    #[default]
    Raw,
    Json,
    Regex,
    NginxAccess,
    NginxError,
    ApacheAccess,
    ApacheError,
    Syslog,
    LevelMessage,
}

/// Normalized result of parsing one record.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Parsed {
    pub ts: Option<DateTime<Utc>>,
    pub level: Option<String>,
    pub message: String,
    pub fields: BTreeMap<String, serde_json::Value>,
}

fn re(s: &str) -> Regex {
    // compile-time constant patterns, covered by tests
    #[allow(clippy::unwrap_used)]
    Regex::new(s).unwrap()
}

static ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"^(?P<client_ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<protocol>[^"]*))?" (?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?(?: (?P<extra>.*))?$"#,
    )
});
static NGINX_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] (?P<pid>\d+)#(?P<tid>\d+): (?:\*(?P<connection>\d+) )?(?P<message>.*?)(?:, client: (?P<client_ip>[^,]+))?(?:, server: (?P<server>[^,]*))?(?:, request: (?P<request>"[^"]*"))?(?:, .*)?$"#,
    )
});
static APACHE_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^\[(?P<time>[^\]]+)\] \[(?:(?P<module>[^:\]]+):)?(?P<level>[a-z]+\d?)\](?: \[pid (?P<pid>\d+)(?::tid \d+)?\])?(?: \[client (?P<client>[^\]]+)\])? (?P<message>.*)$",
    )
});
static SYSLOG_3164: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:<(?P<pri>\d{1,3})>)?(?P<time>[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<program>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)$",
    )
});
static SYSLOG_ISO: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:<(?P<pri>\d{1,3})>1? ?)?(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) (?P<host>\S+) (?P<program>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?: ?(?P<message>.*)$",
    )
});
static LEVEL_MESSAGE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(?:\[?(?P<time>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+)?(?:\[(?P<thread>[^\]]+)\]\s+)?[\[<]?(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|CRIT(?:ICAL)?|FATAL|ALERT|EMERG(?:ENCY)?|SEVERE|PANIC)[\]>]?:?\s+(?P<message>.*)$",
    )
});

/// Map a textual level to a severity (unknown → info).
pub fn level_severity(level: &str) -> Severity {
    match level.to_ascii_lowercase().as_str() {
        "warn" | "warning" | "w" => Severity::Low,
        "error" | "err" | "e" | "eror" => Severity::Medium,
        "crit" | "critical" | "fatal" | "f" | "alert" | "emerg" | "emergency" | "severe" | "panic" => Severity::High,
        _ => Severity::Info,
    }
}

/// True for error-level (and worse) records.
pub fn is_error_level(level: &str) -> bool {
    level_severity(level) >= Severity::Medium
}

/// Canonical lowercase level name.
pub fn normalize_level(level: &str) -> String {
    match level.to_ascii_lowercase().as_str() {
        "warn" | "warning" | "w" => "warning".into(),
        "err" | "error" | "e" | "eror" => "error".into(),
        "crit" | "critical" => "critical".into(),
        "emerg" | "emergency" => "emergency".into(),
        "i" | "info" | "information" | "informational" => "info".into(),
        "d" | "debug" | "dbg" => "debug".into(),
        "f" | "fatal" => "fatal".into(),
        o => o.to_string(),
    }
}

/// Parse common timestamp formats (no-timezone values are taken as UTC).
pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    for f in ["%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S%.f %z", "%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%#z"] {
        if let Ok(t) = DateTime::parse_from_str(s, f) {
            return Some(t.with_timezone(&Utc));
        }
    }
    for f in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S,%f",
        "%a %b %d %H:%M:%S%.f %Y",
        "%y%m%d %H:%M:%S",
        "%Y%m%d %H:%M:%S",
    ] {
        if let Ok(t) = NaiveDateTime::parse_from_str(s, f) {
            return Some(Utc.from_utc_datetime(&t));
        }
    }
    // "2026-12-17 10:00:00.123 UTC" / "... CET": treat named zones other than UTC as unknown
    if let Some((dt, tz)) = s.rsplit_once(' ')
        && tz.chars().all(|c| c.is_ascii_uppercase())
        && tz.len() <= 5
        && let Ok(t) = NaiveDateTime::parse_from_str(dt, "%Y-%m-%d %H:%M:%S%.f")
    {
        return Some(Utc.from_utc_datetime(&t));
    }
    // syslog without year
    let y = Utc::now().year();
    let norm = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if let Ok(t) = NaiveDateTime::parse_from_str(&format!("{y} {norm}"), "%Y %b %d %H:%M:%S") {
        let t = Utc.from_utc_datetime(&t);
        // a December record read in January belongs to the previous year
        if t > Utc::now() + chrono::Duration::days(1) {
            return NaiveDateTime::parse_from_str(&format!("{} {norm}", y - 1), "%Y %b %d %H:%M:%S")
                .ok()
                .map(|t| Utc.from_utc_datetime(&t));
        }
        return Some(t);
    }
    None
}

fn from_captures(re: &Regex, line: &str) -> Option<Parsed> {
    let caps = re.captures(line)?;
    let mut p = Parsed::default();
    for name in re.capture_names().flatten() {
        let Some(m) = caps.name(name) else { continue };
        let v = m.as_str();
        match name {
            "time" | "timestamp" => p.ts = parse_time(v),
            "level" | "severity" => p.level = Some(normalize_level(v)),
            "message" | "msg" => p.message = v.to_string(),
            "status" | "bytes" | "pid" | "tid" | "connection" => {
                let val = v.parse::<u64>().map(serde_json::Value::from).unwrap_or_else(|_| v.into());
                p.fields.insert(name.to_string(), val);
            }
            _ => {
                if v != "-" && !v.is_empty() {
                    p.fields.insert(name.to_string(), v.into());
                }
            }
        }
    }
    Some(p)
}

/// A configured parser.
#[derive(Debug, Clone)]
pub struct Parser {
    kind: ParserKind,
    custom: Option<Regex>,
}

impl Parser {
    pub fn new(kind: ParserKind, pattern: Option<&str>) -> Result<Self, String> {
        let custom = match (kind, pattern) {
            (ParserKind::Regex, Some(p)) => {
                let r = Regex::new(p).map_err(|e| format!("invalid pattern: {e}"))?;
                if r.capture_names().flatten().next().is_none() {
                    return Err("pattern must contain named groups, e.g. (?P<level>\\w+)".into());
                }
                Some(r)
            }
            (ParserKind::Regex, None) => return Err("parser \"regex\" requires \"pattern\"".into()),
            (_, Some(_)) => return Err("\"pattern\" is only valid with parser \"regex\"".into()),
            _ => None,
        };
        Ok(Parser { kind, custom })
    }

    /// Parse one (possibly multi-line) record. Never fails: unparsable
    /// records become a raw message with `fields.parse_error = true`.
    pub fn parse(&self, record: &str) -> Parsed {
        let first = record.lines().next().unwrap_or("");
        let rest = record.get(first.len()..).unwrap_or("").trim_start_matches(['\r', '\n']);
        let parsed = match self.kind {
            ParserKind::Raw => Some(raw(record)),
            ParserKind::Json => parse_json(record),
            ParserKind::Regex => self.custom.as_ref().and_then(|r| from_captures(r, first)),
            ParserKind::NginxAccess | ParserKind::ApacheAccess => from_captures(&ACCESS, first).map(access_level),
            ParserKind::NginxError => from_captures(&NGINX_ERROR, first),
            ParserKind::ApacheError => from_captures(&APACHE_ERROR, first),
            ParserKind::Syslog => from_captures(&SYSLOG_3164, first).or_else(|| from_captures(&SYSLOG_ISO, first)).map(syslog_level),
            ParserKind::LevelMessage => from_captures(&LEVEL_MESSAGE, first),
        };
        match parsed {
            Some(mut p) => {
                if p.message.is_empty() && self.kind != ParserKind::Json {
                    p.message = first.to_string();
                }
                if !rest.is_empty() && !matches!(self.kind, ParserKind::Raw | ParserKind::Json) {
                    p.message.push('\n');
                    p.message.push_str(rest);
                }
                p
            }
            None => {
                let mut p = raw(record);
                p.fields.insert("parse_error".into(), true.into());
                p
            }
        }
    }
}

fn raw(record: &str) -> Parsed {
    let mut p = Parsed { message: record.to_string(), ..Default::default() };
    if let Some(c) = LEVEL_MESSAGE.captures(record.lines().next().unwrap_or("")) {
        p.level = c.name("level").map(|m| normalize_level(m.as_str()));
        p.ts = c.name("time").and_then(|m| parse_time(m.as_str()));
    }
    p
}

fn access_level(mut p: Parsed) -> Parsed {
    let status = p.fields.get("status").and_then(|v| v.as_u64()).unwrap_or(0);
    p.level = Some(
        match status {
            500..=599 => "error",
            400..=499 => "warning",
            _ => "info",
        }
        .into(),
    );
    let req = [p.fields.get("method").and_then(|v| v.as_str()).unwrap_or(""), p.fields.get("path").and_then(|v| v.as_str()).unwrap_or("")]
        .join(" ");
    p.message = format!("{req} {status}");
    p
}

fn syslog_level(mut p: Parsed) -> Parsed {
    if let Some(pri) = p.fields.get("pri").and_then(|v| v.as_str()).and_then(|s| s.parse::<u8>().ok()) {
        p.level = Some(
            match pri & 7 {
                0 => "emergency",
                1 => "alert",
                2 => "critical",
                3 => "error",
                4 => "warning",
                5 => "notice",
                6 => "info",
                _ => "debug",
            }
            .into(),
        );
    } else if let Some(c) = LEVEL_MESSAGE.captures(&p.message) {
        p.level = c.name("level").map(|m| normalize_level(m.as_str()));
    }
    p
}

fn parse_json(record: &str) -> Option<Parsed> {
    let v: serde_json::Value = serde_json::from_str(record.trim()).ok()?;
    let obj = v.as_object()?;
    let mut p = Parsed::default();
    let get_str = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(v) = obj.get(*k) {
                match v {
                    serde_json::Value::String(s) => return Some(s.clone()),
                    serde_json::Value::Number(n) => return Some(n.to_string()),
                    serde_json::Value::Object(o) => {
                        if let Some(serde_json::Value::String(s)) = o.get("$date") {
                            return Some(s.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    };
    p.level = get_str(&["level", "severity", "lvl", "log.level", "levelname", "s"]).map(|l| normalize_level(&l));
    p.message = get_str(&["message", "msg", "@message", "text", "log"]).unwrap_or_default();
    p.ts = get_str(&["time", "timestamp", "@timestamp", "ts", "t", "datetime"]).and_then(|t| {
        parse_time(&t).or_else(|| {
            t.parse::<f64>().ok().and_then(|n| {
                // epoch seconds or milliseconds
                let ms = if n > 1e11 { n } else { n * 1000.0 };
                Utc.timestamp_millis_opt(ms as i64).single()
            })
        })
    });
    let skip = ["message", "msg", "@message", "text", "log"];
    for (k, v) in obj {
        if skip.contains(&k.as_str()) {
            continue;
        }
        p.fields.insert(k.clone(), v.clone());
    }
    if p.message.is_empty() {
        p.message = record.trim().to_string();
    }
    Some(p)
}

// ---------------------------------------------------------------------------
// Multiline grouping
// ---------------------------------------------------------------------------

/// Multiline settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultilineSettings {
    /// A line matching this starts a new record; others are appended.
    #[serde(default)]
    pub start_pattern: Option<String>,
    /// A line matching this is appended to the previous record.
    #[serde(default)]
    pub continuation_pattern: Option<String>,
    #[serde(default = "d_max_lines")]
    pub max_lines: usize,
    /// Flush an open record after this much inactivity.
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
}

fn d_max_lines() -> usize {
    200
}
fn d_timeout() -> u64 {
    1500
}

enum Mode {
    Single,
    Start(Regex),
    Continuation(Regex),
}

/// Groups lines into records.
pub struct Multiline {
    mode: Mode,
    max_lines: usize,
    max_bytes: usize,
    timeout: Duration,
    buf: Vec<String>,
    bytes: usize,
    last: Instant,
}

impl Multiline {
    pub fn new(s: Option<&MultilineSettings>, max_bytes: usize) -> Result<Self, String> {
        let (mode, max_lines, timeout) = match s {
            None => (Mode::Single, 1, 0),
            Some(s) => {
                let mode = match (&s.start_pattern, &s.continuation_pattern) {
                    (Some(p), None) => Mode::Start(Regex::new(p).map_err(|e| format!("multiline.start_pattern: {e}"))?),
                    (None, Some(p)) => Mode::Continuation(Regex::new(p).map_err(|e| format!("multiline.continuation_pattern: {e}"))?),
                    _ => return Err("multiline needs exactly one of start_pattern / continuation_pattern".into()),
                };
                (mode, s.max_lines.max(1), s.timeout_ms)
            }
        };
        Ok(Multiline {
            mode,
            max_lines,
            max_bytes,
            timeout: Duration::from_millis(timeout),
            buf: Vec::new(),
            bytes: 0,
            last: Instant::now(),
        })
    }

    /// Like [`Multiline::new`] with a compiled start regex (database adapters).
    pub fn with_start(start: Regex, max_bytes: usize) -> Self {
        Multiline {
            mode: Mode::Start(start),
            max_lines: 500,
            max_bytes,
            timeout: Duration::from_millis(1500),
            buf: Vec::new(),
            bytes: 0,
            last: Instant::now(),
        }
    }

    /// A record has begun and may still be continued.
    pub fn is_open(&self) -> bool {
        !self.buf.is_empty()
    }

    fn take(&mut self) -> Option<String> {
        if self.buf.is_empty() {
            return None;
        }
        self.bytes = 0;
        Some(std::mem::take(&mut self.buf).join("\n"))
    }

    /// Feed one line; complete records are appended to `out`.
    pub fn push(&mut self, line: String, out: &mut Vec<String>) {
        self.last = Instant::now();
        let starts_new = match &self.mode {
            Mode::Single => true,
            Mode::Start(r) => r.is_match(&line),
            Mode::Continuation(r) => !r.is_match(&line),
        };
        if (starts_new || self.buf.len() >= self.max_lines)
            && let Some(r) = self.take()
        {
            out.push(r);
        }
        if self.bytes + line.len() > self.max_bytes && !self.buf.is_empty() {
            // drop further continuation lines of an oversized record
            return;
        }
        self.bytes += line.len();
        self.buf.push(line);
        if matches!(self.mode, Mode::Single)
            && let Some(r) = self.take()
        {
            out.push(r);
        }
    }

    /// Flush an open record if it has been idle for the timeout (or `force`).
    pub fn flush(&mut self, force: bool, out: &mut Vec<String>) {
        if (force || self.last.elapsed() >= self.timeout)
            && let Some(r) = self.take()
        {
            out.push(r);
        }
    }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Token bucket.
#[derive(Debug)]
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
    /// Records suppressed since the last summary.
    pub suppressed: u64,
    /// Limiting is currently active (since the last summary).
    pub active: bool,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: u64) -> Self {
        RateLimiter {
            rate: rate_per_sec,
            burst: burst.max(1) as f64,
            tokens: burst.max(1) as f64,
            last: Instant::now(),
            suppressed: 0,
            active: false,
        }
    }

    /// `Ok(true)` = allowed; `Ok(false)` = suppressed; `Err(())` = suppressed
    /// and limiting just kicked in.
    #[allow(clippy::result_unit_err)]
    pub fn check_at(&mut self, now: Instant) -> Result<bool, ()> {
        if self.rate <= 0.0 {
            return Ok(true);
        }
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(true);
        }
        self.suppressed += 1;
        if !self.active {
            self.active = true;
            return Err(());
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_table() {
        struct Case {
            kind: ParserKind,
            line: &'static str,
            level: Option<&'static str>,
            field: Option<(&'static str, serde_json::Value)>,
            has_ts: bool,
        }
        let cases = [
            Case {
                kind: ParserKind::NginxAccess,
                line: r#"203.0.113.9 - - [17/Dec/2026:10:00:00 +0000] "GET /admin/login.php HTTP/1.1" 404 153 "-" "curl/8.5.0""#,
                level: Some("warning"),
                field: Some(("status", 404.into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::ApacheAccess,
                line: r#"10.0.0.7 - alice [17/Dec/2026:10:00:01 +0100] "POST /api/v1/items HTTP/2.0" 502 0 "https://app/" "Mozilla/5.0""#,
                level: Some("error"),
                field: Some(("user", "alice".into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::NginxError,
                line: r#"2026/12/17 10:00:02 [error] 1234#1234: *88 open() "/usr/share/nginx/html/x" failed (2: No such file or directory), client: 203.0.113.9, server: _, request: "GET /x HTTP/1.1", host: "h""#,
                level: Some("error"),
                field: Some(("client_ip", "203.0.113.9".into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::ApacheError,
                line: "[Thu Dec 17 10:00:03.123456 2026] [core:error] [pid 4242:tid 140] [client 198.51.100.4:51234] AH00126: Invalid URI in request GET /%%%",
                level: Some("error"),
                field: Some(("module", "core".into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::ApacheError,
                line: "[Thu Dec 17 10:00:04 2026] [warn] mod_ssl: certificate expires soon",
                level: Some("warning"),
                field: None,
                has_ts: true,
            },
            Case {
                kind: ParserKind::Syslog,
                line: "Dec 17 10:00:05 web01 sshd[901]: error: maximum authentication attempts exceeded",
                level: Some("error"),
                field: Some(("program", "sshd".into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::Syslog,
                line: "<11>2026-12-17T10:00:06.000Z db01 postgres[77]: connection reset",
                level: Some("error"),
                field: Some(("host", "db01".into())),
                has_ts: true,
            },
            Case {
                kind: ParserKind::LevelMessage,
                line: "2026-12-17 10:00:07,123 ERROR [main] Database connection lost",
                level: Some("error"),
                field: None,
                has_ts: true,
            },
            Case { kind: ParserKind::LevelMessage, line: "WARN: disk almost full", level: Some("warning"), field: None, has_ts: false },
            Case {
                kind: ParserKind::Json,
                line: r#"{"time":"2026-12-17T10:00:08Z","level":"ERROR","msg":"payment failed","order":42}"#,
                level: Some("error"),
                field: Some(("order", 42.into())),
                has_ts: true,
            },
            Case { kind: ParserKind::Raw, line: "FATAL out of memory", level: Some("fatal"), field: None, has_ts: false },
        ];
        for c in cases {
            let p = Parser::new(c.kind, None).unwrap().parse(c.line);
            assert!(!p.fields.contains_key("parse_error"), "{:?}: {}", c.kind, c.line);
            assert_eq!(p.level.as_deref(), c.level, "{:?}: {}", c.kind, c.line);
            assert_eq!(p.ts.is_some(), c.has_ts, "{:?}: ts of {}", c.kind, c.line);
            if let Some((k, v)) = c.field {
                assert_eq!(p.fields.get(k), Some(&v), "{:?}: {k} in {:?}", c.kind, p.fields);
            }
        }
    }

    #[test]
    fn regex_parser_and_errors() {
        let p = Parser::new(ParserKind::Regex, Some(r"^(?P<time>\S+) (?P<level>\w+) user=(?P<user>\w+) (?P<message>.*)$")).unwrap();
        let r = p.parse("2026-12-17T10:00:00Z warn user=bob too many retries");
        assert_eq!(r.level.as_deref(), Some("warning"));
        assert_eq!(r.fields["user"], "bob");
        assert_eq!(r.message, "too many retries");
        assert!(Parser::new(ParserKind::Regex, None).is_err());
        assert!(Parser::new(ParserKind::Regex, Some("(")).is_err());
        assert!(Parser::new(ParserKind::Regex, Some("no groups")).is_err());
        assert!(Parser::new(ParserKind::Syslog, Some("x")).is_err());
        let bad = Parser::new(ParserKind::NginxAccess, None).unwrap().parse("garbage");
        assert_eq!(bad.fields["parse_error"], true);
        assert_eq!(bad.message, "garbage");
    }

    #[test]
    fn severity_mapping() {
        let t = [
            ("debug", Severity::Info),
            ("INFO", Severity::Info),
            ("warning", Severity::Low),
            ("ERR", Severity::Medium),
            ("critical", Severity::High),
            ("FATAL", Severity::High),
        ];
        for (l, s) in t {
            assert_eq!(level_severity(l), s, "{l}");
        }
        assert!(is_error_level("error") && !is_error_level("warn"));
    }

    #[test]
    fn multiline_start_and_continuation() {
        let s = MultilineSettings { start_pattern: Some(r"^\d{4}-".into()), continuation_pattern: None, max_lines: 10, timeout_ms: 0 };
        let mut m = Multiline::new(Some(&s), 10_000).unwrap();
        let mut out = Vec::new();
        for l in ["2026-1 ERROR boom", "  at a.b(C.java:1)", "  at d.e(F.java:2)", "2026-2 INFO ok"] {
            m.push(l.into(), &mut out);
        }
        assert_eq!(out, ["2026-1 ERROR boom\n  at a.b(C.java:1)\n  at d.e(F.java:2)"]);
        m.flush(true, &mut out);
        assert_eq!(out[1], "2026-2 INFO ok");

        let s = MultilineSettings { start_pattern: None, continuation_pattern: Some(r"^\s".into()), max_lines: 2, timeout_ms: 0 };
        let mut m = Multiline::new(Some(&s), 10_000).unwrap();
        let mut out = Vec::new();
        for l in ["a", " b", " c", "d"] {
            m.push(l.into(), &mut out);
        }
        assert_eq!(out, ["a\n b", " c"]);
        assert!(
            Multiline::new(Some(&MultilineSettings { start_pattern: None, continuation_pattern: None, max_lines: 1, timeout_ms: 1 }), 1)
                .is_err()
        );
    }

    #[test]
    fn token_bucket() {
        let mut r = RateLimiter::new(1.0, 2);
        let t0 = Instant::now();
        assert_eq!(r.check_at(t0), Ok(true));
        assert_eq!(r.check_at(t0), Ok(true));
        assert_eq!(r.check_at(t0), Err(()));
        assert_eq!(r.check_at(t0), Ok(false));
        assert_eq!(r.suppressed, 2);
        assert_eq!(r.check_at(t0 + Duration::from_secs(1)), Ok(true));
        let mut unlimited = RateLimiter::new(0.0, 1);
        assert!((0..1000).all(|_| unlimited.check_at(t0) == Ok(true)));
    }

    #[test]
    fn time_formats() {
        for s in [
            "2026-12-17T10:00:00Z",
            "17/Dec/2026:10:00:00 +0000",
            "2026-12-17 10:00:00.123 UTC",
            "2026/12/17 10:00:00",
            "Thu Dec 17 10:00:03.123456 2026",
            "2026-12-17 10:00:07,123",
            "Dec  7 10:00:05",
        ] {
            assert!(parse_time(s).is_some(), "{s}");
        }
        assert!(parse_time("not a time").is_none());
    }
}
