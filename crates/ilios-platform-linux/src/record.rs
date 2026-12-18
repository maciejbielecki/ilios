//! A source-independent log record, plus the parsers that produce it from a
//! journald JSON entry (`journalctl --output=json`) and from classic syslog
//! file lines (RFC 3164, RFC 3339 "high precision" and RFC 5424).

use chrono::{DateTime, Datelike, Local, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde_json::{Map, Value};

/// One log record, whatever its origin.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogRecord {
    pub ts: Option<DateTime<Utc>>,
    pub hostname: Option<String>,
    /// syslog identifier (`sshd`, `sudo`, `CRON`, `kernel`, ...).
    pub ident: String,
    pub pid: Option<u32>,
    pub message: String,
    /// syslog priority 0 (emerg) .. 7 (debug).
    pub priority: Option<u8>,
    pub facility: Option<u8>,
    /// journald `_TRANSPORT` (`kernel`, `syslog`, `journal`, `stdout`, `audit`).
    pub transport: Option<String>,
    /// `_SYSTEMD_UNIT` of the emitting process.
    pub unit: Option<String>,
    /// `UNIT` / `USER_UNIT`: the unit a systemd message is *about*.
    pub subject_unit: Option<String>,
    pub message_id: Option<String>,
    pub uid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
    /// `journald` or `syslog`.
    pub source_kind: &'static str,
    /// Unit or file path.
    pub source_name: Option<String>,
    /// Journal cursor or `file:inode:offset`.
    pub record_id: Option<String>,
    /// Original text (JSON entry or line).
    pub raw: Option<String>,
}

fn json_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        // Binary / non-UTF-8 values are arrays of byte numbers.
        Value::Array(a) if a.iter().all(Value::is_u64) => {
            let bytes: Vec<u8> = a.iter().filter_map(Value::as_u64).map(|b| b as u8).collect();
            Some(String::from_utf8_lossy(&bytes).to_string())
        }
        // Repeated fields are arrays of values; take the first.
        Value::Array(a) => a.first().and_then(json_str),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn field(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).and_then(json_str)
}

/// Build a record from a `journalctl --output=json` object.
pub fn from_journal(m: &Map<String, Value>, raw: Option<String>) -> LogRecord {
    let ts = field(m, "_SOURCE_REALTIME_TIMESTAMP")
        .or_else(|| field(m, "__REALTIME_TIMESTAMP"))
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(DateTime::<Utc>::from_timestamp_micros);
    let transport = field(m, "_TRANSPORT");
    let ident = field(m, "SYSLOG_IDENTIFIER")
        .or_else(|| (transport.as_deref() == Some("kernel")).then(|| "kernel".to_string()))
        .or_else(|| field(m, "_COMM"))
        .unwrap_or_default();
    let unit = field(m, "_SYSTEMD_UNIT").or_else(|| field(m, "_SYSTEMD_USER_UNIT"));
    LogRecord {
        ts,
        hostname: field(m, "_HOSTNAME"),
        pid: field(m, "SYSLOG_PID").or_else(|| field(m, "_PID")).and_then(|s| s.parse().ok()),
        message: field(m, "MESSAGE").unwrap_or_default(),
        priority: field(m, "PRIORITY").and_then(|s| s.parse().ok()),
        facility: field(m, "SYSLOG_FACILITY").and_then(|s| s.parse().ok()),
        subject_unit: field(m, "UNIT").or_else(|| field(m, "USER_UNIT")),
        message_id: field(m, "MESSAGE_ID"),
        uid: field(m, "_UID").and_then(|s| s.parse().ok()),
        comm: field(m, "_COMM"),
        exe: field(m, "_EXE"),
        source_kind: "journald",
        source_name: unit.clone().or_else(|| transport.clone()),
        record_id: field(m, "__CURSOR"),
        raw,
        unit,
        transport,
        ident,
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Parse a BSD timestamp (`Dec 17 14:02:52`) relative to `now` (local time,
/// year inferred: a date more than a day in the future belongs to last year).
fn parse_bsd_ts(s: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let mut it = s.split_whitespace();
    let mon_name = it.next()?;
    let mon = MONTHS.iter().position(|m| *m == mon_name)? as u32 + 1;
    let day: u32 = it.next()?.parse().ok()?;
    let mut hms = it.next()?.split(':');
    let (h, mi, se): (u32, u32, u32) = (hms.next()?.parse().ok()?, hms.next()?.parse().ok()?, hms.next()?.parse().ok()?);
    let local_now = now.with_timezone(&Local);
    for year in [local_now.year(), local_now.year() - 1] {
        let naive = NaiveDate::from_ymd_opt(year, mon, day)?.and_hms_opt(h, mi, se)?;
        let dt = Local.from_local_datetime(&naive).earliest()?.with_timezone(&Utc);
        if dt <= now + chrono::Duration::days(1) {
            return Some(dt);
        }
    }
    None
}

fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    // Local time without offset, e.g. dpkg-style.
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .and_then(|n| Local.from_local_datetime(&n).earliest())
        .map(|d| d.with_timezone(&Utc))
}

/// Split `ident[pid]: message` (the tag part of a syslog line).
pub fn split_tag(rest: &str) -> (String, Option<u32>, String) {
    // The tag is the first token, terminated by ':' (possibly after [pid]).
    let token_end = rest.find(' ').unwrap_or(rest.len());
    let token = &rest[..token_end];
    if let Some(tag) = token.strip_suffix(':') {
        let msg = rest[token_end..].strip_prefix(' ').unwrap_or(&rest[token_end..]).to_string();
        if let Some((ident, pid)) = tag.split_once('[') {
            let pid = pid.trim_end_matches(']').parse().ok();
            return (ident.to_string(), pid, msg);
        }
        return (tag.to_string(), None, msg);
    }
    (String::new(), None, rest.to_string())
}

/// Parse one syslog file line. `now` anchors year inference for RFC 3164.
pub fn parse_syslog_line(line: &str, now: DateTime<Utc>) -> Option<LogRecord> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.trim().is_empty() {
        return None;
    }
    let mut rest = line;
    let mut priority = None;
    let mut facility = None;
    if let Some(r) = rest.strip_prefix('<')
        && let Some((pri, after)) = r.split_once('>')
        && let Ok(p) = pri.parse::<u16>()
        && p < 192
    {
        priority = Some((p % 8) as u8);
        facility = Some((p / 8) as u8);
        rest = after;
    }
    // RFC 5424: "1 TIMESTAMP HOST APP PROCID MSGID SD MSG"
    if let Some(r) = rest.strip_prefix("1 ") {
        let mut parts = r.splitn(6, ' ');
        let ts = parts.next().and_then(parse_rfc3339);
        let host = parts.next().filter(|h| *h != "-").map(str::to_string);
        let app = parts.next().filter(|a| *a != "-").unwrap_or("").to_string();
        let pid = parts.next().and_then(|p| p.parse().ok());
        let _msgid = parts.next();
        let mut msg = parts.next().unwrap_or("");
        // Skip structured data: "-" or one or more [..] blocks.
        if let Some(m) = msg.strip_prefix("- ") {
            msg = m;
        } else if msg == "-" {
            msg = "";
        } else if msg.starts_with('[') {
            let mut depth = 0i32;
            let mut in_quote = false;
            let mut prev = '\0';
            let mut end = msg.len();
            for (i, c) in msg.char_indices() {
                match c {
                    '"' if prev != '\\' => in_quote = !in_quote,
                    '[' if !in_quote => depth += 1,
                    ']' if !in_quote => {
                        depth -= 1;
                        if depth == 0 && !msg[i + 1..].starts_with('[') {
                            end = i + 1;
                            break;
                        }
                    }
                    _ => {}
                }
                prev = c;
            }
            msg = msg[end..].trim_start();
        }
        let msg = msg.strip_prefix('\u{feff}').unwrap_or(msg);
        return Some(LogRecord {
            ts,
            hostname: host,
            ident: app,
            pid,
            message: msg.to_string(),
            priority,
            facility,
            source_kind: "syslog",
            raw: Some(line.to_string()),
            ..Default::default()
        });
    }
    // RFC 3339 timestamp (rsyslog high-precision format) or BSD timestamp.
    let (ts, after_ts) = if rest.len() > 19 && rest.as_bytes()[4] == b'-' && rest.as_bytes()[10] == b'T' {
        let (t, a) = rest.split_once(' ')?;
        (parse_rfc3339(t), a)
    } else if rest.len() > 16 && MONTHS.iter().any(|m| rest.starts_with(m)) {
        (parse_bsd_ts(&rest[..15], now), rest[15..].trim_start())
    } else {
        return Some(LogRecord {
            message: rest.to_string(),
            priority,
            facility,
            source_kind: "syslog",
            raw: Some(line.to_string()),
            ..Default::default()
        });
    };
    let (host, tagged) = after_ts.split_once(' ').unwrap_or((after_ts, ""));
    let (ident, pid, message) = split_tag(tagged);
    Some(LogRecord {
        ts,
        hostname: Some(host.to_string()),
        ident,
        pid,
        message,
        priority,
        facility,
        transport: None,
        source_kind: "syslog",
        raw: Some(line.to_string()),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsyslog_high_precision() {
        let now = Utc::now();
        let r = parse_syslog_line(
            "2026-12-17T14:17:01.916946+01:00 ilios-dev CRON[7794]: pam_unix(cron:session): session opened for user root(uid=0) by root(uid=0)",
            now,
        )
        .unwrap();
        assert_eq!(r.ident, "CRON");
        assert_eq!(r.pid, Some(7794));
        assert_eq!(r.hostname.as_deref(), Some("ilios-dev"));
        assert!(r.message.starts_with("pam_unix(cron:session)"));
        assert_eq!(r.ts.unwrap().to_rfc3339(), "2026-12-17T13:17:01.916946+00:00");
    }

    #[test]
    fn bsd_format_and_kernel() {
        let now = Utc::now();
        let r = parse_syslog_line("Jan  5 03:04:05 web1 kernel: [12345.678] Out of memory: Killed process 42 (x)", now).unwrap();
        assert_eq!(r.ident, "kernel");
        assert_eq!(r.pid, None);
        assert_eq!(r.hostname.as_deref(), Some("web1"));
        assert!(r.ts.is_some());
        let r = parse_syslog_line("Dec 17 14:02:52 host sshd[1234]: Accepted publickey for bob from ::1 port 4 ssh2", now).unwrap();
        assert_eq!(r.ident, "sshd");
        assert_eq!(r.message, "Accepted publickey for bob from ::1 port 4 ssh2");
    }

    #[test]
    fn rfc3164_with_pri() {
        let r = parse_syslog_line("<38>Feb 11 21:11:06 gw sudo:    alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", Utc::now())
            .unwrap();
        assert_eq!((r.priority, r.facility), (Some(6), Some(4)));
        assert_eq!(r.ident, "sudo");
        assert_eq!(r.message, "   alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls");
    }

    #[test]
    fn rfc5424() {
        let r = parse_syslog_line(
            "<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog 99 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App]\"] BOMAn application event",
            Utc::now(),
        )
        .unwrap();
        assert_eq!(r.ident, "evntslog");
        assert_eq!(r.pid, Some(99));
        assert_eq!(r.priority, Some(5));
        assert_eq!(r.facility, Some(20));
        assert_eq!(r.message, "BOMAn application event");
        let r = parse_syslog_line("<34>1 2026-01-01T00:00:00Z h su - - - 'su root' failed for lonvick on /dev/pts/8", Utc::now()).unwrap();
        assert_eq!(r.ident, "su");
        assert_eq!(r.message, "'su root' failed for lonvick on /dev/pts/8");
    }

    #[test]
    fn untagged_line() {
        let r = parse_syslog_line("garbage without timestamp", Utc::now()).unwrap();
        assert_eq!(r.ident, "");
        assert_eq!(r.message, "garbage without timestamp");
        assert!(parse_syslog_line("   ", Utc::now()).is_none());
    }

    #[test]
    fn journal_entry() {
        let v: Value = serde_json::from_str(
            r#"{"MESSAGE":"Started foo.service - Foo.","__REALTIME_TIMESTAMP":"1797513639401827","_PID":"1","SYSLOG_IDENTIFIER":"systemd",
            "UNIT":"foo.service","_SYSTEMD_UNIT":"init.scope","PRIORITY":"6","_UID":"0","_TRANSPORT":"journal","__CURSOR":"s=abc;i=1",
            "_COMM":"systemd","BIN":[104,105]}"#,
        )
        .unwrap();
        let r = from_journal(v.as_object().unwrap(), None);
        assert_eq!(r.ident, "systemd");
        assert_eq!(r.subject_unit.as_deref(), Some("foo.service"));
        assert_eq!(r.priority, Some(6));
        assert_eq!(r.record_id.as_deref(), Some("s=abc;i=1"));
        assert_eq!(r.ts.unwrap().timestamp(), 1797513639);
        assert_eq!(json_str(&serde_json::json!([104, 105])).as_deref(), Some("hi"));
        let k: Value = serde_json::from_str(r#"{"MESSAGE":"x","_TRANSPORT":"kernel","PRIORITY":"3"}"#).unwrap();
        assert_eq!(from_journal(k.as_object().unwrap(), None).ident, "kernel");
    }
}
