//! Fast, allocation-free access to event fields by dotted path.
//!
//! Rules reference event data with the dotted JSON paths of
//! [`ilios_core::Event`] (`process.cmdline`, `auth.src_ip`, `fields.EventID`,
//! `tags`, ...). Paths are validated and compiled once into an accessor that
//! reads the struct directly, so evaluating a rule never serializes the event.

use std::borrow::Cow;

use ilios_core::Event;

/// One scalar value read from an event. Arrays are visited element by element.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scalar<'a> {
    Str(&'a str),
    Num(f64),
    Bool(bool),
}

impl Scalar<'_> {
    /// String form used for string operators, grouping keys and templates.
    pub fn to_text(&self) -> Cow<'_, str> {
        match self {
            Scalar::Str(s) => Cow::Borrowed(s),
            Scalar::Num(n) => Cow::Owned(format_num(*n)),
            Scalar::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        }
    }

    /// Numeric form; strings are parsed when they hold a number.
    pub fn to_num(&self) -> Option<f64> {
        match self {
            Scalar::Num(n) => Some(*n),
            Scalar::Str(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
            Scalar::Bool(_) => None,
        }
    }
}

pub(crate) fn format_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", n as i64) } else { format!("{n}") }
}

type StrFn = for<'a> fn(&'a Event) -> Option<&'a str>;
type OwnedFn = fn(&Event) -> Option<String>;
type NumFn = fn(&Event) -> Option<f64>;
type BoolFn = fn(&Event) -> Option<bool>;
type ListFn = for<'a> fn(&'a Event) -> Option<&'a [String]>;

#[derive(Clone)]
enum Accessor {
    Str(StrFn),
    Owned(OwnedFn),
    Num(NumFn),
    Bool(BoolFn),
    List(ListFn),
    /// `fields.<key>[.<nested>...]` (the part after `fields.`)
    Json(String),
}

/// Resolve `a.b.c` inside the free-form `fields` map. Keys may themselves
/// contain dots (collectors emit e.g. `db.engine`), so the longest literal
/// key prefix wins and the remainder walks nested objects.
fn lookup_json<'a>(map: &'a std::collections::BTreeMap<String, serde_json::Value>, rest: &str) -> Option<&'a serde_json::Value> {
    if let Some(v) = map.get(rest) {
        return Some(v);
    }
    let mut cut = rest.len();
    while let Some(i) = rest[..cut].rfind('.') {
        cut = i;
        if let Some(v) = map.get(&rest[..cut]) {
            let mut cur = v;
            for p in rest[cut + 1..].split('.') {
                cur = cur.as_object()?.get(p)?;
            }
            return Some(cur);
        }
    }
    None
}

/// A validated, compiled dotted field path.
#[derive(Clone)]
pub struct FieldPath {
    path: String,
    acc: Accessor,
}

impl std::fmt::Debug for FieldPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FieldPath({})", self.path)
    }
}

impl PartialEq for FieldPath {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
    }
}

fn s(o: &Option<String>) -> Option<&str> {
    o.as_deref()
}

macro_rules! opt_str {
    ($sec:ident . $f:ident) => {
        Accessor::Str(|e| e.$sec.as_ref().and_then(|x| s(&x.$f)))
    };
}
macro_rules! req_str {
    ($sec:ident . $f:ident) => {
        Accessor::Str(|e| e.$sec.as_ref().map(|x| x.$f.as_str()))
    };
}
macro_rules! opt_num {
    ($sec:ident . $f:ident) => {
        Accessor::Num(|e| e.$sec.as_ref().and_then(|x| x.$f.map(|v| v as f64)))
    };
}
macro_rules! opt_bool {
    ($sec:ident . $f:ident) => {
        Accessor::Bool(|e| e.$sec.as_ref().and_then(|x| x.$f))
    };
}

/// Every top-level section and the field names it accepts (used for
/// validation messages and documentation).
pub const KNOWN_PATHS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "id",
            "ts",
            "observed_at",
            "agent_id",
            "system_id",
            "os",
            "host",
            "module",
            "category",
            "action",
            "outcome",
            "severity",
            "message",
            "tags",
            "raw",
        ],
    ),
    ("actor", &["user", "domain", "id", "effective_id", "session"]),
    (
        "process",
        &[
            "pid",
            "ppid",
            "name",
            "exe",
            "cmdline",
            "cwd",
            "user",
            "parent_name",
            "parent_exe",
            "parent_cmdline",
            "sha256",
            "integrity",
            "elevated",
            "start_time",
            "exit_code",
            "container_id",
        ],
    ),
    ("file", &["path", "old_path", "size", "sha256", "old_sha256", "owner", "mode", "old_mode", "executable", "mtime"]),
    (
        "network",
        &[
            "direction",
            "protocol",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "dst_host",
            "bytes_sent",
            "bytes_received",
            "dns_query",
            "dns_answers",
            "state",
            "interface",
        ],
    ),
    ("auth", &["user", "domain", "method", "service", "logon_type", "src_ip", "src_port", "src_host", "reason", "target_user", "command"]),
    ("service", &["name", "display_name", "state", "previous_state", "start_type", "exe", "account", "pid"]),
    ("registry", &["key", "value_name", "value_type", "value_data", "old_value_data"]),
    ("source", &["kind", "name", "provider", "code", "record_id"]),
    ("fields", &["<any key>"]),
];

impl FieldPath {
    /// Validate and compile a dotted path.
    pub fn parse(path: &str) -> Result<FieldPath, String> {
        let acc = accessor(path).ok_or_else(|| unknown_path_message(path))?;
        Ok(FieldPath { path: path.to_string(), acc })
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Visit every scalar at this path. Returns `None` when the field is
    /// absent (or null / an empty list), otherwise whether `f` returned `true`
    /// for any element (visiting stops at the first `true`).
    pub fn visit(&self, ev: &Event, f: &mut dyn FnMut(Scalar<'_>) -> bool) -> Option<bool> {
        match &self.acc {
            Accessor::Str(g) => g(ev).map(|v| f(Scalar::Str(v))),
            Accessor::Owned(g) => g(ev).map(|v| f(Scalar::Str(&v))),
            Accessor::Num(g) => g(ev).map(|v| f(Scalar::Num(v))),
            Accessor::Bool(g) => g(ev).map(|v| f(Scalar::Bool(v))),
            Accessor::List(g) => {
                let list = g(ev)?;
                if list.is_empty() {
                    return None;
                }
                Some(list.iter().any(|v| f(Scalar::Str(v))))
            }
            Accessor::Json(rest) => visit_json(lookup_json(&ev.fields, rest)?, f),
        }
    }

    /// True when the field is present.
    pub fn exists(&self, ev: &Event) -> bool {
        self.visit(ev, &mut |_| true).is_some()
    }

    /// All values joined with `,` (used for grouping keys and templates).
    pub fn text(&self, ev: &Event) -> Option<String> {
        let mut out: Option<String> = None;
        self.visit(ev, &mut |v| {
            let t = v.to_text();
            match &mut out {
                None => out = Some(t.into_owned()),
                Some(o) => {
                    if o.len() < 4096 {
                        o.push(',');
                        o.push_str(&t);
                    }
                }
            }
            false
        });
        out
    }
}

fn visit_json(v: &serde_json::Value, f: &mut dyn FnMut(Scalar<'_>) -> bool) -> Option<bool> {
    use serde_json::Value as J;
    match v {
        J::Null => None,
        J::String(s) => Some(f(Scalar::Str(s))),
        J::Number(n) => n.as_f64().map(|x| f(Scalar::Num(x))),
        J::Bool(b) => Some(f(Scalar::Bool(*b))),
        J::Array(items) => {
            let mut any_present = false;
            for it in items {
                let r = match it {
                    J::Array(_) | J::Object(_) => {
                        let t = it.to_string();
                        Some(f(Scalar::Str(&t)))
                    }
                    other => visit_json(other, f),
                };
                match r {
                    Some(true) => return Some(true),
                    Some(false) => any_present = true,
                    None => {}
                }
            }
            if any_present { Some(false) } else { None }
        }
        J::Object(_) => {
            let t = v.to_string();
            Some(f(Scalar::Str(&t)))
        }
    }
}

fn unknown_path_message(path: &str) -> String {
    if path.is_empty() {
        return "empty field path".into();
    }
    let (sec, rest) = match path.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (path, None),
    };
    if let Some((_, fields)) = KNOWN_PATHS.iter().find(|(s, _)| *s == sec && !s.is_empty()) {
        match rest {
            None => format!("field path {path:?} names a section; use one of: {}", list_fields(sec, fields)),
            Some(_) if sec == "fields" => format!("invalid field path {path:?}"),
            Some(_) => format!("unknown field {path:?}; known fields: {}", list_fields(sec, fields)),
        }
    } else {
        let sections: Vec<&str> = KNOWN_PATHS.iter().filter(|(s, _)| !s.is_empty()).map(|(s, _)| *s).collect();
        format!("unknown field path {path:?}; top-level fields are {} and sections {}", KNOWN_PATHS[0].1.join(", "), sections.join(", "))
    }
}

fn list_fields(sec: &str, fields: &[&str]) -> String {
    fields.iter().map(|f| format!("{sec}.{f}")).collect::<Vec<_>>().join(", ")
}

fn accessor(path: &str) -> Option<Accessor> {
    if let Some(rest) = path.strip_prefix("fields.") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.iter().any(|p| p.is_empty()) || parts.len() > 8 {
            return None;
        }
        return Some(Accessor::Json(rest.to_string()));
    }
    Some(match path {
        "id" => Accessor::Owned(|e| Some(e.id.to_string())),
        "ts" => Accessor::Owned(|e| Some(e.ts.to_rfc3339())),
        "observed_at" => Accessor::Owned(|e| Some(e.observed_at.to_rfc3339())),
        "agent_id" => Accessor::Owned(|e| e.agent_id.map(|u| u.to_string())),
        "system_id" => Accessor::Owned(|e| e.system_id.map(|u| u.to_string())),
        "os" => Accessor::Str(|e| Some(e.os.as_str())),
        "host" => Accessor::Str(|e| Some(e.host.as_str()).filter(|h| !h.is_empty())),
        "module" => Accessor::Str(|e| Some(e.module.as_str())),
        "category" => Accessor::Str(|e| Some(e.category.as_str())),
        "action" => Accessor::Str(|e| Some(e.action.as_str())),
        "outcome" => Accessor::Str(|e| Some(e.outcome.as_str())),
        "severity" => Accessor::Str(|e| Some(e.severity.as_str())),
        "message" => Accessor::Str(|e| Some(e.message.as_str()).filter(|m| !m.is_empty())),
        "tags" => Accessor::List(|e| Some(e.tags.as_slice())),
        "raw" => Accessor::Str(|e| s(&e.raw)),

        "actor.user" => opt_str!(actor.user),
        "actor.domain" => opt_str!(actor.domain),
        "actor.id" => opt_str!(actor.id),
        "actor.effective_id" => opt_str!(actor.effective_id),
        "actor.session" => opt_str!(actor.session),

        "process.pid" => opt_num!(process.pid),
        "process.ppid" => opt_num!(process.ppid),
        "process.name" => opt_str!(process.name),
        "process.exe" => opt_str!(process.exe),
        "process.cmdline" => opt_str!(process.cmdline),
        "process.cwd" => opt_str!(process.cwd),
        "process.user" => opt_str!(process.user),
        "process.parent_name" => opt_str!(process.parent_name),
        "process.parent_exe" => opt_str!(process.parent_exe),
        "process.parent_cmdline" => opt_str!(process.parent_cmdline),
        "process.sha256" => opt_str!(process.sha256),
        "process.integrity" => opt_str!(process.integrity),
        "process.elevated" => opt_bool!(process.elevated),
        "process.start_time" => Accessor::Owned(|e| e.process.as_ref().and_then(|p| p.start_time.map(|t| t.to_rfc3339()))),
        "process.exit_code" => opt_num!(process.exit_code),
        "process.container_id" => opt_str!(process.container_id),

        "file.path" => req_str!(file.path),
        "file.old_path" => opt_str!(file.old_path),
        "file.size" => opt_num!(file.size),
        "file.sha256" => opt_str!(file.sha256),
        "file.old_sha256" => opt_str!(file.old_sha256),
        "file.owner" => opt_str!(file.owner),
        "file.mode" => opt_str!(file.mode),
        "file.old_mode" => opt_str!(file.old_mode),
        "file.executable" => opt_bool!(file.executable),
        "file.mtime" => Accessor::Owned(|e| e.file.as_ref().and_then(|f| f.mtime.map(|t| t.to_rfc3339()))),

        "network.direction" => opt_str!(network.direction),
        "network.protocol" => opt_str!(network.protocol),
        "network.src_ip" => opt_str!(network.src_ip),
        "network.src_port" => opt_num!(network.src_port),
        "network.dst_ip" => opt_str!(network.dst_ip),
        "network.dst_port" => opt_num!(network.dst_port),
        "network.dst_host" => opt_str!(network.dst_host),
        "network.bytes_sent" => opt_num!(network.bytes_sent),
        "network.bytes_received" => opt_num!(network.bytes_received),
        "network.dns_query" => opt_str!(network.dns_query),
        "network.dns_answers" => Accessor::List(|e| e.network.as_ref().and_then(|n| n.dns_answers.as_deref())),
        "network.state" => opt_str!(network.state),
        "network.interface" => opt_str!(network.interface),

        "auth.user" => opt_str!(auth.user),
        "auth.domain" => opt_str!(auth.domain),
        "auth.method" => opt_str!(auth.method),
        "auth.service" => opt_str!(auth.service),
        "auth.logon_type" => opt_str!(auth.logon_type),
        "auth.src_ip" => opt_str!(auth.src_ip),
        "auth.src_port" => opt_num!(auth.src_port),
        "auth.src_host" => opt_str!(auth.src_host),
        "auth.reason" => opt_str!(auth.reason),
        "auth.target_user" => opt_str!(auth.target_user),
        "auth.command" => opt_str!(auth.command),

        "service.name" => req_str!(service.name),
        "service.display_name" => opt_str!(service.display_name),
        "service.state" => opt_str!(service.state),
        "service.previous_state" => opt_str!(service.previous_state),
        "service.start_type" => opt_str!(service.start_type),
        "service.exe" => opt_str!(service.exe),
        "service.account" => opt_str!(service.account),
        "service.pid" => opt_num!(service.pid),

        "registry.key" => req_str!(registry.key),
        "registry.value_name" => opt_str!(registry.value_name),
        "registry.value_type" => opt_str!(registry.value_type),
        "registry.value_data" => opt_str!(registry.value_data),
        "registry.old_value_data" => opt_str!(registry.old_value_data),

        "source.kind" => req_str!(source.kind),
        "source.name" => opt_str!(source.name),
        "source.provider" => opt_str!(source.provider),
        "source.code" => opt_str!(source.code),
        "source.record_id" => opt_str!(source.record_id),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{EventCategory, ProcessInfo};

    fn ev() -> Event {
        Event::new("t", EventCategory::Process, "process_start")
            .process(ProcessInfo { pid: Some(7), cmdline: Some("a b".into()), ..Default::default() })
            .field("EventID", 4688)
            .field("nested", serde_json::json!({"a": {"b": ["x", "y"]}}))
            .field("empty", serde_json::json!([]))
            .tag("one")
            .tag("two")
    }

    #[test]
    fn all_known_paths_compile_and_agree_with_lookup() {
        let mut e = ev();
        e.host = "h".into();
        e.message = "m".into();
        for (sec, fields) in KNOWN_PATHS {
            for f in fields.iter() {
                if *sec == "fields" {
                    continue;
                }
                let p = if sec.is_empty() { f.to_string() } else { format!("{sec}.{f}") };
                let fp = FieldPath::parse(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
                // Agreement with the serde-based lookup of ilios-core for scalars.
                if let Some(serde_json::Value::String(want)) = e.lookup(&p)
                    && p != "ts"
                    && p != "observed_at"
                {
                    assert_eq!(fp.text(&e).as_deref(), Some(want.as_str()), "{p}");
                }
            }
        }
    }

    #[test]
    fn visit_semantics() {
        let e = ev();
        let p = FieldPath::parse("process.pid").unwrap();
        assert_eq!(p.text(&e).as_deref(), Some("7"));
        assert_eq!(FieldPath::parse("fields.EventID").unwrap().text(&e).as_deref(), Some("4688"));
        assert_eq!(FieldPath::parse("fields.nested.a.b").unwrap().text(&e).as_deref(), Some("x,y"));
        let mut d = ev();
        d.fields.insert("db.engine".into(), serde_json::json!("postgres"));
        d.fields.insert("db.meta".into(), serde_json::json!({"k": {"v": 3}}));
        assert_eq!(FieldPath::parse("fields.db.engine").unwrap().text(&d).as_deref(), Some("postgres"));
        assert_eq!(FieldPath::parse("fields.db.meta.k.v").unwrap().text(&d).as_deref(), Some("3"));
        assert!(!FieldPath::parse("fields.db.other").unwrap().exists(&d));
        assert!(!FieldPath::parse("fields.empty").unwrap().exists(&e));
        assert!(!FieldPath::parse("file.path").unwrap().exists(&e));
        assert_eq!(FieldPath::parse("tags").unwrap().text(&e).as_deref(), Some("one,two"));
        assert!(FieldPath::parse("process.commandline").unwrap_err().contains("process.cmdline"));
        assert!(FieldPath::parse("bogus.x").is_err());
        assert!(FieldPath::parse("fields.").is_err());
        assert!(FieldPath::parse("process").is_err());
    }
}
