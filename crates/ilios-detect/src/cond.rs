//! Boolean condition trees over event fields: definition (serde) and the
//! compiled, evaluable form.

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;

use ilios_core::Event;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

use crate::field::{FieldPath, Scalar};

/// Size limits applied to every regular expression compiled by the engine
/// (rule `regex`/`glob`/string operators, threat-intel globs). The `regex`
/// crate guarantees linear-time matching; these bound compile size/memory.
pub(crate) const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
pub(crate) const REGEX_DFA_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PATTERN_LEN: usize = 4096;

/// A condition tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// All children must hold (an empty list holds).
    All(Vec<Condition>),
    /// At least one child must hold.
    Any(Vec<Condition>),
    Not(Box<Condition>),
    /// A test on one field.
    Pred(Predicate),
}

/// Comparison operator of a [`Predicate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Equals,
    In,
    Contains,
    ContainsAny,
    ContainsAll,
    Startswith,
    Endswith,
    Regex,
    Glob,
    Cidr,
    Gt,
    Gte,
    Lt,
    Lte,
    Exists,
}

impl Op {
    pub const ALL: [Op; 15] = [
        Op::Equals,
        Op::In,
        Op::Contains,
        Op::ContainsAny,
        Op::ContainsAll,
        Op::Startswith,
        Op::Endswith,
        Op::Regex,
        Op::Glob,
        Op::Cidr,
        Op::Gt,
        Op::Gte,
        Op::Lt,
        Op::Lte,
        Op::Exists,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Op::Equals => "equals",
            Op::In => "in",
            Op::Contains => "contains",
            Op::ContainsAny => "contains_any",
            Op::ContainsAll => "contains_all",
            Op::Startswith => "startswith",
            Op::Endswith => "endswith",
            Op::Regex => "regex",
            Op::Glob => "glob",
            Op::Cidr => "cidr",
            Op::Gt => "gt",
            Op::Gte => "gte",
            Op::Lt => "lt",
            Op::Lte => "lte",
            Op::Exists => "exists",
        }
    }

    pub fn parse(s: &str) -> Option<Op> {
        let alias = match s {
            "eq" | "is" => Some(Op::Equals),
            "starts_with" => Some(Op::Startswith),
            "ends_with" => Some(Op::Endswith),
            "re" => Some(Op::Regex),
            _ => None,
        };
        alias.or_else(|| Op::ALL.iter().copied().find(|o| o.as_str() == s))
    }

    fn is_numeric(self) -> bool {
        matches!(self, Op::Gt | Op::Gte | Op::Lt | Op::Lte)
    }
}

/// Value transformation applied before the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    /// Length in characters.
    Len,
    /// Shannon entropy in bits per character.
    Entropy,
    /// Last component of a `/` or `\` separated path.
    Basename,
}

impl Transform {
    pub fn parse(s: &str) -> Option<Transform> {
        match s {
            "len" | "length" => Some(Transform::Len),
            "entropy" => Some(Transform::Entropy),
            "basename" => Some(Transform::Basename),
            _ => None,
        }
    }
}

/// `field [| transform] | op : values`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Predicate {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<Transform>,
    pub op: Op,
    /// Operand(s); always a list of scalars (one element for single values).
    #[serde(default)]
    pub values: Vec<serde_json::Value>,
    /// String comparisons are case-insensitive unless this is set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub case_sensitive: bool,
}

// ---------------------------------------------------------------------------
// Compiled form
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) enum CCond {
    All(Vec<CCond>),
    Any(Vec<CCond>),
    Not(Box<CCond>),
    Pred(Box<CPred>),
}

#[derive(Debug, Clone)]
pub(crate) struct CPred {
    field: FieldPath,
    transform: Option<Transform>,
    test: Test,
}

#[derive(Debug, Clone)]
enum Test {
    Eq { strs: Vec<String>, set: Option<HashSet<String>>, nums: Vec<f64>, cs: bool },
    Re(Regex),
    AllRe(Vec<Regex>),
    Cidr(Vec<Net>),
    Cmp(Op, f64),
    Exists(bool),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    pub(crate) fn parse(s: &str) -> Result<Net, String> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().map_err(|_| format!("invalid IP address {a:?} in CIDR {s:?}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => p.parse::<u8>().ok().filter(|v| *v <= max).ok_or_else(|| format!("invalid prefix in CIDR {s:?}"))?,
        };
        Ok(Net { addr: mask(addr, prefix), prefix })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => mask(ip, self.prefix) == self.addr,
            _ => false,
        }
    }

    pub(crate) fn prefix(&self) -> u8 {
        self.prefix
    }

    pub(crate) fn addr(&self) -> IpAddr {
        self.addr
    }
}

pub(crate) fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let bits = u32::from(v);
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
            IpAddr::V4((bits & m).into())
        }
        IpAddr::V6(v) => {
            let bits = u128::from(v);
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix.min(128))) };
            IpAddr::V6((bits & m).into())
        }
    }
}

/// Parse an IP from telemetry: tolerates `[v6]`, `%zone` and maps
/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to IPv4.
pub(crate) fn parse_ip(s: &str) -> Option<IpAddr> {
    let t = s.trim().trim_start_matches('[').trim_end_matches(']');
    let t = t.split('%').next().unwrap_or(t);
    let ip: IpAddr = t.parse().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    })
}

pub(crate) fn build_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, String> {
    if pattern.len() > MAX_PATTERN_LEN * 8 {
        return Err(format!("pattern is too long ({} bytes)", pattern.len()));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_LIMIT)
        .nest_limit(64)
        .build()
        .map_err(|e| {
            let msg = e.to_string();
            // Keep the message single-line for diagnostics.
            msg.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("invalid regex").trim().to_string()
        })
}

/// Translate a glob (`*` any sequence including separators, `?` one
/// character, everything else literal) into an unanchored regex fragment.
pub(crate) fn glob_to_regex(glob: &str) -> String {
    let mut out = String::with_capacity(glob.len() + 8);
    let mut lit = String::new();
    let flush = |lit: &mut String, out: &mut String| {
        if !lit.is_empty() {
            out.push_str(&regex::escape(lit));
            lit.clear();
        }
    };
    for c in glob.chars() {
        match c {
            '*' => {
                flush(&mut lit, &mut out);
                if !out.ends_with(".*") {
                    out.push_str(".*");
                }
            }
            '?' => {
                flush(&mut lit, &mut out);
                out.push('.');
            }
            c => lit.push(c),
        }
    }
    flush(&mut lit, &mut out);
    out
}

fn value_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => n.as_f64().map(crate::field::format_num),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn value_num(v: &serde_json::Value) -> Option<f64> {
    match v {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

impl Predicate {
    /// Check operand shapes and compile. Error strings are user-facing.
    pub(crate) fn compile(&self) -> Result<CPred, String> {
        let field = FieldPath::parse(&self.field)?;
        let op = self.op;
        let cs = self.case_sensitive;
        if self.values.is_empty() {
            return Err(format!("operator '{}' needs a value", op.as_str()));
        }
        if self.values.len() > 10_000 {
            return Err("too many values (limit 10000)".into());
        }
        let texts = || -> Result<Vec<String>, String> {
            self.values
                .iter()
                .map(|v| {
                    let t = value_text(v)
                        .ok_or_else(|| format!("operator '{}' needs scalar values (string, number or boolean)", op.as_str()))?;
                    if t.len() > MAX_PATTERN_LEN {
                        return Err(format!("value longer than {MAX_PATTERN_LEN} bytes"));
                    }
                    Ok(t)
                })
                .collect()
        };
        let single = || -> Result<(), String> {
            if self.values.len() != 1 { Err(format!("operator '{}' takes exactly one value", op.as_str())) } else { Ok(()) }
        };
        let alternation = |items: &[String], prefix: &str, suffix: &str| -> Result<Regex, String> {
            let body: Vec<String> = items.iter().map(|s| regex::escape(s)).collect();
            build_regex(&format!("{prefix}(?:{}){suffix}", body.join("|")), !cs)
        };
        let test = match op {
            Op::Equals | Op::In => {
                let strs: Vec<String> = texts()?.into_iter().map(|s| if cs { s } else { s.to_lowercase() }).collect();
                let nums = self.values.iter().filter_map(value_num).collect();
                let set = (strs.len() > 8).then(|| strs.iter().cloned().collect());
                Test::Eq { strs, set, nums, cs }
            }
            Op::Contains | Op::ContainsAny => {
                let t = texts()?;
                if t.iter().any(String::is_empty) {
                    return Err("empty string operand".into());
                }
                Test::Re(alternation(&t, "", "")?)
            }
            Op::Startswith => Test::Re(alternation(&texts()?, r"\A", "")?),
            Op::Endswith => Test::Re(alternation(&texts()?, "", r"\z")?),
            Op::ContainsAll => {
                let t = texts()?;
                if t.iter().any(String::is_empty) {
                    return Err("empty string operand".into());
                }
                Test::AllRe(t.iter().map(|s| build_regex(&regex::escape(s), !cs)).collect::<Result<_, _>>()?)
            }
            Op::Regex => {
                let t = texts()?;
                let mut res = Vec::new();
                for p in &t {
                    // Validate each pattern separately for a precise message.
                    build_regex(p, !cs).map_err(|e| format!("invalid regex {p:?}: {e}"))?;
                    res.push(format!("(?:{p})"));
                }
                Test::Re(build_regex(&res.join("|"), !cs)?)
            }
            Op::Glob => {
                let t = texts()?;
                let body: Vec<String> = t.iter().map(|g| glob_to_regex(g)).collect();
                Test::Re(build_regex(&format!(r"(?s)\A(?:{})\z", body.join("|")), !cs)?)
            }
            Op::Cidr => Test::Cidr(texts()?.iter().map(|s| Net::parse(s)).collect::<Result<_, _>>()?),
            Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
                single()?;
                let n = value_num(&self.values[0]).ok_or_else(|| format!("operator '{}' needs a number", op.as_str()))?;
                Test::Cmp(op, n)
            }
            Op::Exists => {
                single()?;
                match &self.values[0] {
                    serde_json::Value::Bool(b) => Test::Exists(*b),
                    _ => return Err("operator 'exists' takes true or false".into()),
                }
            }
        };
        if self.transform.is_some() && op == Op::Exists {
            return Err("a transform cannot be combined with 'exists'".into());
        }
        if matches!(self.transform, Some(Transform::Len | Transform::Entropy)) && !op.is_numeric() && !matches!(op, Op::Equals | Op::In) {
            return Err("'len'/'entropy' produce numbers; use gt/gte/lt/lte/equals".into());
        }
        Ok(CPred { field, transform: self.transform, test })
    }
}

impl Condition {
    pub(crate) fn compile(&self) -> Result<CCond, String> {
        Ok(match self {
            Condition::All(c) => CCond::All(c.iter().map(Condition::compile).collect::<Result<_, _>>()?),
            Condition::Any(c) => CCond::Any(c.iter().map(Condition::compile).collect::<Result<_, _>>()?),
            Condition::Not(c) => CCond::Not(Box::new(c.compile()?)),
            Condition::Pred(p) => CCond::Pred(Box::new(p.compile().map_err(|e| format!("{}: {e}", p.field))?)),
        })
    }

    /// Event categories/actions this condition requires (for pre-indexing).
    /// `None` means "unconstrained".
    pub(crate) fn index_hint(&self, field: &str) -> Option<Vec<String>> {
        match self {
            Condition::Pred(p) if p.field == field && p.transform.is_none() && matches!(p.op, Op::Equals | Op::In) => {
                let mut v: Vec<String> = p.values.iter().filter_map(value_text).map(|s| s.to_lowercase()).collect();
                v.sort();
                v.dedup();
                Some(v)
            }
            Condition::All(children) => children.iter().find_map(|c| c.index_hint(field)),
            Condition::Any(children) if !children.is_empty() => {
                let mut out = Vec::new();
                for c in children {
                    out.extend(c.index_hint(field)?);
                }
                out.sort();
                out.dedup();
                Some(out)
            }
            _ => None,
        }
    }
}

fn lower(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase() || b >= 0x80) { Cow::Owned(s.to_lowercase()) } else { Cow::Borrowed(s) }
}

fn entropy(s: &str) -> f64 {
    let mut counts: std::collections::HashMap<char, u32> = std::collections::HashMap::new();
    let mut n = 0u32;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let n = f64::from(n);
    counts.values().map(|&c| f64::from(c) / n).map(|p| -p * p.log2()).sum()
}

fn basename(s: &str) -> &str {
    s.rsplit(['/', '\\']).next().unwrap_or(s)
}

impl CPred {
    fn test_scalar(&self, v: Scalar<'_>) -> bool {
        match &self.test {
            Test::Eq { strs, set, nums, cs } => {
                if let (Scalar::Num(n), false) = (v, nums.is_empty()) {
                    return nums.iter().any(|x| (x - n).abs() < 1e-9);
                }
                let t = v.to_text();
                let lowered;
                let key: &str = if *cs {
                    &t
                } else {
                    lowered = lower(&t);
                    &lowered
                };
                match set {
                    Some(set) => set.contains(key),
                    None => strs.iter().any(|s| s == key),
                }
            }
            Test::Re(re) => re.is_match(&v.to_text()),
            Test::AllRe(res) => {
                let t = v.to_text();
                res.iter().all(|r| r.is_match(&t))
            }
            Test::Cidr(nets) => match v {
                Scalar::Str(s) => parse_ip(s).is_some_and(|ip| nets.iter().any(|n| n.contains(ip))),
                _ => false,
            },
            Test::Cmp(op, rhs) => v.to_num().is_some_and(|l| match op {
                Op::Gt => l > *rhs,
                Op::Gte => l >= *rhs,
                Op::Lt => l < *rhs,
                _ => l <= *rhs,
            }),
            Test::Exists(_) => false,
        }
    }

    fn eval(&self, ev: &Event) -> bool {
        if let Test::Exists(want) = self.test {
            return self.field.exists(ev) == want;
        }
        let r = self.field.visit(ev, &mut |v| match (self.transform, v) {
            (None, v) => self.test_scalar(v),
            (Some(Transform::Len), v) => self.test_scalar(Scalar::Num(v.to_text().chars().count() as f64)),
            (Some(Transform::Entropy), v) => self.test_scalar(Scalar::Num(entropy(&v.to_text()))),
            (Some(Transform::Basename), Scalar::Str(s)) => self.test_scalar(Scalar::Str(basename(s))),
            (Some(Transform::Basename), v) => self.test_scalar(v),
        });
        r == Some(true)
    }

    pub(crate) fn field_path(&self) -> &str {
        self.field.as_str()
    }
}

impl CCond {
    pub(crate) fn eval(&self, ev: &Event) -> bool {
        match self {
            CCond::All(c) => c.iter().all(|x| x.eval(ev)),
            CCond::Any(c) => c.iter().any(|x| x.eval(ev)),
            CCond::Not(c) => !c.eval(ev),
            CCond::Pred(p) => p.eval(ev),
        }
    }

    /// Field paths of the predicates that hold for `ev` (for detection context).
    pub(crate) fn matched_fields(&self, ev: &Event, out: &mut Vec<String>) {
        match self {
            CCond::All(c) | CCond::Any(c) => c.iter().for_each(|x| x.matched_fields(ev, out)),
            CCond::Not(_) => {}
            CCond::Pred(p) => {
                if p.eval(ev) && !out.iter().any(|f| f == p.field_path()) {
                    out.push(p.field_path().to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{AuthInfo, EventCategory, NetworkInfo, ProcessInfo};
    use serde_json::json;

    fn pred(field: &str, op: Op, values: serde_json::Value) -> Predicate {
        let values = match values {
            serde_json::Value::Array(a) => a,
            v => vec![v],
        };
        Predicate { field: field.into(), transform: None, op, values, case_sensitive: false }
    }

    fn proc_ev(cmd: &str) -> Event {
        Event::new("t", EventCategory::Process, "process_start").process(ProcessInfo {
            name: Some("PowerShell.exe".into()),
            exe: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()),
            cmdline: Some(cmd.into()),
            pid: Some(4242),
            ..Default::default()
        })
    }

    fn check(p: Predicate, ev: &Event) -> bool {
        p.compile().unwrap().eval(ev)
    }

    #[test]
    fn string_operators_case_insensitive_by_default() {
        let ev = proc_ev("powershell -NoP -EncodedCommand SQBFAFgA");
        assert!(check(pred("process.name", Op::Equals, json!("powershell.exe")), &ev));
        assert!(check(pred("process.name", Op::In, json!(["cmd.exe", "POWERSHELL.EXE"])), &ev));
        assert!(check(pred("process.cmdline", Op::Contains, json!("-encodedcommand")), &ev));
        assert!(check(pred("process.cmdline", Op::ContainsAny, json!(["zzz", "-nop"])), &ev));
        assert!(check(pred("process.cmdline", Op::ContainsAll, json!(["-nop", "-enc"])), &ev));
        assert!(!check(pred("process.cmdline", Op::ContainsAll, json!(["-nop", "-zzz"])), &ev));
        assert!(check(pred("process.cmdline", Op::Startswith, json!("POWERSHELL")), &ev));
        assert!(check(pred("process.cmdline", Op::Endswith, json!("sqbfafga")), &ev));
        assert!(check(pred("process.cmdline", Op::Regex, json!(r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{4,}")), &ev));
        assert!(check(pred("process.exe", Op::Glob, json!(r"c:\windows\*\powershell.exe")), &ev));
        assert!(!check(pred("process.exe", Op::Glob, json!(r"c:\temp\*")), &ev));
        let mut cs = pred("process.name", Op::Equals, json!("powershell.exe"));
        cs.case_sensitive = true;
        assert!(!check(cs.clone(), &ev));
        cs.values = vec![json!("PowerShell.exe")];
        assert!(check(cs, &ev));
        let mut cs = pred("process.cmdline", Op::Contains, json!("-nop"));
        cs.case_sensitive = true;
        assert!(!check(cs, &ev));
    }

    #[test]
    fn regex_metacharacters_in_literals_are_escaped() {
        let ev = proc_ev("a.b*c");
        assert!(check(pred("process.cmdline", Op::Contains, json!("b*c")), &ev));
        assert!(!check(pred("process.cmdline", Op::Contains, json!("a?b")), &ev));
        assert!(!check(pred("process.cmdline", Op::Glob, json!("a?b\\*c")), &ev));
        assert!(check(pred("process.cmdline", Op::Glob, json!("a?b*")), &ev));
    }

    #[test]
    fn numeric_and_exists() {
        let ev = proc_ev("x");
        assert!(check(pred("process.pid", Op::Gt, json!(4000)), &ev));
        assert!(check(pred("process.pid", Op::Lte, json!(4242)), &ev));
        assert!(!check(pred("process.pid", Op::Lt, json!(4242)), &ev));
        assert!(check(pred("process.pid", Op::Equals, json!(4242)), &ev));
        assert!(check(pred("process.pid", Op::Equals, json!("4242")), &ev));
        assert!(check(pred("process.cmdline", Op::Exists, json!(true)), &ev));
        assert!(check(pred("file.path", Op::Exists, json!(false)), &ev));
        let ev = ev.field("count", "17");
        assert!(check(pred("fields.count", Op::Gte, json!(17)), &ev));
        assert!(pred("process.pid", Op::Gt, json!("abc")).compile().is_err());
        assert!(pred("process.pid", Op::Exists, json!("yes")).compile().is_err());
    }

    #[test]
    fn cidr_and_ip_parsing() {
        let ev = Event::new("t", EventCategory::Authentication, "login_failed")
            .auth(AuthInfo { src_ip: Some("::ffff:10.1.2.3".into()), ..Default::default() });
        assert!(check(pred("auth.src_ip", Op::Cidr, json!(["192.168.0.0/16", "10.0.0.0/8"])), &ev));
        assert!(!check(pred("auth.src_ip", Op::Cidr, json!("172.16.0.0/12")), &ev));
        let ev6 = Event::new("t", EventCategory::Network, "connection_open")
            .network(NetworkInfo { dst_ip: Some("[fe80::1%eth0]".into()), ..Default::default() });
        assert!(check(pred("network.dst_ip", Op::Cidr, json!("fe80::/10")), &ev6));
        assert!(pred("auth.src_ip", Op::Cidr, json!("10.0.0.0/33")).compile().is_err());
        assert!(pred("auth.src_ip", Op::Cidr, json!("nonsense")).compile().is_err());
    }

    #[test]
    fn arrays_match_any_element_and_tags() {
        let ev = proc_ev("x").tag("lolbin").tag("Persistence").field("list", json!(["a", 5, {"k": 1}]));
        assert!(check(pred("tags", Op::Equals, json!("persistence")), &ev));
        assert!(check(pred("fields.list", Op::Equals, json!(5)), &ev));
        assert!(check(pred("fields.list", Op::Contains, json!("\"k\"")), &ev));
        assert!(!check(pred("tags", Op::Equals, json!("nope")), &ev));
    }

    #[test]
    fn transforms() {
        let ev = Event::new("t", EventCategory::Network, "dns_query").network(NetworkInfo {
            dns_query: Some("aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbA.x7k2q9z1p0.evil.example".into()),
            ..Default::default()
        });
        let mut p = pred("network.dns_query", Op::Gte, json!(50));
        p.transform = Some(Transform::Len);
        assert!(check(p.clone(), &ev));
        p.transform = Some(Transform::Entropy);
        p.values = vec![json!(4.0)];
        assert!(check(p, &ev));
        let ev = proc_ev("x");
        let mut b = pred("process.exe", Op::Equals, json!("powershell.exe"));
        b.transform = Some(Transform::Basename);
        assert!(check(b, &ev));
        let mut bad = pred("process.exe", Op::Contains, json!("x"));
        bad.transform = Some(Transform::Len);
        assert!(bad.compile().is_err());
        assert!((entropy("aaaa") - 0.0).abs() < 1e-9);
        assert!((entropy("abcd") - 2.0).abs() < 1e-9);
    }

    #[test]
    fn boolean_tree_and_missing_fields() {
        let ev = proc_ev("whoami");
        let c = Condition::All(vec![
            Condition::Pred(pred("category", Op::Equals, json!("process"))),
            Condition::Any(vec![
                Condition::Pred(pred("process.cmdline", Op::Contains, json!("whoami"))),
                Condition::Pred(pred("process.cmdline", Op::Contains, json!("net user"))),
            ]),
            Condition::Not(Box::new(Condition::Pred(pred("process.user", Op::Equals, json!("system"))))),
        ]);
        assert!(c.compile().unwrap().eval(&ev));
        assert_eq!(c.index_hint("category"), Some(vec!["process".to_string()]));
        assert_eq!(c.index_hint("action"), None);
        let mut out = Vec::new();
        c.compile().unwrap().matched_fields(&ev, &mut out);
        assert_eq!(out, vec!["category".to_string(), "process.cmdline".to_string()]);
    }

    #[test]
    fn invalid_and_hostile_regexes_are_rejected() {
        assert!(pred("message", Op::Regex, json!("(unclosed")).compile().is_err());
        // Huge repetition blows the compile size limit instead of hanging.
        assert!(pred("message", Op::Regex, json!(r"(\w{1000}){1000}")).compile().is_err());
        assert!(pred("message", Op::Regex, json!("x".repeat(50_000))).compile().is_err());
        // Classic catastrophic-backtracking pattern is linear with the regex crate.
        let p = pred("message", Op::Regex, json!(r"^(a+)+$")).compile().unwrap();
        let ev = Event::new("t", EventCategory::Log, "x").message("a".repeat(100_000) + "!");
        let start = std::time::Instant::now();
        assert!(!p.eval(&ev));
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn many_values_use_a_set() {
        let vals: Vec<serde_json::Value> = (0..100).map(|i| json!(format!("Name{i}.exe"))).collect();
        let p = Predicate { field: "process.name".into(), transform: None, op: Op::In, values: vals, case_sensitive: false };
        let c = p.compile().unwrap();
        let ev = Event::new("t", EventCategory::Process, "process_start")
            .process(ProcessInfo { name: Some("NAME42.EXE".into()), ..Default::default() });
        assert!(c.eval(&ev));
    }
}
