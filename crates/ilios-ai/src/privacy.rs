//! Data policy, redaction and pseudonymization of telemetry before it is
//! sent to a model.
//!
//! * Fields that the [`DataPolicy`] does not allow are replaced by stable
//!   pseudonyms (`user_1`, `host_2`, `ip_3 (private)`, `path_4`) or, for
//!   command lines and raw records, withheld entirely. The same real value
//!   always maps to the same pseudonym within one [`Sanitizer`], so the model
//!   can still correlate ("user_1 logged in from ip_3 on host_2").
//! * The [`PseudonymMap`] reverse map lets the server restore real names in
//!   the model's answer for display. It contains real values: store it like
//!   the events themselves, never log it (its `Debug` prints counts only).
//! * Secret-looking strings (passwords, tokens, API keys, private keys, URL
//!   credentials, `Authorization` headers) are **always** redacted,
//!   regardless of the policy.
//! * Well-known system accounts (`root`, `SYSTEM`, `LocalSystem`,
//!   `NETWORK SERVICE`, …) are kept verbatim: they identify no person and are
//!   essential for the analysis.
//!
//! Limitations (heuristics, documented in `docs/status/ai.md`): user names
//! and host names inside free text are only replaced when the same value also
//! appears in a structured field; file paths embedded in an allowed command
//! line are kept; IPv4/IPv6 addresses in free text are detected by pattern.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::LazyLock;

use ilios_core::{Event, Severity};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Which kinds of data may be sent to a provider class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DataPolicy {
    pub allow_cmdline: bool,
    pub allow_usernames: bool,
    pub allow_ips: bool,
    pub allow_hostnames: bool,
    pub allow_file_paths: bool,
    pub allow_raw: bool,
}

impl DataPolicy {
    /// Nothing identifying leaves the server (the `Default`).
    pub const fn strict() -> Self {
        DataPolicy {
            allow_cmdline: false,
            allow_usernames: false,
            allow_ips: false,
            allow_hostnames: false,
            allow_file_paths: false,
            allow_raw: false,
        }
    }
    /// Everything allowed (secrets are still redacted).
    pub const fn permissive() -> Self {
        DataPolicy {
            allow_cmdline: true,
            allow_usernames: true,
            allow_ips: true,
            allow_hostnames: true,
            allow_file_paths: true,
            allow_raw: true,
        }
    }
}

/// One policy for local providers and one for external providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySet {
    pub local: DataPolicy,
    pub external: DataPolicy,
}

impl Default for PolicySet {
    /// Local: everything except raw records. External: strict.
    fn default() -> Self {
        PolicySet { local: DataPolicy { allow_raw: false, ..DataPolicy::permissive() }, external: DataPolicy::strict() }
    }
}

impl PolicySet {
    pub fn for_provider(&self, is_local: bool) -> &DataPolicy {
        if is_local { &self.local } else { &self.external }
    }
}

/// Category of a pseudonymized value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PseudonymKind {
    User,
    Host,
    Ip,
    Path,
    Id,
}

impl PseudonymKind {
    fn prefix(self) -> &'static str {
        match self {
            PseudonymKind::User => "user",
            PseudonymKind::Host => "host",
            PseudonymKind::Ip => "ip",
            PseudonymKind::Path => "path",
            PseudonymKind::Id => "id",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

static PSEUDONYM_RE: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:user|host|ip|path|id)_[0-9]+\b"));

/// Stable pseudonyms and the reverse map.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PseudonymMap {
    /// pseudonym → real value.
    reverse: BTreeMap<String, String>,
    #[serde(skip)]
    forward: HashMap<(PseudonymKind, String), String>,
    counters: [u32; 5],
}

impl fmt::Debug for PseudonymMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PseudonymMap({} entries)", self.reverse.len())
    }
}

impl PseudonymMap {
    fn norm(kind: PseudonymKind, real: &str) -> String {
        match kind {
            PseudonymKind::User | PseudonymKind::Host => real.trim().to_lowercase(),
            PseudonymKind::Path => real.trim().to_string(),
            _ => real.trim().to_string(),
        }
    }

    /// Pseudonym for `real` (created on first use).
    pub fn pseudonym(&mut self, kind: PseudonymKind, real: &str) -> String {
        if self.forward.is_empty() && !self.reverse.is_empty() {
            self.rebuild_forward();
        }
        let key = (kind, Self::norm(kind, real));
        if let Some(p) = self.forward.get(&key) {
            return p.clone();
        }
        let c = &mut self.counters[kind.index()];
        *c += 1;
        let p = format!("{}_{}", kind.prefix(), c);
        self.forward.insert(key, p.clone());
        self.reverse.insert(p.clone(), real.trim().to_string());
        p
    }

    fn rebuild_forward(&mut self) {
        for (p, real) in &self.reverse {
            let kind = match p.split('_').next() {
                Some("user") => PseudonymKind::User,
                Some("host") => PseudonymKind::Host,
                Some("ip") => PseudonymKind::Ip,
                Some("path") => PseudonymKind::Path,
                _ => PseudonymKind::Id,
            };
            self.forward.insert((kind, Self::norm(kind, real)), p.clone());
        }
    }

    /// Real value of a pseudonym.
    pub fn real(&self, pseudonym: &str) -> Option<&str> {
        self.reverse.get(pseudonym).map(|s| s.as_str())
    }

    /// Number of pseudonyms.
    pub fn len(&self) -> usize {
        self.reverse.len()
    }
    pub fn is_empty(&self) -> bool {
        self.reverse.is_empty()
    }

    /// Replace every known pseudonym in `text` by its real value. Unknown
    /// pseudonym-like tokens (e.g. ones the model invented) stay unchanged.
    pub fn restore(&self, text: &str) -> String {
        PSEUDONYM_RE
            .replace_all(text, |c: &Captures| {
                let m = c.get(0).map(|m| m.as_str()).unwrap_or("");
                self.reverse.get(m).cloned().unwrap_or_else(|| m.to_string())
            })
            .into_owned()
    }

    /// [`restore`](Self::restore) applied to every string in a JSON value.
    pub fn restore_value(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.restore(s),
            Value::Array(a) => a.iter_mut().for_each(|x| self.restore_value(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.restore_value(x)),
            _ => {}
        }
    }
}

/// What was redacted (summary counts, for `ai_analyses.request_meta`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redactions {
    pub secrets: u32,
    pub cmdlines_withheld: u32,
    pub raw_withheld: u32,
    pub usernames_pseudonymized: u32,
    pub hostnames_pseudonymized: u32,
    pub ips_pseudonymized: u32,
    pub paths_pseudonymized: u32,
    pub ids_pseudonymized: u32,
    pub fields_truncated: u32,
    pub events_dropped: u32,
}

/// Limits applied by [`sanitize_events_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanitizeOptions {
    /// Maximum events in one prompt (`max_events_per_prompt`).
    pub max_events: usize,
    /// Token budget for the serialized events (None = unlimited).
    pub max_tokens: Option<usize>,
    /// Long strings are cut to this many characters.
    pub max_field_chars: usize,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        SanitizeOptions { max_events: 50, max_tokens: None, max_field_chars: 2000 }
    }
}

/// Result of [`sanitize_events`].
#[derive(Debug, Clone)]
pub struct Sanitized {
    /// JSON array of the sanitized events (what goes into the prompt).
    pub events_json: String,
    pub redactions: Redactions,
    pub pseudonyms: PseudonymMap,
    pub events_total: usize,
    pub events_included: usize,
    pub estimated_tokens: usize,
}

/// Conservative token estimate (≈3 characters per token for JSON-heavy text).
pub fn estimate_tokens(s: &str) -> usize {
    s.chars().count().div_ceil(3)
}

/// Sanitize events with default limits.
pub fn sanitize_events(events: &[Event], policy: &DataPolicy) -> Sanitized {
    sanitize_events_with(events, policy, &SanitizeOptions::default())
}

/// Sanitize events with explicit limits.
pub fn sanitize_events_with(events: &[Event], policy: &DataPolicy, opts: &SanitizeOptions) -> Sanitized {
    let mut s = Sanitizer::new(*policy);
    let values = s.events(events, opts);
    let events_json = Value::Array(values.clone()).to_string();
    let (pseudonyms, redactions) = s.finish();
    Sanitized {
        estimated_tokens: estimate_tokens(&events_json),
        events_json,
        redactions,
        pseudonyms,
        events_total: events.len(),
        events_included: values.len(),
    }
}

// ---------------------------------------------------------------------------
// Secret patterns
// ---------------------------------------------------------------------------

/// Compile a literal pattern. Proven invariant: every pattern in this module
/// is a constant that the unit tests compile (`all_patterns_compile`).
#[allow(clippy::expect_used)]
fn re(p: &str) -> Regex {
    Regex::new(p).expect("static regex must compile")
}

const REDACTED: &str = "[REDACTED]";

/// (pattern, replacement) pairs; `$1`.. refer to kept prefixes.
static SECRET_PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (re(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), "[REDACTED PRIVATE KEY]"),
        (re(r"([A-Za-z][A-Za-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@"), "${1}[REDACTED]@"),
        (
            re(r"(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:(?:bearer|basic|token|digest|negotiate|ntlm)\s+)?[A-Za-z0-9._~+/=\-]+"),
            "${1}[REDACTED]",
        ),
        (re(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]{8,}"), "${1}[REDACTED]"),
        (re(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)(?:'[^']*'|\x22[^\x22]*\x22|\S+)"), "${1}[REDACTED]"),
        (re(r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)[^/\s]\S*"), "${1}[REDACTED]"),
        (re(r"(?i)(\bmysql(?:dump|admin)?(?:\.exe)?\b[^\n]*?\s-p)[^\s-]\S*"), "${1}[REDACTED]"),
        (re(r"(?i)(\bsshpass\s+-p\s*)\S+"), "${1}[REDACTED]"),
        (
            re(
                r"(?i)(\s--?(?:password|passwd|pass|pwd|token|secret|api-?key|access-?key|secret-?key|client-?secret|auth-?token)(?:\s+|=))(?:'[^']*'|\x22[^\x22]*\x22|\S+)",
            ),
            "${1}[REDACTED]",
        ),
        (
            re(
                r#"(?i)([A-Za-z0-9_.\-]*(?:password|passwd|pwd|passphrase|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|credentials?)[A-Za-z0-9_.\-]*["']?\s*[:=]\s*["']?)[^\s"'&;,}]+"#,
            ),
            "${1}[REDACTED]",
        ),
        (re(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), REDACTED),
        (re(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), REDACTED),
        (re(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), REDACTED),
        (re(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), REDACTED),
        (re(r"\bsk-[A-Za-z0-9_\-]{16,}"), REDACTED),
        (re(r"\b[rs]k_live_[A-Za-z0-9]{16,}"), REDACTED),
        (re(r"\bAIza[0-9A-Za-z_\-]{35}\b"), REDACTED),
        (re(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), REDACTED),
    ]
});

/// Redact secret-looking substrings. Returns the new text and the number of
/// redactions.
pub fn redact_secrets(text: &str) -> (String, u32) {
    let mut out = text.to_string();
    let mut n = 0u32;
    for (pat, rep) in SECRET_PATTERNS.iter() {
        let count = pat.find_iter(&out).count() as u32;
        if count > 0 {
            n += count;
            out = pat.replace_all(&out, *rep).into_owned();
        }
    }
    (out, n)
}

fn is_secret_key_name(k: &str) -> bool {
    let l = k.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "private_key",
        "credential",
        "authorization",
        "cookie",
    ]
    .iter()
    .any(|w| l.contains(w))
}

static IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}\b"));
/// IPv6 candidates (validated with `parse::<IpAddr>()` before use).
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*"));

/// Classification hint kept next to an IP pseudonym.
pub fn ip_hint(ip: &str) -> &'static str {
    let Ok(addr) = ip.trim().trim_start_matches('[').trim_end_matches(']').split('%').next().unwrap_or("").parse::<IpAddr>() else {
        return "invalid";
    };
    match addr {
        IpAddr::V4(a) => {
            if a.is_loopback() {
                "loopback"
            } else if a.is_private() || (a.octets()[0] == 100 && (a.octets()[1] & 0xC0) == 64) {
                "private"
            } else if a.is_link_local() {
                "link_local"
            } else if a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_documentation() {
                "special"
            } else {
                "public"
            }
        }
        IpAddr::V6(a) => {
            if a.is_loopback() {
                "loopback"
            } else if (a.segments()[0] & 0xfe00) == 0xfc00 {
                "private"
            } else if (a.segments()[0] & 0xffc0) == 0xfe80 {
                "link_local"
            } else if a.is_unspecified() || a.is_multicast() {
                "special"
            } else if let Some(v4) = a.to_ipv4_mapped() {
                ip_hint(&v4.to_string())
            } else {
                "public"
            }
        }
    }
}

fn is_well_known_account(u: &str) -> bool {
    let l = u.trim().to_lowercase();
    let short = l.rsplit(['\\', '/']).next().unwrap_or(&l).to_string();
    let short = short.split('@').next().unwrap_or(&short);
    [
        "root",
        "system",
        "localsystem",
        "local service",
        "localservice",
        "network service",
        "networkservice",
        "administrator",
        "administrators",
        "trustedinstaller",
        "nobody",
        "daemon",
        "www-data",
        "sshd",
        "-",
        "",
        "anonymous logon",
        "dwm-1",
        "umfd-0",
        "umfd-1",
        "guest",
    ]
    .contains(&short)
}

fn is_well_known_domain(d: &str) -> bool {
    matches!(
        d.trim().to_lowercase().as_str(),
        "nt authority" | "builtin" | "workgroup" | "nt service" | "window manager" | "font driver host" | ""
    )
}

fn is_well_known_id(id: &str) -> bool {
    let t = id.trim();
    t == "0"
        || t.eq_ignore_ascii_case("S-1-5-18")
        || t.eq_ignore_ascii_case("S-1-5-19")
        || t.eq_ignore_ascii_case("S-1-5-20")
        || t.to_ascii_uppercase().starts_with("S-1-5-32-")
        || t == "4294967295"
}

// ---------------------------------------------------------------------------
// Sanitizer
// ---------------------------------------------------------------------------

/// Stateful sanitizer: keeps one pseudonym space across events and free
/// text (incident title, detections, ...).
pub struct Sanitizer {
    policy: DataPolicy,
    map: PseudonymMap,
    red: Redactions,
    /// lowercase real value → pseudonym text, for free-text replacement.
    known: BTreeMap<String, String>,
    known_re: Option<Regex>,
    known_dirty: bool,
}

impl Sanitizer {
    pub fn new(policy: DataPolicy) -> Self {
        Sanitizer {
            policy,
            map: PseudonymMap::default(),
            red: Redactions::default(),
            known: BTreeMap::new(),
            known_re: None,
            known_dirty: false,
        }
    }

    pub fn policy(&self) -> &DataPolicy {
        &self.policy
    }

    fn remember(&mut self, real: &str, shown: &str) {
        let r = real.trim();
        if r.chars().count() >= 3 && !self.known.contains_key(&r.to_lowercase()) {
            self.known.insert(r.to_lowercase(), shown.to_string());
            self.known_dirty = true;
        }
    }

    fn pseudo(&mut self, kind: PseudonymKind, real: &str) -> String {
        let p = self.map.pseudonym(kind, real);
        let shown = if kind == PseudonymKind::Ip { format!("{p} ({})", ip_hint(real)) } else { p };
        match kind {
            PseudonymKind::User => self.red.usernames_pseudonymized += 1,
            PseudonymKind::Host => self.red.hostnames_pseudonymized += 1,
            PseudonymKind::Ip => self.red.ips_pseudonymized += 1,
            PseudonymKind::Path => self.red.paths_pseudonymized += 1,
            PseudonymKind::Id => self.red.ids_pseudonymized += 1,
        }
        self.remember(real, &shown);
        shown
    }

    /// Apply the policy to one structured string field at `obj[key]`.
    fn field(&mut self, obj: &mut serde_json::Map<String, Value>, key: &str, kind: FieldKind) {
        let Some(Value::String(s)) = obj.get(key) else { return };
        let s = s.clone();
        if s.trim().is_empty() {
            return;
        }
        let new = match kind {
            FieldKind::User if !self.policy.allow_usernames => {
                if is_well_known_account(&s) {
                    None
                } else {
                    Some(Value::String(self.pseudo(PseudonymKind::User, &s)))
                }
            }
            FieldKind::Domain if !self.policy.allow_hostnames => {
                if is_well_known_domain(&s) {
                    None
                } else {
                    Some(Value::String(self.pseudo(PseudonymKind::Host, &s)))
                }
            }
            FieldKind::UserId if !self.policy.allow_usernames => {
                if is_well_known_id(&s) {
                    None
                } else {
                    Some(Value::String(self.pseudo(PseudonymKind::Id, &s)))
                }
            }
            FieldKind::Host if !self.policy.allow_hostnames => Some(Value::String(self.pseudo(PseudonymKind::Host, &s))),
            FieldKind::Ip if !self.policy.allow_ips => {
                if s.parse::<IpAddr>().is_ok() || s.contains(':') || s.contains('.') {
                    Some(Value::String(self.pseudo(PseudonymKind::Ip, &s)))
                } else {
                    None
                }
            }
            FieldKind::Path if !self.policy.allow_file_paths => Some(Value::String(self.pseudo(PseudonymKind::Path, &s))),
            FieldKind::Cmdline if !self.policy.allow_cmdline => {
                self.red.cmdlines_withheld += 1;
                Some(Value::String("[withheld by data policy]".into()))
            }
            _ => None,
        };
        if let Some(v) = new {
            obj.insert(key.to_string(), v);
        }
    }

    fn apply_fields(&mut self, v: &mut Value, section: &str, spec: &[(&str, FieldKind)]) {
        if let Some(Value::Object(obj)) = v.get_mut(section) {
            for (k, kind) in spec {
                self.field(obj, k, *kind);
            }
        }
    }

    /// Structured pass for one event (policy fields only).
    fn structured(&mut self, ev: &Event) -> Value {
        let mut v = serde_json::to_value(ev).unwrap_or(Value::Null);
        if let Value::Object(o) = &mut v {
            for k in ["id", "observed_at", "agent_id", "system_id"] {
                o.remove(k);
            }
            self.field(o, "host", FieldKind::Host);
            if o.contains_key("raw") && !self.policy.allow_raw {
                o.remove("raw");
                self.red.raw_withheld += 1;
            }
        }
        use FieldKind::*;
        self.apply_fields(&mut v, "actor", &[("user", User), ("domain", Domain), ("id", UserId), ("effective_id", UserId)]);
        self.apply_fields(
            &mut v,
            "process",
            &[("user", User), ("exe", Path), ("cwd", Path), ("parent_exe", Path), ("cmdline", Cmdline), ("parent_cmdline", Cmdline)],
        );
        self.apply_fields(&mut v, "file", &[("path", Path), ("old_path", Path), ("owner", User)]);
        self.apply_fields(&mut v, "network", &[("src_ip", Ip), ("dst_ip", Ip), ("dst_host", Host), ("dns_query", Host)]);
        if (!self.policy.allow_ips || !self.policy.allow_hostnames)
            && let Some(Value::Array(ans)) = v.pointer_mut("/network/dns_answers")
        {
            let items: Vec<String> = ans.iter().filter_map(|a| a.as_str().map(|s| s.to_string())).collect();
            let mut out = Vec::new();
            for a in items {
                let is_ip = a.parse::<IpAddr>().is_ok();
                out.push(Value::String(if is_ip && !self.policy.allow_ips {
                    self.pseudo(PseudonymKind::Ip, &a)
                } else if !is_ip && !self.policy.allow_hostnames {
                    self.pseudo(PseudonymKind::Host, &a)
                } else {
                    a
                }));
            }
            *ans = out;
        }
        self.apply_fields(
            &mut v,
            "auth",
            &[("user", User), ("target_user", User), ("domain", Domain), ("src_ip", Ip), ("src_host", Host), ("command", Cmdline)],
        );
        self.apply_fields(&mut v, "service", &[("exe", Path), ("account", User)]);
        v
    }

    fn rebuild_known_re(&mut self) {
        if !self.known_dirty {
            return;
        }
        self.known_dirty = false;
        let mut vals: Vec<&String> = self.known.keys().collect();
        vals.sort_by_key(|v| std::cmp::Reverse(v.len()));
        let parts: Vec<String> = vals
            .iter()
            .map(|v| {
                let first_word = v.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_');
                let last_word = v.chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_');
                format!("{}{}{}", if first_word { r"\b" } else { "" }, regex::escape(v), if last_word { r"\b" } else { "" })
            })
            .collect();
        self.known_re = if parts.is_empty() { None } else { Regex::new(&format!("(?i)(?:{})", parts.join("|"))).ok() };
    }

    /// Apply the host-name rule to a single value (e.g. a system's hostname
    /// from incident context).
    pub fn hostname(&mut self, s: &str) -> String {
        if self.policy.allow_hostnames || s.trim().is_empty() { self.text(s) } else { self.pseudo(PseudonymKind::Host, s) }
    }

    /// Apply the user-name rule to a single value.
    pub fn username(&mut self, s: &str) -> String {
        if self.policy.allow_usernames || s.trim().is_empty() || is_well_known_account(s) {
            self.text(s)
        } else {
            self.pseudo(PseudonymKind::User, s)
        }
    }

    /// Sanitize free text: secrets always; known real values → pseudonyms;
    /// IP addresses when IPs are not allowed.
    pub fn text(&mut self, s: &str) -> String {
        let (mut out, n) = redact_secrets(s);
        self.red.secrets += n;
        self.rebuild_known_re();
        if let Some(r) = &self.known_re {
            let known = &self.known;
            out = r
                .replace_all(&out, |c: &Captures| {
                    let m = c.get(0).map(|m| m.as_str()).unwrap_or("");
                    known.get(&m.to_lowercase()).cloned().unwrap_or_else(|| m.to_string())
                })
                .into_owned();
        }
        if !self.policy.allow_ips {
            for pat in [&*IPV4_RE, &*IPV6_RE] {
                out = pat
                    .replace_all(&out, |c: &Captures| {
                        let m = c.get(0).map(|m| m.as_str()).unwrap_or("");
                        if m.parse::<IpAddr>().is_ok() { self.pseudo(PseudonymKind::Ip, m) } else { m.to_string() }
                    })
                    .into_owned();
            }
        }
        out
    }

    /// Sanitize every string in an arbitrary JSON value (free-text rules),
    /// redacting values under secret-looking keys.
    pub fn value(&mut self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.value(x)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| {
                        if is_secret_key_name(k) && !x.is_null() && !x.is_boolean() {
                            self.red.secrets += 1;
                            (k.clone(), Value::String(REDACTED.into()))
                        } else {
                            (k.clone(), self.value(x))
                        }
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// Select, sanitize and fit events. Returns the sanitized JSON values in
    /// chronological order.
    pub fn events(&mut self, events: &[Event], opts: &SanitizeOptions) -> Vec<Value> {
        let selected = select_events(events, opts.max_events.max(1));
        self.red.events_dropped += (events.len() - selected.len()) as u32;
        // Pass 1: structured fields (collect pseudonyms for all events first).
        let structured: Vec<(usize, Value)> = selected.iter().map(|&i| (i, self.structured(&events[i]))).collect();
        // Pass 2: free-text rules on every string + truncation.
        let mut values: Vec<(usize, Value)> = structured
            .into_iter()
            .map(|(i, v)| {
                let mut v = self.value(&v);
                self.truncate_strings(&mut v, opts.max_field_chars);
                (i, v)
            })
            .collect();
        // Fit into the token budget.
        if let Some(budget) = opts.max_tokens {
            let total = |vals: &[(usize, Value)]| estimate_tokens(&Value::Array(vals.iter().map(|(_, v)| v.clone()).collect()).to_string());
            while values.len() > 1 && total(&values) > budget {
                // drop the least important event (lowest severity, not first/last)
                let n = values.len();
                let victim = (0..n)
                    .filter(|&k| n <= 2 || (k != 0 && k != n - 1))
                    .min_by_key(|&k| (events[values[k].0].severity, std::cmp::Reverse(k)))
                    .unwrap_or(n - 1);
                values.remove(victim);
                self.red.events_dropped += 1;
            }
            let mut limit = opts.max_field_chars;
            while total(&values) > budget && limit > 64 {
                limit /= 2;
                for (_, v) in values.iter_mut() {
                    self.truncate_strings(v, limit);
                }
            }
        }
        values.into_iter().map(|(_, v)| v).collect()
    }

    fn truncate_strings(&mut self, v: &mut Value, max: usize) {
        match v {
            Value::String(s) => {
                if s.chars().count() > max {
                    let mut t: String = s.chars().take(max).collect();
                    t.push_str("…[truncated]");
                    *s = t;
                    self.red.fields_truncated += 1;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.truncate_strings(x, max)),
            Value::Object(o) => o.values_mut().for_each(|x| self.truncate_strings(x, max)),
            _ => {}
        }
    }

    /// Current redaction counts.
    pub fn redactions(&self) -> Redactions {
        self.red
    }

    /// Finish and return the pseudonym map and the redaction counts.
    pub fn finish(self) -> (PseudonymMap, Redactions) {
        (self.map, self.red)
    }
}

#[derive(Debug, Clone, Copy)]
enum FieldKind {
    User,
    UserId,
    Domain,
    Host,
    Ip,
    Path,
    Cmdline,
}

/// Choose at most `max` events: always the first and the last (by time),
/// then the highest severities. Returned indices are in chronological order.
pub fn select_events(events: &[Event], max: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| (events[i].ts, i));
    if order.len() <= max {
        return order;
    }
    let mut chosen: Vec<usize> = Vec::with_capacity(max);
    if let Some(&f) = order.first() {
        chosen.push(f);
    }
    if max >= 2
        && let Some(&l) = order.last()
    {
        chosen.push(l);
    }
    let mut rest: Vec<usize> = order[1..order.len() - 1].to_vec();
    rest.sort_by_key(|&i| (std::cmp::Reverse(events[i].severity), events[i].ts, i));
    for i in rest {
        if chosen.len() >= max {
            break;
        }
        chosen.push(i);
    }
    chosen.sort_by_key(|&i| (events[i].ts, i));
    chosen
}

/// Highest severity among events (Info when empty).
pub fn max_severity(events: &[Event]) -> Severity {
    events.iter().map(|e| e.severity).max().unwrap_or(Severity::Info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_patterns_compile() {
        assert!(SECRET_PATTERNS.len() > 10);
        assert!(IPV4_RE.is_match("1.2.3.4"));
        assert!(IPV6_RE.is_match("fe80::1"));
        assert!(PSEUDONYM_RE.is_match("user_1"));
    }

    #[test]
    fn secrets_redacted() {
        let cases = [
            ("mysql -u root -pS3cr3t db", "S3cr3t"),
            ("curl https://admin:hunter2@example.com/x", "hunter2"),
            ("curl -H 'Authorization: Bearer abcdefghijklmnop'", "abcdefghijklmnop"),
            ("app --password hunter2 --verbose", "hunter2"),
            ("DB_PASSWORD=topsecret ./run", "topsecret"),
            ("export API_KEY=\"xyz123456\"", "xyz123456"),
            ("key AKIAABCDEFGHIJKLMNOP used", "AKIAABCDEFGHIJKLMNOP"),
            ("token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
            ("net user bob Passw0rd! /add", "Passw0rd!"),
            ("$p = ConvertTo-SecureString 'Pa55' -AsPlainText -Force", "Pa55"),
            ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmn", "eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
        ];
        for (input, secret) in cases {
            let (out, n) = redact_secrets(input);
            assert!(n > 0, "no redaction in {input:?}");
            assert!(!out.contains(secret), "{secret:?} still in {out:?}");
        }
        let (out, n) = redact_secrets("ls -la /tmp --passive");
        assert_eq!(n, 0, "{out}");
    }

    #[test]
    fn ip_hints() {
        assert_eq!(ip_hint("10.1.2.3"), "private");
        assert_eq!(ip_hint("127.0.0.1"), "loopback");
        assert_eq!(ip_hint("8.8.8.8"), "public");
        assert_eq!(ip_hint("::1"), "loopback");
        assert_eq!(ip_hint("fd00::1"), "private");
        assert_eq!(ip_hint("fe80::1"), "link_local");
        assert_eq!(ip_hint("2001:4860::8888"), "public");
    }

    #[test]
    fn restore_uses_word_boundaries() {
        let mut m = PseudonymMap::default();
        for i in 0..10 {
            m.pseudonym(PseudonymKind::User, &format!("person{i}"));
        }
        assert_eq!(m.restore("user_1 and user_10 and user_99"), "person0 and person9 and user_99");
    }
}
