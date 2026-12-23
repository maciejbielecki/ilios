//! Rule definition types and the strict YAML rule parser.

use chrono::{DateTime, Duration, TimeZone, Utc};
use ilios_core::{Event, OsFamily, Severity};
use serde::{Deserialize, Serialize};

use crate::cond::{Condition, Op, Predicate, Transform};
use crate::diag::{Diagnostic, Diags};
use crate::field::{FieldPath, KNOWN_PATHS};
use crate::template::Template;
use crate::util::uuid_from;
use crate::yaml::{self, Node, NodeKind};

/// Longest accepted window / cooldown (30 days).
pub const MAX_WINDOW_SECS: u64 = 30 * 24 * 3600;

/// A detection rule. Produced by [`validate`]; serializable to JSON (this is
/// what the server stores in `detection_rules.definition`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    /// Stable slug, e.g. `linux-ssh-bruteforce`.
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    /// Incident category, e.g. `credential_access`, `persistence`.
    pub category: String,
    /// Only evaluate events from this OS family (`None` = any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<OsFamily>,
    /// MITRE ATT&CK technique / tactic ids.
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// 0..1, how likely a hit is a true positive.
    pub confidence: f32,
    /// Title template (`{{dotted.field}}` interpolation).
    pub title: String,
    /// Summary template.
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub potential_impact: String,
    #[serde(default)]
    pub recommended_response: String,
    #[serde(default)]
    pub false_positives: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    /// Extra event fields that extend the incident grouping key.
    #[serde(default)]
    pub group_by: Vec<String>,
    pub detect: Detect,
    /// Embedded test cases (see [`crate::run_rule_tests`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<RuleTest>,
}

fn yes() -> bool {
    true
}

/// The detection logic of a rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Detect {
    /// Stateless: every matching event is a hit.
    Match {
        condition: Condition,
    },
    Threshold(Threshold),
    Sequence(Sequence),
    Absence(Absence),
}

impl Detect {
    pub fn kind(&self) -> &'static str {
        match self {
            Detect::Match { .. } => "match",
            Detect::Threshold(_) => "threshold",
            Detect::Sequence(_) => "sequence",
            Detect::Absence(_) => "absence",
        }
    }
}

/// `count` matching events (or `count` distinct values of `distinct`) per
/// `group_by` group within `window_secs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Threshold {
    pub condition: Condition,
    #[serde(default)]
    pub group_by: Vec<String>,
    pub count: u32,
    pub window_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<String>,
    /// Quiet period after which a group re-arms. Defaults to the window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<u64>,
    /// Count across all hosts/systems (default: per system and host).
    #[serde(default)]
    pub across_hosts: bool,
}

/// Ordered steps for the same correlation key within a window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sequence {
    pub window_secs: u64,
    #[serde(default)]
    pub by: Vec<String>,
    /// Correlate across hosts/systems (default: same system and host).
    #[serde(default)]
    pub across_hosts: bool,
    pub steps: Vec<SequenceStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SequenceStep {
    #[serde(default)]
    pub name: String,
    pub condition: Condition,
    /// How many matching events this step needs (default 1).
    #[serde(default = "one")]
    pub count: u32,
    /// Per-step correlation fields (same length as the sequence `by`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Vec<String>>,
}

fn one() -> u32 {
    1
}

/// A `trigger` event that is not followed by an `expected` event with the
/// same key within `within_secs`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Absence {
    pub trigger: Condition,
    pub expected: Condition,
    pub within_secs: u64,
    #[serde(default)]
    pub by: Vec<String>,
}

/// One embedded test case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleTest {
    pub name: String,
    /// Exact number of detections this rule must produce for `events`.
    pub expect: u32,
    pub events: Vec<Event>,
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Parse and validate a YAML rule. On failure every problem found is returned
/// with its 1-based source line.
pub fn validate(yaml_src: &str) -> Result<Rule, Vec<Diagnostic>> {
    let root = yaml::parse(yaml_src)?;
    let mut p = RuleParser { d: Diags::default(), regexes: 0, test_events: 0, test_bytes: 0 };
    let rule = p.rule(&root);
    if !p.d.is_empty() {
        return Err(p.d.into_sorted());
    }
    let rule = rule.ok_or_else(|| vec![Diagnostic::new(1, 1, "invalid rule")])?;
    // Final full compile (regexes, templates) – should never fail after the
    // checks above, but keeps validate() the single source of truth.
    crate::engine::CompiledRule::new(&rule)?;
    Ok(rule)
}

impl Rule {
    /// Same as [`validate`].
    pub fn from_yaml(yaml_src: &str) -> Result<Rule, Vec<Diagnostic>> {
        validate(yaml_src)
    }

    /// Check a rule that was not produced by [`validate`] (e.g. deserialized
    /// from JSON). Diagnostics have no line numbers.
    pub fn check(&self) -> Result<(), Vec<Diagnostic>> {
        crate::engine::CompiledRule::new(self).map(|_| ())
    }
}

const TOP_KEYS: &[&str] = &[
    "id",
    "name",
    "description",
    "severity",
    "category",
    "os",
    "mitre",
    "tags",
    "enabled",
    "confidence",
    "title",
    "summary",
    "potential_impact",
    "recommended_response",
    "false_positives",
    "references",
    "author",
    "group_by",
    "detect",
    "tests",
];

/// Regular expressions in one rule, at most: each may take megabytes when compiled.
const MAX_REGEXES: usize = 64;
/// Limits of the events the embedded tests of one rule expand to.
const MAX_TEST_EVENTS: usize = 50_000;
const MAX_TEST_BYTES: usize = 32 * 1024 * 1024;

struct RuleParser {
    d: Diags,
    regexes: usize,
    test_events: usize,
    test_bytes: usize,
}

fn get<'a>(m: &'a [(Node, Node)], key: &str) -> Option<&'a Node> {
    m.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
}

fn is_slug(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

pub(crate) fn is_mitre(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |x: &[u8]| !x.is_empty() && x.iter().all(u8::is_ascii_digit);
    if let Some(rest) = s.strip_prefix("TA") {
        return rest.len() == 4 && digits(rest.as_bytes());
    }
    if b.first() != Some(&b'T') {
        return false;
    }
    let rest = &s[1..];
    match rest.split_once('.') {
        None => rest.len() == 4 && digits(rest.as_bytes()),
        Some((a, c)) => a.len() == 4 && digits(a.as_bytes()) && c.len() == 3 && digits(c.as_bytes()),
    }
}

/// Parse `30s`, `5m`, `2h`, `1d` or a plain number of seconds.
pub(crate) fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = if let Some(n) = s.strip_suffix("ms") {
        // Sub-second precision is not supported; accept whole seconds only.
        let v: u64 = n.trim().parse().ok()?;
        return v.is_multiple_of(1000).then_some(v / 1000);
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86400)
    } else {
        (s, 1)
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mult)
}

pub(crate) fn format_duration(secs: u64) -> String {
    if secs > 0 && secs.is_multiple_of(86400) {
        format!("{}d", secs / 86400)
    } else if secs > 0 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs > 0 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Parse `path[|transform][|op][|cs]`.
fn parse_field_key(key: &str) -> Result<(String, Option<Transform>, Option<Op>, bool), String> {
    let mut parts = key.split('|');
    let path = parts.next().unwrap_or_default().trim().to_string();
    let (mut transform, mut op, mut cs) = (None, None, false);
    for m in parts {
        let m = m.trim();
        if m == "cs" {
            cs = true;
        } else if let Some(t) = Transform::parse(m) {
            if transform.replace(t).is_some() {
                return Err(format!("more than one transform in {key:?}"));
            }
        } else if let Some(o) = Op::parse(m) {
            if op.replace(o).is_some() {
                return Err(format!("more than one operator in {key:?}"));
            }
        } else {
            let ops: Vec<&str> = Op::ALL.iter().map(|o| o.as_str()).collect();
            return Err(format!(
                "unknown modifier {m:?} in {key:?}; operators: {}; transforms: len, entropy, basename; flag: cs",
                ops.join(", ")
            ));
        }
    }
    FieldPath::parse(&path)?;
    Ok((path, transform, op, cs))
}

impl RuleParser {
    fn err(&mut self, n: &Node, msg: impl Into<String>) {
        self.d.err(n.line, n.col, msg);
    }

    fn map<'a>(&mut self, n: &'a Node, what: &str) -> Option<&'a [(Node, Node)]> {
        match n.as_map() {
            Some(m) => Some(m),
            None => {
                self.err(n, format!("{what} must be a mapping, found {}", n.kind_name()));
                None
            }
        }
    }

    fn check_keys(&mut self, m: &[(Node, Node)], allowed: &[&str], what: &str) {
        for (k, _) in m {
            let key = k.as_str().unwrap_or_default();
            if !allowed.contains(&key) {
                self.err(k, format!("unknown key {key:?} in {what}; allowed: {}", allowed.join(", ")));
            }
        }
    }

    fn string(&mut self, n: &Node, what: &str) -> Option<String> {
        match &n.kind {
            NodeKind::Scalar(s, _) if !n.is_null() => Some(s.clone()),
            _ => {
                self.err(n, format!("{what} must be a string, found {}", n.kind_name()));
                None
            }
        }
    }

    fn string_list(&mut self, n: &Node, what: &str) -> Vec<String> {
        match &n.kind {
            NodeKind::Seq(items) => items.iter().filter_map(|i| self.string(i, what)).collect(),
            NodeKind::Scalar(..) if n.is_null() => Vec::new(),
            NodeKind::Scalar(..) => self.string(n, what).into_iter().collect(),
            NodeKind::Map(_) => {
                self.err(n, format!("{what} must be a list of strings"));
                Vec::new()
            }
        }
    }

    fn field_list(&mut self, n: &Node, what: &str) -> Vec<String> {
        let items: Vec<(String, usize, usize)> = match &n.kind {
            NodeKind::Seq(items) => items.iter().filter_map(|i| self.string(i, what).map(|s| (s, i.line, i.col))).collect(),
            _ => self.string(n, what).map(|s| vec![(s, n.line, n.col)]).unwrap_or_default(),
        };
        let mut out = Vec::new();
        for (s, line, col) in items {
            match FieldPath::parse(&s) {
                Ok(_) => out.push(s),
                Err(e) => self.d.err(line, col, format!("{what}: {e}")),
            }
        }
        if out.len() > 8 {
            self.err(n, format!("{what}: at most 8 fields"));
        }
        out
    }

    fn duration(&mut self, n: &Node, what: &str) -> Option<u64> {
        let s = self.string(n, what)?;
        match parse_duration(&s) {
            Some(v) if v > 0 && v <= MAX_WINDOW_SECS => Some(v),
            Some(_) => {
                self.err(n, format!("{what} must be between 1s and 30d"));
                None
            }
            None => {
                self.err(n, format!("{what}: invalid duration {s:?} (use e.g. 30s, 5m, 2h, 1d)"));
                None
            }
        }
    }

    fn count(&mut self, n: &Node, what: &str, max: u32) -> Option<u32> {
        match n.as_f64() {
            Some(v) if v.fract() == 0.0 && v >= 1.0 && v <= f64::from(max) => Some(v as u32),
            _ => {
                self.err(n, format!("{what} must be an integer between 1 and {max}"));
                None
            }
        }
    }

    fn template(&mut self, n: &Node, what: &str) -> Option<String> {
        let s = self.string(n, what)?;
        if let Err(e) = Template::parse(&s) {
            self.err(n, format!("{what}: {e}"));
        }
        Some(s)
    }

    fn rule(&mut self, root: &Node) -> Option<Rule> {
        let m = self.map(root, "a rule")?;
        self.check_keys(m, TOP_KEYS, "rule");
        let req = |p: &mut Self, key: &str| -> Option<&Node> {
            let v = get(m, key);
            if v.is_none() {
                p.d.err(root.line, root.col, format!("missing required key {key:?}"));
            }
            v
        };

        let id = req(self, "id").and_then(|n| {
            let s = self.string(n, "id")?;
            if !is_slug(&s, 96) {
                self.err(n, "id must be a slug: lowercase letters, digits, '-', '_', '.', at most 96 characters");
            }
            Some(s)
        });
        let name = req(self, "name").and_then(|n| {
            let s = self.string(n, "name")?;
            if s.trim().is_empty() || s.len() > 200 {
                self.err(n, "name must be 1..200 characters");
            }
            Some(s)
        });
        let description = get(m, "description").and_then(|n| self.string(n, "description")).unwrap_or_default();
        let severity = req(self, "severity").and_then(|n| {
            let s = self.string(n, "severity")?;
            match s.parse::<Severity>() {
                Ok(v) => Some(v),
                Err(_) => {
                    self.err(n, format!("invalid severity {s:?}; use info, low, medium, high or critical"));
                    None
                }
            }
        });
        let category = req(self, "category").and_then(|n| {
            let s = self.string(n, "category")?;
            if !(is_slug(&s, 64) && s.chars().all(|c| c.is_ascii_lowercase() || c == '_')) {
                self.err(n, "category must be lowercase snake_case, e.g. credential_access");
            }
            Some(s)
        });
        let os = match get(m, "os") {
            None => None,
            Some(n) if n.is_null() => None,
            Some(n) => match self.string(n, "os").as_deref() {
                Some("any") | None => None,
                Some(s) => match s.parse::<OsFamily>() {
                    Ok(o) => Some(o),
                    Err(_) => {
                        self.err(n, format!("invalid os {s:?}; use windows, linux or any"));
                        None
                    }
                },
            },
        };
        let mitre = match get(m, "mitre") {
            None => Vec::new(),
            Some(n) => {
                let v = self.string_list(n, "mitre");
                for t in &v {
                    if !is_mitre(t) {
                        self.err(n, format!("invalid MITRE ATT&CK id {t:?} (expected T1234, T1234.001 or TA0001)"));
                    }
                }
                v
            }
        };
        let tags = match get(m, "tags") {
            None => Vec::new(),
            Some(n) => {
                let v = self.string_list(n, "tags");
                if v.iter().any(|t| t.is_empty() || t.len() > 64) {
                    self.err(n, "tags must be 1..64 characters");
                }
                v
            }
        };
        let enabled = match get(m, "enabled") {
            None => true,
            Some(n) => n.as_bool().unwrap_or_else(|| {
                self.err(n, "enabled must be true or false");
                true
            }),
        };
        let confidence = match get(m, "confidence") {
            None => 0.7,
            Some(n) => match n.as_f64() {
                Some(v) if (0.0..=1.0).contains(&v) => v as f32,
                _ => {
                    self.err(n, "confidence must be a number between 0 and 1");
                    0.7
                }
            },
        };
        let title = req(self, "title").and_then(|n| self.template(n, "title"));
        let summary = get(m, "summary").and_then(|n| self.template(n, "summary")).unwrap_or_default();
        let potential_impact = get(m, "potential_impact").and_then(|n| self.string(n, "potential_impact")).unwrap_or_default();
        let recommended_response = get(m, "recommended_response").and_then(|n| self.string(n, "recommended_response")).unwrap_or_default();
        let false_positives = get(m, "false_positives").map(|n| self.string_list(n, "false_positives")).unwrap_or_default();
        let references = get(m, "references").map(|n| self.string_list(n, "references")).unwrap_or_default();
        let author = get(m, "author").and_then(|n| self.string(n, "author")).unwrap_or_default();
        let group_by = get(m, "group_by").map(|n| self.field_list(n, "group_by")).unwrap_or_default();
        let detect = req(self, "detect").and_then(|n| self.detect(n));

        let id = id?;
        let tests = match get(m, "tests") {
            None => Vec::new(),
            Some(n) => self.tests(n, &id, os),
        };
        Some(Rule {
            id,
            name: name?,
            description,
            severity: severity?,
            category: category?,
            os,
            mitre,
            tags,
            enabled,
            confidence,
            title: title?,
            summary,
            potential_impact,
            recommended_response,
            false_positives,
            references,
            author,
            group_by,
            detect: detect?,
            tests,
        })
    }

    fn detect(&mut self, n: &Node) -> Option<Detect> {
        let m = self.map(n, "detect")?;
        if m.len() != 1 {
            self.err(n, "detect must contain exactly one of: match, threshold, sequence, absence");
            return None;
        }
        let (k, v) = &m[0];
        match k.as_str().unwrap_or_default() {
            "match" => Some(Detect::Match { condition: self.condition(v)? }),
            "threshold" => {
                let t = self.map(v, "threshold")?;
                self.check_keys(t, &["where", "group_by", "count", "window", "distinct", "cooldown", "across_hosts"], "threshold");
                let condition = self.required(t, v, "where").and_then(|c| self.condition(c));
                let group_by = get(t, "group_by").map(|g| self.field_list(g, "group_by")).unwrap_or_default();
                let count = self.required(t, v, "count").and_then(|c| self.count(c, "count", 100_000));
                let window = self.required(t, v, "window").and_then(|w| self.duration(w, "window"));
                let distinct = get(t, "distinct").and_then(|d| {
                    let s = self.string(d, "distinct")?;
                    if let Err(e) = FieldPath::parse(&s) {
                        self.err(d, format!("distinct: {e}"));
                    }
                    Some(s)
                });
                let cooldown = get(t, "cooldown").and_then(|c| self.duration(c, "cooldown"));
                let across_hosts = self.flag(t, "across_hosts");
                Some(Detect::Threshold(Threshold {
                    condition: condition?,
                    group_by,
                    count: count?,
                    window_secs: window?,
                    distinct,
                    cooldown_secs: cooldown,
                    across_hosts,
                }))
            }
            "sequence" => {
                let s = self.map(v, "sequence")?;
                self.check_keys(s, &["window", "by", "across_hosts", "steps", "cooldown"], "sequence");
                let window = self.required(s, v, "window").and_then(|w| self.duration(w, "window"));
                let by = get(s, "by").map(|b| self.field_list(b, "by")).unwrap_or_default();
                let across_hosts = self.flag(s, "across_hosts");
                let cooldown = get(s, "cooldown").and_then(|c| self.duration(c, "cooldown"));
                let steps_node = self.required(s, v, "steps")?;
                let Some(items) = steps_node.as_seq() else {
                    self.err(steps_node, "steps must be a list");
                    return None;
                };
                if !(2..=16).contains(&items.len()) {
                    self.err(steps_node, "a sequence needs between 2 and 16 steps");
                }
                let mut steps = Vec::new();
                for (i, it) in items.iter().enumerate() {
                    let Some(sm) = self.map(it, "a sequence step") else { continue };
                    self.check_keys(sm, &["name", "where", "count", "by"], "sequence step");
                    let name = get(sm, "name").and_then(|x| self.string(x, "name")).unwrap_or(format!("step{}", i + 1));
                    let cond = self.required(sm, it, "where").and_then(|c| self.condition(c));
                    let count = match get(sm, "count") {
                        None => Some(1),
                        Some(c) => self.count(c, "count", 100_000),
                    };
                    let step_by = get(sm, "by").map(|b| {
                        let f = self.field_list(b, "by");
                        if f.len() != by.len() {
                            self.err(b, format!("step 'by' must list {} field(s) like the sequence 'by'", by.len()));
                        }
                        f
                    });
                    if let (Some(condition), Some(count)) = (cond, count) {
                        steps.push(SequenceStep { name, condition, count, by: step_by });
                    }
                }
                if steps.len() != items.len() {
                    return None;
                }
                Some(Detect::Sequence(Sequence { window_secs: window?, by, across_hosts, steps, cooldown_secs: cooldown }))
            }
            "absence" => {
                let a = self.map(v, "absence")?;
                self.check_keys(a, &["trigger", "expected", "within", "by"], "absence");
                let trigger = self.required(a, v, "trigger").and_then(|c| self.condition(c));
                let expected = self.required(a, v, "expected").and_then(|c| self.condition(c));
                let within = self.required(a, v, "within").and_then(|w| self.duration(w, "within"));
                let by = get(a, "by").map(|b| self.field_list(b, "by")).unwrap_or_default();
                Some(Detect::Absence(Absence { trigger: trigger?, expected: expected?, within_secs: within?, by }))
            }
            other => {
                self.err(k, format!("unknown detection kind {other:?}; use match, threshold, sequence or absence"));
                None
            }
        }
    }

    fn flag(&mut self, m: &[(Node, Node)], key: &str) -> bool {
        match get(m, key) {
            None => false,
            Some(a) => a.as_bool().unwrap_or_else(|| {
                self.err(a, format!("{key} must be true or false"));
                false
            }),
        }
    }

    fn required<'a>(&mut self, m: &'a [(Node, Node)], parent: &Node, key: &str) -> Option<&'a Node> {
        let v = get(m, key);
        if v.is_none() {
            self.err(parent, format!("missing required key {key:?}"));
        }
        v
    }

    fn condition(&mut self, n: &Node) -> Option<Condition> {
        match &n.kind {
            NodeKind::Seq(items) => {
                if items.is_empty() {
                    self.err(n, "empty condition list");
                    return None;
                }
                let c: Vec<Condition> = items.iter().filter_map(|i| self.condition(i)).collect();
                (c.len() == items.len()).then_some(Condition::All(c))
            }
            NodeKind::Map(entries) => {
                if entries.is_empty() {
                    self.err(n, "empty condition");
                    return None;
                }
                let mut out = Vec::new();
                let mut ok = true;
                for (k, v) in entries {
                    let key = k.as_str().unwrap_or_default();
                    let c = match key {
                        "all" | "any" => {
                            let list = match &v.kind {
                                NodeKind::Seq(items) if !items.is_empty() => {
                                    let c: Vec<Condition> = items.iter().filter_map(|i| self.condition(i)).collect();
                                    (c.len() == items.len()).then_some(c)
                                }
                                NodeKind::Map(_) => self.condition(v).map(|c| vec![c]),
                                _ => {
                                    self.err(v, format!("'{key}' needs a non-empty list of conditions"));
                                    None
                                }
                            };
                            list.map(|l| if key == "all" { Condition::All(l) } else { Condition::Any(l) })
                        }
                        "not" => self.condition(v).map(|c| Condition::Not(Box::new(c))),
                        _ => self.predicate(k, v),
                    };
                    match c {
                        Some(c) => out.push(c),
                        None => ok = false,
                    }
                }
                if !ok {
                    return None;
                }
                if out.len() == 1 { out.pop() } else { Some(Condition::All(out)) }
            }
            NodeKind::Scalar(..) => {
                self.err(n, format!("expected a condition (mapping of field tests), found {}", n.kind_name()));
                None
            }
        }
    }

    fn predicate(&mut self, k: &Node, v: &Node) -> Option<Condition> {
        let key = k.as_str().unwrap_or_default();
        let (field, transform, op, cs) = match parse_field_key(key) {
            Ok(x) => x,
            Err(e) => {
                self.err(k, e);
                return None;
            }
        };
        let (values, is_list) = match &v.kind {
            NodeKind::Seq(items) => {
                let mut vals = Vec::new();
                for i in items {
                    if !matches!(i.kind, NodeKind::Scalar(..)) || i.is_null() {
                        self.err(i, format!("{key}: list items must be scalars"));
                        return None;
                    }
                    vals.push(i.to_json());
                }
                if vals.is_empty() {
                    self.err(v, format!("{key}: empty list"));
                    return None;
                }
                (vals, true)
            }
            NodeKind::Scalar(..) if v.is_null() => {
                self.err(v, format!("{key}: value is null; use '{field}|exists: false' to test for absence"));
                return None;
            }
            NodeKind::Scalar(..) => (vec![v.to_json()], false),
            NodeKind::Map(_) => {
                self.err(v, format!("{key}: expected a value or a list of values, found a mapping"));
                return None;
            }
        };
        let op = op.unwrap_or(if is_list { Op::In } else { Op::Equals });
        if op == Op::Regex {
            self.regexes += values.len();
            if self.regexes > MAX_REGEXES {
                self.err(k, format!("more than {MAX_REGEXES} regular expressions in one rule"));
                return None;
            }
        }
        let p = Predicate { field, transform, op, values, case_sensitive: cs };
        if let Err(e) = p.compile() {
            self.err(k, format!("{key}: {e}"));
            return None;
        }
        Some(Condition::Pred(p))
    }

    // -- tests ---------------------------------------------------------------

    fn tests(&mut self, n: &Node, rule_id: &str, os: Option<OsFamily>) -> Vec<RuleTest> {
        let Some(items) = n.as_seq() else {
            self.err(n, "tests must be a list");
            return Vec::new();
        };
        let mut out = Vec::new();
        for (ti, it) in items.iter().enumerate() {
            let Some(m) = self.map(it, "a test case") else { continue };
            self.check_keys(m, &["name", "expect", "events"], "test case");
            let name = get(m, "name").and_then(|x| self.string(x, "name")).unwrap_or(format!("test{}", ti + 1));
            let expect = match self.required(m, it, "expect") {
                Some(e) => match e.as_f64() {
                    Some(v) if v.fract() == 0.0 && (0.0..=100_000.0).contains(&v) => v as u32,
                    _ => {
                        self.err(e, "expect must be a non-negative integer (number of detections)");
                        continue;
                    }
                },
                None => continue,
            };
            let Some(evn) = self.required(m, it, "events") else { continue };
            let Some(evs) = evn.as_seq() else {
                self.err(evn, "events must be a list");
                continue;
            };
            let mut events = Vec::new();
            let mut prev: Option<DateTime<Utc>> = None;
            for (ei, e) in evs.iter().enumerate() {
                let expanded = self.test_event(e, rule_id, ti, ei, os, &mut prev);
                events.extend(expanded);
                if self.test_events > MAX_TEST_EVENTS || self.test_bytes > MAX_TEST_BYTES {
                    return Vec::new();
                }
            }
            out.push(RuleTest { name, expect, events });
        }
        out
    }

    // The size of the events is bounded before they are created (`test_bytes`).
    fn test_event(
        &mut self,
        n: &Node,
        rule_id: &str,
        ti: usize,
        ei: usize,
        os: Option<OsFamily>,
        prev: &mut Option<DateTime<Utc>>,
    ) -> Vec<Event> {
        let Some(m) = self.map(n, "a test event") else { return Vec::new() };
        let base = test_epoch();
        let mut obj = serde_json::Map::new();
        let (mut at, mut repeat, mut every, mut increment) = (None, 1u32, 1u64, Vec::<String>::new());
        let mut ok = true;
        for (k, v) in m {
            let key = k.as_str().unwrap_or_default();
            match key {
                "at" => {
                    at = self.string(v, "at").and_then(|s| {
                        let d = parse_duration(&s);
                        if d.is_none() {
                            self.err(v, format!("at: invalid duration {s:?}"));
                        }
                        d
                    })
                }
                "repeat" => repeat = self.count(v, "repeat", 10_000).unwrap_or(1),
                "every" => every = self.duration(v, "every").unwrap_or(1),
                "increment" => increment = self.string_list(v, "increment"),
                _ => {
                    if !self.check_event_key(k, v) {
                        ok = false;
                    }
                    obj.insert(key.to_string(), v.to_json());
                }
            }
        }
        if !ok {
            return Vec::new();
        }
        obj.entry("host").or_insert_with(|| "test-host".into());
        obj.entry("module").or_insert_with(|| "test".into());
        obj.entry("os").or_insert_with(|| os.unwrap_or(OsFamily::Linux).as_str().into());
        obj.entry("system_id").or_insert_with(|| "00000000-0000-4000-8000-000000000001".into());
        obj.entry("agent_id").or_insert_with(|| "00000000-0000-4000-8000-000000000002".into());
        let start = if let Some(ts) = obj.get("ts").and_then(|v| v.as_str()) {
            match DateTime::parse_from_rfc3339(ts) {
                Ok(t) => t.with_timezone(&Utc),
                Err(_) => {
                    self.err(n, format!("ts: invalid RFC 3339 timestamp {ts:?}"));
                    return Vec::new();
                }
            }
        } else if let Some(a) = at {
            base + Duration::seconds(a as i64)
        } else {
            prev.map(|p| p + Duration::seconds(1)).unwrap_or(base)
        };
        // Checked before expanding: a few bytes of YAML may ask for gigabytes.
        let size = serde_json::to_string(&obj).map(|s| s.len()).unwrap_or(0) + 256;
        self.test_events = self.test_events.saturating_add(repeat as usize);
        self.test_bytes = self.test_bytes.saturating_add(size.saturating_mul(repeat as usize));
        if self.test_events > MAX_TEST_EVENTS || self.test_bytes > MAX_TEST_BYTES {
            self.err(n, format!("tests expand to more than {MAX_TEST_EVENTS} events or {} MiB", MAX_TEST_BYTES >> 20));
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in 0..repeat {
            let mut o = obj.clone();
            let ts = start + Duration::seconds((u64::from(i) * every) as i64);
            o.insert("ts".into(), ts.to_rfc3339().into());
            o.entry("observed_at").or_insert_with(|| ts.to_rfc3339().into());
            let id = uuid_from(&[rule_id.as_bytes(), &(ti as u64).to_le_bytes(), &(ei as u64).to_le_bytes(), &i.to_le_bytes()]);
            o.entry("id").or_insert_with(|| id.to_string().into());
            for path in &increment {
                if !increment_path(&mut o, path, u64::from(i)) {
                    self.err(n, format!("increment: field {path:?} is not set to a number or string in this event"));
                    return Vec::new();
                }
            }
            match serde_json::from_value::<Event>(serde_json::Value::Object(o)) {
                Ok(ev) => {
                    *prev = Some(ev.ts);
                    out.push(ev);
                }
                Err(e) => {
                    self.err(n, format!("invalid test event: {e}"));
                    return Vec::new();
                }
            }
        }
        out
    }

    fn check_event_key(&mut self, k: &Node, v: &Node) -> bool {
        let key = k.as_str().unwrap_or_default();
        let top = KNOWN_PATHS[0].1;
        if top.contains(&key) {
            return true;
        }
        let Some((_, fields)) = KNOWN_PATHS.iter().find(|(s, _)| *s == key && !s.is_empty()) else {
            self.err(k, format!("unknown event field {key:?}"));
            return false;
        };
        if key == "fields" {
            return true;
        }
        let Some(m) = v.as_map() else {
            self.err(v, format!("{key} must be a mapping"));
            return false;
        };
        let mut ok = true;
        for (sk, _) in m {
            let name = sk.as_str().unwrap_or_default();
            if !fields.contains(&name) {
                self.err(sk, format!("unknown field {key}.{name}; known: {}", fields.join(", ")));
                ok = false;
            }
        }
        ok
    }
}

/// Monday 2026-01-05 10:00:00 UTC — the base time of rule test events.
pub(crate) fn test_epoch() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 5, 10, 0, 0).single().unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
}

fn increment_path(o: &mut serde_json::Map<String, serde_json::Value>, path: &str, i: u64) -> bool {
    let mut parts = path.split('.').peekable();
    let mut cur = o;
    while let Some(p) = parts.next() {
        if parts.peek().is_none() {
            return match cur.get_mut(p) {
                Some(serde_json::Value::Number(n)) => {
                    let v = n
                        .as_u64()
                        .map(|x| x + i)
                        .map(serde_json::Value::from)
                        .or_else(|| n.as_f64().and_then(|f| serde_json::Number::from_f64(f + i as f64)).map(serde_json::Value::Number));
                    match v {
                        Some(v) => {
                            cur.insert(p.to_string(), v);
                            true
                        }
                        None => false,
                    }
                }
                Some(serde_json::Value::String(s)) => {
                    s.push_str(&i.to_string());
                    true
                }
                _ => false,
            };
        }
        match cur.get_mut(p) {
            Some(serde_json::Value::Object(next)) => cur = next,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
id: test-rule
name: Test rule
description: d
severity: high
category: execution
os: windows
mitre: [T1059.001]
tags: [powershell]
confidence: 0.8
title: "Encoded PowerShell on {{host}}"
summary: "{{process.cmdline}}"
group_by: [process.user]
detect:
  match:
    category: process
    action: process_start
    process.name|in: [powershell.exe, pwsh.exe]
    any:
      - process.cmdline|contains: [" -enc ", " -encodedcommand "]
      - process.cmdline|regex: '\s-e(c|nc)?\s+[A-Za-z0-9+/=]{20,}'
tests:
  - name: fires
    expect: 1
    events:
      - category: process
        action: process_start
        process: {name: powershell.exe, cmdline: "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"}
  - name: quiet
    expect: 0
    events:
      - {category: process, action: process_start, process: {name: powershell.exe, cmdline: "powershell -File a.ps1"}}
"#;

    #[test]
    fn parses_good_rule() {
        let r = validate(GOOD).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(r.id, "test-rule");
        assert_eq!(r.os, Some(OsFamily::Windows));
        assert_eq!(r.tests.len(), 2);
        assert_eq!(r.tests[0].events[0].os, OsFamily::Windows);
        assert_eq!(r.tests[0].events[0].ts, test_epoch());
        // JSON round trip (server stores the definition as jsonb).
        let j = serde_json::to_string(&r).unwrap();
        let back: Rule = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
        assert!(back.check().is_ok());
    }

    fn errs(src: &str) -> Vec<Diagnostic> {
        validate(src).expect_err("should fail")
    }

    #[test]
    fn diagnostics_are_line_accurate() {
        let bad = GOOD.replace("process.name|in", "process.nam|in");
        let e = errs(&bad);
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].line, 18);
        assert!(e[0].message.contains("unknown field"));

        let bad = GOOD.replace("severity: high", "severity: urgent");
        let e = errs(&bad);
        assert_eq!(e[0].line, 5);

        let bad = GOOD.replace("'\\s-e(c|nc)?", "'\\s-e(c|nc?");
        let e = errs(&bad);
        assert_eq!(e[0].line, 21, "{e:?}");
        assert!(e[0].message.contains("regex"));

        let bad = GOOD.replace("mitre: [T1059.001]", "mitre: [T59]\nbogus: 1");
        let e = errs(&bad);
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].line, e[1].line), (8, 9));

        let bad = GOOD.replace("{{host}}", "{{hostname}}");
        assert_eq!(errs(&bad)[0].line, 11);

        let bad = GOOD.replace(
            "process: {name: powershell.exe, cmdline: \"powershell -File",
            "process: {nam: powershell.exe, cmdline: \"powershell -File",
        );
        assert_eq!(errs(&bad)[0].line, 32);
    }

    #[test]
    fn missing_keys_and_bad_detect() {
        let e = errs("id: x\nname: y\n");
        assert!(e.iter().any(|d| d.message.contains("\"severity\"")));
        assert!(e.iter().any(|d| d.message.contains("\"detect\"")));
        let base = "id: x\nname: y\nseverity: low\ncategory: execution\ntitle: t\n";
        assert!(errs(&format!("{base}detect: {{match: {{}}}}\n"))[0].message.contains("empty"));
        assert!(errs(&format!("{base}detect: {{foo: {{a: 1}}}}\n"))[0].message.contains("unknown detection kind"));
        assert!(errs(&format!("{base}detect: {{match: {{message|bogus: 1}}}}\n"))[0].message.contains("unknown modifier"));
        assert!(errs(&format!("{base}detect: {{match: {{message: null}}}}\n"))[0].message.contains("exists"));
        let thr = format!("{base}detect:\n  threshold:\n    where: {{action: login_failed}}\n    count: 0\n    window: 99y\n");
        let e = errs(&thr);
        assert_eq!(e.len(), 2, "{e:?}");
        let seq = format!(
            "{base}detect:\n  sequence:\n    window: 5m\n    by: [auth.user]\n    steps:\n      - where: {{action: a}}\n        by: [auth.user, auth.src_ip]\n      - where: {{action: b}}\n"
        );
        assert!(errs(&seq)[0].message.contains("step 'by'"));
        let ok = format!(
            "{base}detect:\n  absence:\n    trigger: {{action: backup_start}}\n    expected: {{action: backup_done}}\n    within: 1h\n    by: [host]\n"
        );
        assert!(validate(&ok).is_ok());
    }

    #[test]
    fn helpers() {
        assert_eq!(parse_duration("5m"), Some(300));
        assert_eq!(parse_duration("2h"), Some(7200));
        assert_eq!(parse_duration("90"), Some(90));
        assert_eq!(parse_duration("3000ms"), Some(3));
        assert_eq!(parse_duration("x"), None);
        assert_eq!(format_duration(300), "5m");
        assert!(is_mitre("T1059") && is_mitre("T1059.001") && is_mitre("TA0001"));
        assert!(!is_mitre("T105") && !is_mitre("t1059"));
        assert!(parse_field_key("process.cmdline|contains|cs").is_ok());
        assert!(parse_field_key("network.dns_query|len|gte").is_ok());
        assert!(parse_field_key("process.cmdline|contains|regex").is_err());
    }

    #[test]
    fn repeat_and_increment() {
        let src = r#"
id: scan
name: scan
severity: medium
category: discovery
title: t
detect:
  threshold:
    where: {action: connection_open}
    group_by: [network.src_ip]
    distinct: network.dst_port
    count: 20
    window: 1m
tests:
  - name: scan
    expect: 1
    events:
      - {category: network, action: connection_open, network: {src_ip: "10.0.0.9", dst_port: 1000}, repeat: 25, increment: [network.dst_port]}
  - name: no
    expect: 0
    events:
      - {category: network, action: connection_open, network: {src_ip: "10.0.0.", dst_port: 22}, repeat: 3, every: 10s, increment: [network.src_ip]}
"#;
        let r = validate(src).unwrap_or_else(|e| panic!("{e:?}"));
        let evs = &r.tests[0].events;
        assert_eq!(evs.len(), 25);
        assert_eq!(evs[24].network.as_ref().unwrap().dst_port, Some(1024));
        let evs = &r.tests[1].events;
        assert_eq!(evs[2].network.as_ref().unwrap().src_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!((evs[2].ts - evs[0].ts).num_seconds(), 20);
        assert_ne!(evs[0].id, evs[1].id);
    }
}
