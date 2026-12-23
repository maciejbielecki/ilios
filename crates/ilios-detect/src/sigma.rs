//! Conversion of Sigma rules (<https://sigmahq.io>) into ILIOS rules.
//!
//! The converted rule must fire for exactly the events the original describes,
//! as far as our agents record them. Whatever has no exact counterpart
//! refuses the whole rule and is named with its line; nothing is left out or
//! loosened silently. Two sources can feed one Sigma category on Windows: our
//! own modules and Sysmon. Fields only Sysmon supplies are read from the raw
//! event data (`fields.<Name>`) and mentioned in the notes of the rule.
//!
//! The result is ILIOS rule YAML with `enabled: false`, checked by the same
//! [`validate`] as every other rule.

mod condition;
mod emit;
mod fields;
mod pattern;

use std::collections::BTreeMap;

use ilios_core::OsFamily;

use crate::diag::Diagnostic;
use crate::rule::{Rule, validate};
use crate::yaml::{self, Node, NodeKind};
use condition::Expr;
use emit::Cond;
use fields::Source;

/// Documents accepted in one source.
pub const MAX_SIGMA_DOCUMENTS: usize = 1000;
/// Tests one converted rule may consist of.
const MAX_TESTS: usize = 5000;

/// The outcome for one YAML document.
#[derive(Debug, Clone)]
pub struct SigmaDocument {
    /// First line of the document in the source.
    pub line: usize,
    pub title: Option<String>,
    /// The `id` of the Sigma rule.
    pub sigma_id: Option<String>,
    /// The converted rule and its source; `None` when it was refused.
    pub converted: Option<(Rule, String)>,
    /// Why it was refused: everything that could not be translated.
    pub problems: Vec<Diagnostic>,
    /// What the administrator should know about the converted rule.
    pub notes: Vec<String>,
}

/// Convert every document of a Sigma file. `Err` only when there is nothing
/// to convert or there are too many documents.
pub fn convert_sigma(src: &str) -> Result<Vec<SigmaDocument>, Diagnostic> {
    let docs = split_documents(src);
    if docs.is_empty() {
        return Err(Diagnostic::new(1, 1, "the file contains no rule"));
    }
    if docs.len() > MAX_SIGMA_DOCUMENTS {
        return Err(Diagnostic::general(format!("more than {MAX_SIGMA_DOCUMENTS} rules in one file")));
    }
    Ok(docs.into_iter().map(|(line, text)| convert_document(line, &text)).collect())
}

/// Cut at the `---` markers, which YAML only allows at the start of a line.
/// A broken document therefore does not take the others with it.
fn split_documents(src: &str) -> Vec<(usize, String)> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut docs = Vec::new();
    let mut cur = String::new();
    let mut start = 1;
    for (i, line) in src.lines().enumerate() {
        let marker = line.strip_prefix("---").filter(|r| r.is_empty() || r.starts_with([' ', '\t']));
        if let Some(rest) = marker {
            docs.push((start, std::mem::take(&mut cur)));
            start = i + 1;
            cur.push_str("   ");
            cur.push_str(rest);
        } else {
            cur.push_str(line);
        }
        cur.push('\n');
    }
    docs.push((start, cur));
    let blank = |t: &str| t.lines().all(|l| matches!(l.trim().as_bytes().first(), None | Some(b'#')) || l.trim_end() == "...");
    docs.retain(|(_, t)| !blank(t));
    docs
}

fn convert_document(first_line: usize, text: &str) -> SigmaDocument {
    let mut doc = SigmaDocument { line: first_line, title: None, sigma_id: None, converted: None, problems: Vec::new(), notes: Vec::new() };
    match yaml::parse(text) {
        Err(d) => doc.problems = d,
        Ok(root) => {
            doc.title = root.get("title").and_then(Node::as_str).map(|s| truncate(s.trim(), 200));
            doc.sigma_id = root.get("id").and_then(Node::as_str).map(|s| truncate(s.trim(), 100));
            let mut c = Converter::default();
            let yaml = c.rule(&root);
            c.problems.sort_by_key(|d| (d.line, d.column));
            c.problems.dedup();
            doc.problems = c.problems;
            doc.notes = c.notes;
            if let (Some(yaml), true) = (yaml, doc.problems.is_empty()) {
                match validate(&yaml) {
                    Ok(rule) => doc.converted = Some((rule, yaml)),
                    // Positions would point into the converted text.
                    Err(d) => {
                        doc.problems =
                            d.into_iter().map(|d| Diagnostic::general(format!("the converted rule is not valid: {}", d.message))).collect();
                        return doc;
                    }
                }
            }
        }
    }
    for p in &mut doc.problems {
        if p.line > 0 {
            p.line += first_line - 1;
        }
    }
    doc
}

fn truncate(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[derive(Default)]
struct Converter {
    problems: Vec<Diagnostic>,
    notes: Vec<String>,
}

const TACTICS: &[&str] = &[
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
];

impl Converter {
    fn err(&mut self, n: &Node, msg: impl Into<String>) {
        self.problems.push(Diagnostic::new(n.line, n.col, msg));
    }

    fn note(&mut self, text: impl Into<String>) {
        let text = text.into();
        if !self.notes.contains(&text) {
            self.notes.push(text);
        }
    }

    fn rule(&mut self, root: &Node) -> Option<String> {
        if root.as_map().is_none() {
            self.err(root, "this is not a Sigma rule (a mapping with title, logsource and detection is expected)");
            return None;
        }
        for (key, why) in [
            ("correlation", "correlation rules (several events together) cannot be translated"),
            ("action", "rule collections with 'action: global' or 'repeat' cannot be translated"),
            ("filter", "this is a Sigma filter, not a rule"),
        ] {
            if let Some(n) = root.get(key) {
                self.err(n, why);
                return None;
            }
        }
        let title = root.get("title").and_then(Node::as_str).map(str::trim).filter(|t| !t.is_empty());
        if title.is_none() {
            self.err(root, "the rule has no title");
        }
        let source = match root.get("logsource") {
            Some(n) => self.source(n),
            None => {
                self.err(root, "the rule has no logsource");
                None
            }
        };
        let detection = root.get("detection");
        if detection.is_none() {
            self.err(root, "the rule has no detection");
        }
        // Without a source there is no field to translate to, and everything
        // else would only repeat that.
        let source = source?;
        let cond = self.detection(detection?, &source)?;
        let mut all = source.base.clone();
        all.push(cond);
        let cond = Cond::all(all);
        if cond.size() > MAX_TESTS {
            self.problems.push(Diagnostic::general(format!("the converted rule would need more than {MAX_TESTS} tests")));
            return None;
        }
        Some(self.write(root, title?, &source, &cond))
    }

    fn source(&mut self, n: &Node) -> Option<Source> {
        let part = |k: &str| n.get(k).and_then(Node::as_str).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        if let Some(def) = n.get("definition").and_then(Node::as_str) {
            self.note(format!("The author requires for this rule: {}", truncate(def.trim(), 500)));
        }
        match Source::find(part("product").as_deref(), part("category").as_deref(), part("service").as_deref()) {
            Ok((source, note)) => {
                if let Some(t) = note {
                    self.note(t);
                }
                Some(source)
            }
            Err(e) => {
                self.err(n, e);
                None
            }
        }
    }

    fn detection(&mut self, n: &Node, source: &Source) -> Option<Cond> {
        let Some(entries) = n.as_map() else {
            self.err(n, "detection must be a mapping");
            return None;
        };
        if let Some(t) = n.get("timeframe") {
            self.err(t, "a timeframe (several events together) cannot be translated");
        }
        let Some(cn) = n.get("condition") else {
            self.err(n, "the detection has no condition");
            return None;
        };
        let texts: Vec<(&Node, &str)> = match &cn.kind {
            NodeKind::Seq(items) => items.iter().filter_map(|i| i.as_str().map(|s| (i, s))).collect(),
            _ => cn.as_str().map(|s| (cn, s)).into_iter().collect(),
        };
        if texts.is_empty() {
            self.err(cn, "the condition must be text");
            return None;
        }
        let names: Vec<&str> =
            entries.iter().filter_map(|(k, _)| k.as_str()).filter(|k| !matches!(*k, "condition" | "timeframe")).collect();
        let mut exprs = Vec::new();
        for (node, text) in texts {
            match condition::parse(text, &names) {
                Ok(e) => exprs.push(e),
                Err(e) => self.err(node, format!("condition: {e}")),
            }
        }
        // Convert what the conditions use, all of it, so that every problem
        // is reported at once.
        let mut items: BTreeMap<String, Option<Cond>> = BTreeMap::new();
        for name in exprs.iter().flat_map(Expr::names) {
            if !items.contains_key(&name)
                && let Some(node) = n.get(&name)
            {
                let c = self.item(node, source);
                items.insert(name, c);
            }
        }
        if !self.problems.is_empty() {
            return None;
        }
        let built: Option<Vec<Cond>> = exprs.iter().map(|e| build(e, &items)).collect();
        // Several conditions stand for several rules on the same detection.
        built.map(Cond::any)
    }

    /// One search identifier: a mapping (all fields), a list of mappings (any
    /// of them) or keywords.
    fn item(&mut self, n: &Node, source: &Source) -> Option<Cond> {
        match &n.kind {
            NodeKind::Map(entries) if entries.is_empty() => {
                self.err(n, "empty selection");
                None
            }
            NodeKind::Map(entries) => {
                let parts: Vec<Option<Cond>> = entries.iter().map(|(k, v)| self.field(k, v, source)).collect();
                parts.into_iter().collect::<Option<Vec<_>>>().map(Cond::all)
            }
            NodeKind::Seq(items) if items.is_empty() => {
                self.err(n, "empty selection");
                None
            }
            NodeKind::Seq(items) => {
                let parts: Vec<Option<Cond>> = items
                    .iter()
                    .map(|i| match &i.kind {
                        NodeKind::Map(_) => self.item(i, source),
                        NodeKind::Scalar(..) => self.keyword(i, source),
                        NodeKind::Seq(_) => {
                            self.err(i, "a list inside a list cannot be translated");
                            None
                        }
                    })
                    .collect();
                parts.into_iter().collect::<Option<Vec<_>>>().map(Cond::any)
            }
            NodeKind::Scalar(..) => self.keyword(n, source),
        }
    }

    fn keyword(&mut self, n: &Node, source: &Source) -> Option<Cond> {
        if !source.keywords {
            self.err(n, "keywords (text anywhere in the log entry) can only be translated for the messages of sshd, su and login");
            return None;
        }
        let text = n.as_str().unwrap_or_default();
        if text.is_empty() {
            self.err(n, "empty keyword");
            return None;
        }
        Some(pattern::parse(text).surrounded().test("message", false))
    }

    /// `Field|modifier|...: value(s)`
    fn field(&mut self, key: &Node, value: &Node, source: &Source) -> Option<Cond> {
        let mut parts = key.as_str().unwrap_or_default().split('|').map(str::trim);
        let name = parts.next().unwrap_or_default();
        let m = match Modifiers::parse(parts) {
            Ok(m) => m,
            Err(e) => {
                self.err(key, format!("{}: {e}", key.as_str().unwrap_or_default()));
                return None;
            }
        };
        let values: Vec<&Node> = match &value.kind {
            NodeKind::Seq(items) => items.iter().collect(),
            NodeKind::Scalar(..) => vec![value],
            NodeKind::Map(_) => Vec::new(),
        };
        if values.is_empty() || values.iter().any(|v| !matches!(v.kind, NodeKind::Scalar(..))) {
            self.err(value, format!("{name}: a value or a list of values is expected"));
            return None;
        }
        if name.is_empty() {
            if m != (Modifiers { all: true, ..Modifiers::default() }) {
                self.err(key, "a condition without a field name cannot be translated");
                return None;
            }
            let parts: Vec<Option<Cond>> = values.iter().map(|v| self.keyword(v, source)).collect();
            return parts.into_iter().collect::<Option<Vec<_>>>().map(Cond::all);
        }
        let target = match source.target(name) {
            Ok((t, note)) => {
                if let Some(t) = note {
                    self.note(t);
                }
                t
            }
            Err(e) => {
                self.err(key, e);
                return None;
            }
        };
        let parts: Vec<Option<Cond>> = values
            .iter()
            .map(|v| match target.test(v, &m) {
                Ok(c) => Some(c),
                Err(e) => {
                    self.err(v, format!("{name}: {e}"));
                    None
                }
            })
            .collect();
        let parts = parts.into_iter().collect::<Option<Vec<_>>>()?;
        if source.suppressed(name, &values) {
            self.note("Events 7036 and 7040 of the System log are left out by the agents unless their setting 'suppress' is changed.");
        }
        Some(if m.all { Cond::all(parts) } else { Cond::any(parts) })
    }

    fn write(&mut self, root: &Node, title: &str, source: &Source, cond: &Cond) -> String {
        let text = |k: &str| root.get(k).and_then(Node::as_str).map(str::trim).filter(|s| !s.is_empty());
        let list = |k: &str| -> Vec<String> {
            match root.get(k).map(|n| &n.kind) {
                Some(NodeKind::Seq(items)) => items.iter().filter_map(Node::as_str).map(|s| s.trim().to_string()).collect(),
                Some(NodeKind::Scalar(s, _)) => vec![s.trim().to_string()],
                _ => Vec::new(),
            }
        };
        let severity = match text("level").map(str::to_ascii_lowercase).as_deref() {
            Some("informational") => "info",
            Some("low") => "low",
            Some("medium") => "medium",
            Some("high") => "high",
            Some("critical") => "critical",
            other => {
                self.note(match other {
                    Some(l) => format!("The level {l:?} is not known; the severity is medium."),
                    None => "The rule names no level; the severity is medium.".to_string(),
                });
                "medium"
            }
        };
        let (mut mitre, mut tags, mut category) = (Vec::new(), vec!["sigma".to_string()], None);
        for tag in list("tags").into_iter().map(|t| t.to_ascii_lowercase()).filter(|t| !t.is_empty() && t.len() <= 64) {
            let attack = tag.strip_prefix("attack.").unwrap_or_default();
            let technique = attack.to_ascii_uppercase();
            if crate::rule::is_mitre(&technique) {
                mitre.push(technique);
                continue;
            }
            let tactic = attack.replace('-', "_");
            if category.is_none() && TACTICS.contains(&tactic.as_str()) {
                category = Some(tactic);
            }
            tags.push(tag);
        }
        mitre.dedup();
        tags.dedup();
        let sigma_id = text("id").map(str::to_ascii_lowercase);
        let id = format!("sigma-{}", slug(sigma_id.as_deref().unwrap_or(title)));
        let mut description = text("description").unwrap_or_default().to_string();
        if !description.is_empty() {
            description.push_str("\n\n");
        }
        description.push_str("Converted from a Sigma rule");
        if let Some(i) = &sigma_id {
            description.push_str(&format!(" ({i})"));
        }
        if let Some(l) = text("license") {
            description.push_str(&format!(", licence {l}"));
        }
        description.push('.');
        let mut y = emit::Writer::default();
        y.text("id", &id);
        y.text("name", &truncate(title, 200));
        y.text("description", &description);
        y.text("severity", severity);
        y.text("category", category.as_deref().unwrap_or(source.category));
        if let Some(os) = source.os {
            y.text("os", if os == OsFamily::Windows { "windows" } else { "linux" });
        }
        y.list("mitre", &mitre);
        y.list("tags", &tags);
        y.plain("enabled", "false");
        // A title is a template here; braces of the original are only text.
        let title = truncate(title, 200);
        let braces = title.contains("{{") || title.contains("}}");
        y.text("title", &if braces { title.replace('{', "(").replace('}', ")") } else { title });
        y.text("summary", "{{message}}");
        y.list("false_positives", &list("falsepositives"));
        y.list("references", &list("references"));
        if let Some(a) = text("author") {
            y.text("author", a);
        }
        y.detect(cond);
        y.finish()
    }
}

fn build(e: &Expr, items: &BTreeMap<String, Option<Cond>>) -> Option<Cond> {
    let many = |v: &[Expr]| v.iter().map(|e| build(e, items)).collect::<Option<Vec<_>>>();
    match e {
        Expr::Ref(n) => items.get(n).cloned().flatten(),
        Expr::Not(e) => build(e, items).map(|c| Cond::Not(Box::new(c))),
        Expr::And(v) => many(v).map(Cond::all),
        Expr::Or(v) => many(v).map(Cond::any),
    }
}

fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 80 {
            break;
        }
    }
    let out = out.trim_end_matches('-');
    if out.is_empty() { "rule".into() } else { out.into() }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compare {
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    Cidr,
    Exists,
    Number(&'static str),
}

/// The modifiers of a field, in the only combinations that have a meaning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Modifiers {
    compare: Option<Compare>,
    all: bool,
    cased: bool,
    windash: bool,
    /// Regular expression flags `i`, `m`, `s`.
    flags: String,
}

impl Modifiers {
    fn parse<'a>(parts: impl Iterator<Item = &'a str>) -> Result<Modifiers, String> {
        let mut m = Modifiers::default();
        for p in parts {
            let compare = match p {
                "contains" => Compare::Contains,
                "startswith" => Compare::StartsWith,
                "endswith" => Compare::EndsWith,
                "re" => Compare::Regex,
                "cidr" => Compare::Cidr,
                "exists" => Compare::Exists,
                "gt" => Compare::Number("gt"),
                "gte" => Compare::Number("gte"),
                "lt" => Compare::Number("lt"),
                "lte" => Compare::Number("lte"),
                "all" => {
                    m.all = true;
                    continue;
                }
                "cased" => {
                    m.cased = true;
                    continue;
                }
                "windash" => {
                    m.windash = true;
                    continue;
                }
                "i" | "m" | "s" | "ignorecase" | "multiline" | "dotall" if m.compare == Some(Compare::Regex) => {
                    m.flags.push(match p {
                        "i" | "ignorecase" => 'i',
                        "m" | "multiline" => 'm',
                        _ => 's',
                    });
                    continue;
                }
                _ => return Err(format!("the modifier '{p}' cannot be translated")),
            };
            if m.compare.replace(compare).is_some() {
                return Err("these modifiers cannot be combined".into());
            }
        }
        let text = matches!(m.compare, None | Some(Compare::Contains | Compare::StartsWith | Compare::EndsWith));
        if (m.cased || m.windash) && !text {
            return Err("these modifiers cannot be combined".into());
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests;
