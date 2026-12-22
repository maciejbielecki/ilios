//! The condition tree of a converted rule and its YAML form.

use std::fmt::Write;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    /// `field|op: values`; true when any value fits.
    Test {
        key: String,
        values: Vec<String>,
    },
    Exists(String, bool),
}

impl Cond {
    pub fn test(key: impl Into<String>, value: impl Into<String>) -> Cond {
        Cond::Test { key: key.into(), values: vec![value.into()] }
    }

    pub fn all(parts: Vec<Cond>) -> Cond {
        let mut out: Vec<Cond> = Vec::new();
        for p in parts {
            match p {
                Cond::All(inner) => out.extend(inner),
                p if out.contains(&p) => {}
                p => out.push(p),
            }
        }
        if out.len() == 1 { out.remove(0) } else { Cond::All(out) }
    }

    /// Tests of the same field with the same operator become one with a list.
    pub fn any(parts: Vec<Cond>) -> Cond {
        let mut out: Vec<Cond> = Vec::new();
        let mut by_key: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut flat = Vec::new();
        for p in parts {
            match p {
                Cond::Any(inner) => flat.extend(inner),
                p => flat.push(p),
            }
        }
        for p in flat {
            if let Cond::Test { key, values } = p {
                match by_key.get(&key).map(|i| &mut out[*i]) {
                    Some(Cond::Test { values: have, .. }) => {
                        for v in values {
                            if !have.contains(&v) {
                                have.push(v);
                            }
                        }
                    }
                    _ => {
                        by_key.insert(key.clone(), out.len());
                        out.push(Cond::Test { key, values });
                    }
                }
            } else if !out.contains(&p) {
                out.push(p);
            }
        }
        if out.len() == 1 { out.remove(0) } else { Cond::Any(out) }
    }

    /// Values and conditions, a measure of the cost.
    pub fn size(&self) -> usize {
        match self {
            Cond::All(v) | Cond::Any(v) => 1 + v.iter().map(Cond::size).sum::<usize>(),
            Cond::Not(c) => 1 + c.size(),
            Cond::Test { values, .. } => values.len(),
            Cond::Exists(..) => 1,
        }
    }
}

/// One key of a condition mapping.
enum Body<'a> {
    Values(&'a [String]),
    Bool(bool),
    List(&'a [Cond]),
    Map(&'a Cond),
}

/// The entries of the mapping that stands for `c`. All entries of a mapping
/// must hold, so an `All` needs its own key only when keys would repeat.
fn entries(c: &Cond) -> Vec<(String, Body<'_>)> {
    match c {
        Cond::Test { key, values } => vec![(key.clone(), Body::Values(values))],
        Cond::Exists(field, yes) => vec![(format!("{field}|exists"), Body::Bool(*yes))],
        Cond::Not(c) => vec![("not".into(), Body::Map(c))],
        Cond::Any(v) => vec![("any".into(), Body::List(v))],
        Cond::All(v) => {
            let merged: Vec<_> = v.iter().flat_map(entries).collect();
            let mut keys: Vec<&str> = merged.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            if keys.windows(2).all(|w| w[0] != w[1]) { merged } else { vec![("all".into(), Body::List(v))] }
        }
    }
}

#[derive(Default)]
pub(super) struct Writer {
    out: String,
}

impl Writer {
    pub fn text(&mut self, key: &str, value: &str) {
        let _ = writeln!(self.out, "{key}: {}", quote(value));
    }

    pub fn plain(&mut self, key: &str, value: &str) {
        let _ = writeln!(self.out, "{key}: {value}");
    }

    pub fn list(&mut self, key: &str, values: &[String]) {
        if !values.is_empty() {
            let _ = writeln!(self.out, "{key}:");
            for v in values {
                let _ = writeln!(self.out, "  - {}", quote(v));
            }
        }
    }

    pub fn detect(&mut self, c: &Cond) {
        self.out.push_str("detect:\n  match:\n");
        self.mapping(c, 4, false);
    }

    /// `in_item`: the first line continues a `- `.
    fn mapping(&mut self, c: &Cond, indent: usize, in_item: bool) {
        for (i, (key, body)) in entries(c).into_iter().enumerate() {
            if i > 0 || !in_item {
                self.out.extend(std::iter::repeat_n(' ', indent));
            }
            let _ = write!(self.out, "{key}:");
            match body {
                Body::Bool(b) => {
                    let _ = writeln!(self.out, " {b}");
                }
                Body::Values([one]) => {
                    let _ = writeln!(self.out, " {}", quote(one));
                }
                Body::Values(many) => {
                    self.out.push('\n');
                    for v in many {
                        let _ = writeln!(self.out, "{:indent$}  - {}", "", quote(v));
                    }
                }
                Body::Map(c) => {
                    self.out.push('\n');
                    self.mapping(c, indent + 2, false);
                }
                Body::List(items) => {
                    self.out.push('\n');
                    for c in items {
                        let _ = write!(self.out, "{:indent$}  - ", "");
                        self.mapping(c, indent + 4, true);
                    }
                }
            }
        }
    }

    pub fn finish(self) -> String {
        self.out
    }
}

/// A YAML string that reads back as exactly `s`. Single quotes keep the
/// backslashes of Windows paths readable.
fn quote(s: &str) -> String {
    let plain = s.chars().all(|c| !c.is_control() && !matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}' | '\u{feff}'));
    if plain {
        return format!("'{}'", s.replace('\'', "''"));
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_reads_back() {
        for s in
            ["", "a", "it's", r"C:\Windows\", "a: b # c", "- x", "line\nbreak\t\"q\" \\", "\u{1}\u{85}\u{feff}", "zażółć", "true", "12"]
        {
            let node = crate::yaml::parse(&format!("k: {}\n", quote(s))).unwrap();
            assert_eq!(node.get("k").unwrap().as_str(), Some(s), "{s:?}");
            assert!(node.get("k").unwrap().to_json().is_string());
        }
    }

    #[test]
    fn equal_tests_are_merged_and_repeated_keys_are_not_lost() {
        let any = Cond::any(vec![Cond::test("a", "1"), Cond::test("b", "2"), Cond::test("a", "3")]);
        assert_eq!(any, Cond::Any(vec![Cond::Test { key: "a".into(), values: vec!["1".into(), "3".into()] }, Cond::test("b", "2")]));
        let mut w = Writer::default();
        w.detect(&Cond::all(vec![Cond::test("a|contains", "1"), Cond::test("a|contains", "2")]));
        assert_eq!(w.finish(), "detect:\n  match:\n    all:\n      - a|contains: '1'\n      - a|contains: '2'\n");
    }
}
