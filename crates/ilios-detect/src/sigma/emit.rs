//! The condition tree of a converted rule and its YAML form.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::hash::Hash;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
        // the parts of an inner `All` stay as they are
        let mut keep = Vec::new();
        for p in parts {
            match p {
                Cond::All(inner) => {
                    keep.resize(keep.len() + inner.len(), true);
                    out.extend(inner);
                }
                p => {
                    keep.push(false);
                    out.push(p);
                }
            }
        }
        unique(&mut out, &keep);
        if out.len() == 1 { out.remove(0) } else { Cond::All(out) }
    }

    /// Tests of the same field with the same operator become one with a list.
    pub fn any(parts: Vec<Cond>) -> Cond {
        let mut out: Vec<Cond> = Vec::new();
        let mut by_key: HashMap<String, usize> = HashMap::new();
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
                    Some(Cond::Test { values: have, .. }) => have.extend(values),
                    _ => {
                        by_key.insert(key.clone(), out.len());
                        out.push(Cond::Test { key, values });
                    }
                }
            } else {
                out.push(p);
            }
        }
        for c in &mut out {
            if let Cond::Test { values, .. } = c {
                unique(values, &[]);
            }
        }
        unique(&mut out, &[]);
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

/// Remove what occurred before, except where `keep` says otherwise.
fn unique<T: Eq + Hash>(v: &mut Vec<T>, keep: &[bool]) {
    let mut seen = HashSet::with_capacity(v.len());
    let new: Vec<bool> = v.iter().enumerate().map(|(i, x)| seen.insert(x) || keep.get(i) == Some(&true)).collect();
    let mut new = new.into_iter();
    v.retain(|_| new.next() == Some(true));
}

/// The size of a condition that has not been put together yet: parts used
/// several times are counted each time without being copied. Equal to
/// [`Cond::size`] unless [`Cond::all`] and [`Cond::any`] find repetitions
/// they can leave out, and never less.
#[derive(Debug, Clone)]
pub(super) struct Count<'a> {
    pub tests: usize,
    /// The cost of building, writing and compiling it, roughly in bytes.
    pub work: usize,
    shape: Shape<'a>,
}

#[derive(Debug, Clone)]
enum Shape<'a> {
    All,
    /// The keys of the tests in it, and how many other parts there are.
    Any(BTreeSet<&'a str>, usize),
    Test(&'a str),
    Other,
}

/// What a test costs besides its text.
pub(super) const TEST_WORK: usize = 64;
/// What compiling one regular expression may cost: far more than its text. The
/// worst ones take 0.1 s in a release build (test `costly_expressions`).
pub(super) const REGEX_WORK: usize = 96 * 1024;

impl<'a> Count<'a> {
    pub fn of(c: &'a Cond) -> Count<'a> {
        let (work, shape) = match c {
            Cond::All(v) => (v.iter().map(|c| Count::of(c).work).fold(0, usize::saturating_add), Shape::All),
            Cond::Any(v) => {
                let keys: BTreeSet<&str> =
                    v.iter().filter_map(|c| if let Cond::Test { key, .. } = c { Some(key.as_str()) } else { None }).collect();
                let others = v.len() - keys.len();
                (v.iter().map(|c| Count::of(c).work).fold(0, usize::saturating_add), Shape::Any(keys, others))
            }
            Cond::Not(c) => (Count::of(c).work, Shape::Other),
            Cond::Test { key, values } => {
                let each = if key.split('|').nth(1) == Some("regex") { REGEX_WORK } else { TEST_WORK };
                (values.iter().map(|v| v.len() + each).fold(key.len(), usize::saturating_add), Shape::Test(key))
            }
            Cond::Exists(field, _) => (field.len() + TEST_WORK, Shape::Other),
        };
        Count { tests: c.size(), work, shape }
    }

    pub fn negated(self) -> Count<'a> {
        Count { tests: self.tests.saturating_add(1), work: self.work, shape: Shape::Other }
    }

    pub fn within(self, limits: &Limits) -> Result<Count<'a>, Over> {
        limits.check(self.tests, self.work).map(|()| self)
    }

    /// What [`Cond::all`] will make of `parts`, or the first limit exceeded.
    pub fn all(parts: impl IntoIterator<Item = Result<Count<'a>, Over>>, limits: &Limits) -> Result<Count<'a>, Over> {
        let (mut tests, mut work, mut n) = (0usize, 0usize, 0);
        let mut only = None;
        for p in parts {
            let p = p?;
            tests = tests.saturating_add(if matches!(p.shape, Shape::All) { p.tests - 1 } else { p.tests });
            work = work.saturating_add(p.work);
            limits.check(tests, work)?;
            n += 1;
            only = Some(p);
        }
        Ok(match only {
            Some(p) if n == 1 => p,
            _ => Count { tests: tests.saturating_add(1), work, shape: Shape::All },
        })
    }

    /// The same for [`Cond::any`].
    pub fn any(parts: impl IntoIterator<Item = Result<Count<'a>, Over>>, limits: &Limits) -> Result<Count<'a>, Over> {
        let (mut tests, mut work, mut n) = (0usize, 0usize, 0);
        let (mut keys, mut others) = (BTreeSet::new(), 0);
        let mut only = None;
        for p in parts {
            let mut p = p?;
            tests = tests.saturating_add(if matches!(p.shape, Shape::Any(..)) { p.tests - 1 } else { p.tests });
            work = work.saturating_add(p.work);
            limits.check(tests, work)?;
            match &mut p.shape {
                Shape::Any(k, o) => {
                    keys.append(k);
                    others += *o;
                }
                Shape::Test(k) => {
                    keys.insert(*k);
                }
                Shape::All | Shape::Other => others += 1,
            }
            n += 1;
            only = Some(p);
        }
        Ok(match (keys.first(), only) {
            (_, Some(p)) if n == 1 && !matches!(p.shape, Shape::Any(..)) => p,
            // all of them tests of one field
            (Some(key), _) if keys.len() == 1 && others == 0 => Count { tests, work, shape: Shape::Test(key) },
            _ => Count { tests: tests.saturating_add(1), work, shape: Shape::Any(keys, others) },
        })
    }
}

/// Which limit a rule exceeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Over {
    Tests,
    Work,
}

impl std::fmt::Display for Over {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Over::Tests => write!(f, "the converted rule would need more than {} tests", super::MAX_TESTS),
            Over::Work => f.write_str("the converted rule would be too large"),
        }
    }
}

/// What a converted rule may consist of and cost.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub tests: usize,
    pub work: usize,
}

impl Limits {
    fn check(&self, tests: usize, work: usize) -> Result<(), Over> {
        match (tests <= self.tests, work <= self.work) {
            (false, _) => Err(Over::Tests),
            (_, false) => Err(Over::Work),
            _ => Ok(()),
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
