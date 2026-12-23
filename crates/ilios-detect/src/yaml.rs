//! A small YAML document tree that remembers the source position of every
//! node, built from the event stream of `yaml-rust2`.
//!
//! The rule parser walks this tree instead of using serde so that every
//! diagnostic can point at the exact line of the offending key or value.
//! Building the tree is iterative (no recursion on input depth) and bounded:
//! documents larger than [`MAX_INPUT_BYTES`], deeper than [`MAX_DEPTH`] or with
//! more than [`MAX_NODES`] nodes are rejected. Aliases are rejected (they are
//! never needed in rules and enable "billion laughs" expansion).

use std::collections::HashMap;

use yaml_rust2::parser::{Event as YEvent, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::diag::{Diagnostic, Diags};

pub(crate) const MAX_INPUT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 64;
pub(crate) const MAX_NODES: usize = 200_000;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum NodeKind {
    /// Scalar text and whether it was written plain (unquoted, not a block
    /// scalar). Only plain scalars are interpreted as null/bool/number.
    Scalar(String, bool),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node {
    pub kind: NodeKind,
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub col: usize,
}

impl Node {
    pub fn kind_name(&self) -> &'static str {
        match &self.kind {
            NodeKind::Scalar(..) if self.is_null() => "null",
            NodeKind::Scalar(..) => "scalar",
            NodeKind::Seq(_) => "list",
            NodeKind::Map(_) => "mapping",
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            NodeKind::Scalar(s, _) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(&self.kind, NodeKind::Scalar(s, true) if matches!(s.as_str(), "" | "~" | "null" | "Null" | "NULL"))
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.kind {
            NodeKind::Scalar(s, true) => match s.as_str() {
                "true" | "True" | "TRUE" => Some(true),
                "false" | "False" | "FALSE" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match &self.kind {
            NodeKind::Scalar(s, true) => parse_number(s),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Node, Node)]> {
        match &self.kind {
            NodeKind::Map(m) => Some(m),
            _ => None,
        }
    }

    /// The value of a key, when this is a mapping that has it.
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.as_map()?.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }

    pub fn as_seq(&self) -> Option<&[Node]> {
        match &self.kind {
            NodeKind::Seq(s) => Some(s),
            _ => None,
        }
    }

    /// Typed JSON form: plain scalars become null/bool/number when they look
    /// like one, everything else a string.
    pub fn to_json(&self) -> serde_json::Value {
        match &self.kind {
            NodeKind::Scalar(s, plain) => {
                if *plain {
                    if self.is_null() {
                        return serde_json::Value::Null;
                    }
                    if let Some(b) = self.as_bool() {
                        return serde_json::Value::Bool(b);
                    }
                    if let Ok(i) = s.parse::<i64>() {
                        return serde_json::Value::from(i);
                    }
                    if let Some(f) = parse_number(s)
                        && let Some(n) = serde_json::Number::from_f64(f)
                    {
                        return serde_json::Value::Number(n);
                    }
                }
                serde_json::Value::String(s.clone())
            }
            NodeKind::Seq(items) => serde_json::Value::Array(items.iter().map(Node::to_json).collect()),
            NodeKind::Map(entries) => {
                let mut m = serde_json::Map::new();
                for (k, v) in entries {
                    m.insert(k.as_str().unwrap_or_default().to_string(), v.to_json());
                }
                serde_json::Value::Object(m)
            }
        }
    }
}

fn parse_number(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    // Only accept plain decimal notation; reject YAML 1.1 oddities like "1_000"
    // or "0x10" so that they stay strings, and reject inf/nan.
    let ok = t.chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E'));
    if !ok || !t.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    t.parse::<f64>().ok().filter(|f| f.is_finite())
}

/// A mapping being read, with the line of each key.
#[derive(Default)]
struct Map {
    entries: Vec<(Node, Node)>,
    lines: HashMap<String, usize>,
}

enum Frame {
    Seq(Vec<Node>, usize, usize),
    Map(Map, Option<Node>, usize, usize),
}

/// Parse a single YAML document into a [`Node`] tree.
pub(crate) fn parse(src: &str) -> Result<Node, Vec<Diagnostic>> {
    let mut diags = Diags::default();
    if src.len() > MAX_INPUT_BYTES {
        diags.err(1, 1, format!("document is too large ({} bytes, limit {MAX_INPUT_BYTES})", src.len()));
        return Err(diags.into_sorted());
    }
    let mut parser = Parser::new_from_str(src);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Node> = None;
    let mut docs = 0usize;
    let mut nodes = 0usize;

    loop {
        let (ev, mark) = match parser.next_token() {
            Ok(x) => x,
            Err(e) => {
                let m = e.marker();
                diags.err(m.line().max(1), m.col() + 1, format!("YAML syntax error: {}", e.info()));
                return Err(diags.into_sorted());
            }
        };
        let line = mark.line().max(1);
        let col = mark.col() + 1;
        let completed: Option<Node> = match ev {
            YEvent::StreamStart | YEvent::Nothing | YEvent::DocumentEnd => None,
            YEvent::StreamEnd => break,
            YEvent::DocumentStart => {
                docs += 1;
                if docs > 1 {
                    diags.err(line, col, "only one YAML document per rule is allowed");
                    return Err(diags.into_sorted());
                }
                None
            }
            YEvent::Alias(_) => {
                diags.err(line, col, "YAML aliases (*name) are not supported in rules");
                return Err(diags.into_sorted());
            }
            YEvent::Scalar(value, style, _anchor, _tag) => {
                Some(Node { kind: NodeKind::Scalar(value, style == TScalarStyle::Plain), line, col })
            }
            YEvent::SequenceStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    diags.err(line, col, format!("nesting deeper than {MAX_DEPTH} levels"));
                    return Err(diags.into_sorted());
                }
                stack.push(Frame::Seq(Vec::new(), line, col));
                None
            }
            YEvent::MappingStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    diags.err(line, col, format!("nesting deeper than {MAX_DEPTH} levels"));
                    return Err(diags.into_sorted());
                }
                stack.push(Frame::Map(Map::default(), None, line, col));
                None
            }
            YEvent::SequenceEnd => match stack.pop() {
                Some(Frame::Seq(items, l, c)) => Some(Node { kind: NodeKind::Seq(items), line: l, col: c }),
                _ => {
                    diags.err(line, col, "internal YAML structure error");
                    return Err(diags.into_sorted());
                }
            },
            YEvent::MappingEnd => match stack.pop() {
                Some(Frame::Map(map, None, l, c)) => Some(Node { kind: NodeKind::Map(map.entries), line: l, col: c }),
                _ => {
                    diags.err(line, col, "internal YAML structure error");
                    return Err(diags.into_sorted());
                }
            },
        };
        let Some(node) = completed else { continue };
        nodes += 1;
        if nodes > MAX_NODES {
            diags.err(line, col, format!("document has more than {MAX_NODES} nodes"));
            return Err(diags.into_sorted());
        }
        match stack.last_mut() {
            None => {
                if root.is_some() {
                    diags.err(node.line, node.col, "only one YAML document per rule is allowed");
                    return Err(diags.into_sorted());
                }
                root = Some(node);
            }
            Some(Frame::Seq(items, ..)) => items.push(node),
            Some(Frame::Map(map, pending, ..)) => match pending.take() {
                None => {
                    if !matches!(node.kind, NodeKind::Scalar(..)) {
                        diags.err(node.line, node.col, "mapping keys must be plain strings");
                        return Err(diags.into_sorted());
                    }
                    if let Some(key) = node.as_str() {
                        match map.lines.get(key) {
                            Some(first) => {
                                diags.err(node.line, node.col, format!("duplicate key {key:?} (first defined on line {first})"));
                            }
                            None => {
                                map.lines.insert(key.to_string(), node.line);
                            }
                        }
                    }
                    *pending = Some(node);
                }
                Some(key) => map.entries.push((key, node)),
            },
        }
    }
    if !diags.is_empty() {
        return Err(diags.into_sorted());
    }
    match root {
        Some(r) => Ok(r),
        None => Err(vec![Diagnostic::new(1, 1, "document is empty")]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_and_types() {
        let n = parse("a: 1\nb:\n  - x\n  - 'y'\nc: true\n").unwrap();
        let m = n.as_map().unwrap();
        assert_eq!(m[0].0.as_str(), Some("a"));
        assert_eq!(m[0].1.as_f64(), Some(1.0));
        assert_eq!(m[1].1.as_seq().unwrap()[1].line, 4);
        assert_eq!(m[2].1.as_bool(), Some(true));
        assert_eq!(m[2].0.line, 5);
        assert_eq!(n.to_json()["b"][1], "y");
    }

    #[test]
    fn rejects_duplicates_aliases_and_multi_docs() {
        let e = parse("a: 1\nb: 2\na: 3\n").unwrap_err();
        assert_eq!(e[0].line, 3);
        assert!(parse("a: &x 1\nb: *x\n").is_err());
        assert!(parse("a: 1\n---\nb: 2\n").is_err());
        assert!(parse("").is_err());
        let e = parse("a: [1, 2\nb: 3\n").unwrap_err();
        assert!(e[0].message.contains("syntax"));
    }

    #[test]
    fn depth_limit() {
        let deep = "[".repeat(200) + &"]".repeat(200);
        let e = parse(&deep).unwrap_err();
        assert!(e[0].message.contains("nesting"));
    }

    #[test]
    fn quoted_numbers_stay_strings() {
        let n = parse("a: '4688'\nb: 4688\nc: 0x10\n").unwrap();
        assert_eq!(n.to_json()["a"], "4688");
        assert_eq!(n.to_json()["b"], 4688);
        assert_eq!(n.to_json()["c"], "0x10");
    }
}
