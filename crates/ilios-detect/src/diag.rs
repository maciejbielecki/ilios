//! Line-accurate diagnostics for rule sources.

use std::fmt;

use serde::{Deserialize, Serialize};

/// One problem found while parsing or validating a rule.
///
/// `line` and `column` are 1-based positions in the YAML source. A line of `0`
/// means the problem is not tied to a source position (for example when a rule
/// that was deserialized from JSON is compiled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub line: usize,
    #[serde(default)]
    pub column: usize,
    pub message: String,
}

impl Diagnostic {
    pub fn new(line: usize, column: usize, message: impl Into<String>) -> Self {
        Diagnostic { line, column, message: message.into() }
    }

    /// A diagnostic without a source position.
    pub fn general(message: impl Into<String>) -> Self {
        Diagnostic { line: 0, column: 0, message: message.into() }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 { f.write_str(&self.message) } else { write!(f, "line {}:{}: {}", self.line, self.column, self.message) }
    }
}

/// Collector used by the parsers; keeps diagnostics in source order.
#[derive(Debug, Default)]
pub(crate) struct Diags {
    pub items: Vec<Diagnostic>,
}

impl Diags {
    pub fn err(&mut self, line: usize, column: usize, message: impl Into<String>) {
        if self.items.len() < 200 {
            self.items.push(Diagnostic::new(line, column, message));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn into_sorted(mut self) -> Vec<Diagnostic> {
        self.items.sort_by_key(|a| (a.line, a.column));
        self.items.dedup();
        self.items
    }
}
