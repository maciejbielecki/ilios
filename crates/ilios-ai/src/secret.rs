//! Secret values (API keys).

use std::fmt;

use serde::{Deserialize, Deserializer};
use zeroize::Zeroize;

/// A secret string such as an API key.
///
/// * The memory is zeroized when the value is dropped.
/// * `Debug` and `Display` print `***`, never the value.
/// * It implements `Deserialize` (so API request bodies can carry a key) but
///   deliberately **not** `Serialize`: a secret can never end up in a JSON
///   response, a log line or `request_meta` by accident.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a secret value.
    pub fn new(value: impl Into<String>) -> Self {
        SecretString(value.into())
    }

    /// Access the secret. Only call this where the value is put on the wire.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// True when no secret is set (empty string).
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        SecretString(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        SecretString(s.to_string())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(SecretString)
    }
}

/// Replace every occurrence of `secret` in `text` with `***`.
/// Used to scrub provider error messages that might echo a key back.
pub(crate) fn scrub(text: &str, secret: Option<&SecretString>) -> String {
    match secret {
        Some(s) if s.expose().len() >= 4 => text.replace(s.expose(), "***"),
        _ => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_hide_value() {
        let s = SecretString::new("sk-very-secret");
        assert_eq!(format!("{s:?}"), "***");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(s.expose(), "sk-very-secret");
    }

    #[test]
    fn scrub_replaces_key() {
        let s = SecretString::new("sk-abc123");
        assert_eq!(scrub("bad key sk-abc123 given", Some(&s)), "bad key *** given");
    }
}
