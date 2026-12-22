//! Central privacy stage between the collectors and the buffer.
//!
//! Applies the server-managed [`PrivacyPolicy`] to every event before it is
//! written to disk, independent of whether the collector honoured the policy
//! itself:
//!
//! * `collect_cmdline = false` removes `process.cmdline`,
//!   `process.parent_cmdline` and `auth.command`;
//! * `collect_raw = false` removes `raw`;
//! * redaction patterns (case-insensitive) replace matches with `[REDACTED]`
//!   in the message, command lines, raw record and every string value inside
//!   `fields` (recursively);
//! * `max_field_len` truncates those strings;
//! * `collect_usernames = false` replaces user names (`actor.user`,
//!   `process.user`, `auth.user`, `auth.target_user`, `file.owner`,
//!   `service.account`) by `anon:<16 hex>` — a SHA-256 over a random
//!   per-agent salt and the lower-cased name, so the same user maps to the
//!   same token on this agent (correlation keeps working) but tokens cannot be
//!   joined across agents or reversed with a dictionary without the salt.

use std::path::Path;

use anyhow::{Context, Result};
use ilios_core::agent::truncate_chars;
use ilios_core::{Event, PrivacyPolicy};
use regex::Regex;
use sha2::{Digest, Sha256};

/// Replacement text for redacted matches.
pub const REDACTED: &str = "[REDACTED]";

/// A compiled privacy policy.
#[derive(Debug, Clone)]
pub struct PrivacyFilter {
    policy: PrivacyPolicy,
    patterns: Vec<Regex>,
    salt: [u8; 32],
    /// Patterns that failed to compile (reported in health).
    pub invalid_patterns: Vec<String>,
}

impl PrivacyFilter {
    /// Compile `policy`. Invalid regexes are skipped and listed in
    /// `invalid_patterns` (the rest of the policy still applies).
    pub fn new(policy: PrivacyPolicy, salt: [u8; 32]) -> PrivacyFilter {
        let mut patterns = Vec::new();
        let mut invalid = Vec::new();
        // The built-in patterns always apply: the policy comes from the server and may add
        // patterns, but must not be able to make this host send credentials.
        let builtin = ilios_core::agent::default_redactions();
        for p in policy.redact_patterns.iter().chain(builtin.iter().filter(|b| !policy.redact_patterns.contains(b))) {
            let src = if p.starts_with("(?i)") { p.clone() } else { format!("(?i){p}") };
            match regex::RegexBuilder::new(&src).size_limit(1 << 20).build() {
                Ok(r) => patterns.push(r),
                Err(e) => {
                    tracing::warn!(pattern = %p, error = %e, "invalid redaction pattern ignored");
                    invalid.push(p.clone());
                }
            }
        }
        PrivacyFilter { policy, patterns, salt, invalid_patterns: invalid }
    }

    pub fn policy(&self) -> &PrivacyPolicy {
        &self.policy
    }

    /// Redact and truncate one string.
    pub fn scrub(&self, s: &str) -> String {
        let mut out = std::borrow::Cow::Borrowed(s);
        for r in &self.patterns {
            if r.is_match(&out) {
                out = std::borrow::Cow::Owned(r.replace_all(&out, REDACTED).into_owned());
            }
        }
        truncate_chars(out.into_owned(), self.policy.max_field_len)
    }

    fn scrub_opt(&self, s: &mut Option<String>) {
        if let Some(v) = s.as_mut() {
            *v = self.scrub(v);
        }
    }

    /// Stable salted pseudonym for a user name.
    pub fn pseudonym(&self, user: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.salt);
        h.update(user.trim().to_lowercase().as_bytes());
        let d = h.finalize();
        format!("anon:{}", hex::encode(&d[..8]))
    }

    fn anon(&self, s: &mut Option<String>) {
        if let Some(v) = s.as_mut()
            && !v.is_empty()
            && !v.starts_with("anon:")
        {
            *v = self.pseudonym(v);
        }
    }

    fn scrub_json(&self, v: &mut serde_json::Value) {
        match v {
            serde_json::Value::String(s) => *s = self.scrub(s),
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| self.scrub_json(x)),
            serde_json::Value::Object(o) => o.values_mut().for_each(|x| self.scrub_json(x)),
            _ => {}
        }
    }

    /// Apply the policy to one event in place.
    pub fn apply(&self, ev: &mut Event) {
        let p = &self.policy;
        ev.message = self.scrub(&ev.message);
        if let Some(proc_) = ev.process.as_mut() {
            if p.collect_cmdline {
                self.scrub_opt(&mut proc_.cmdline);
                self.scrub_opt(&mut proc_.parent_cmdline);
            } else {
                proc_.cmdline = None;
                proc_.parent_cmdline = None;
            }
            if !p.collect_usernames {
                self.anon(&mut proc_.user);
            }
        }
        if let Some(auth) = ev.auth.as_mut() {
            if p.collect_cmdline {
                self.scrub_opt(&mut auth.command);
            } else {
                auth.command = None;
            }
            if !p.collect_usernames {
                self.anon(&mut auth.user);
                self.anon(&mut auth.target_user);
            }
        }
        if p.collect_raw {
            self.scrub_opt(&mut ev.raw);
        } else {
            ev.raw = None;
        }
        for v in ev.fields.values_mut() {
            self.scrub_json(v);
        }
        if !p.collect_usernames {
            if let Some(a) = ev.actor.as_mut() {
                self.anon(&mut a.user);
            }
            if let Some(f) = ev.file.as_mut() {
                self.anon(&mut f.owner);
            }
            if let Some(s) = ev.service.as_mut() {
                self.anon(&mut s.account);
            }
        }
    }
}

/// Load the per-agent salt from `path`, creating it (32 random bytes,
/// owner-only) on first use.
pub fn load_or_create_salt(path: &Path) -> Result<[u8; 32]> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 32 => {
            let mut s = [0u8; 32];
            s.copy_from_slice(&b);
            return Ok(s);
        }
        Ok(_) => tracing::warn!(path = %path.display(), "privacy salt has an invalid length, regenerating"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
    let salt: [u8; 32] = rand::random();
    crate::fsutil::write_private(path, &salt)?;
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{Actor, AuthInfo, EventCategory, FileInfo, ProcessInfo};

    fn event() -> Event {
        Event::new("t.m", EventCategory::Process, "process_start")
            .message("login with password=hunter2 ok")
            .process(ProcessInfo {
                cmdline: Some("curl -H 'X-Auth: Bearer abcdefghijklmnopqrstuvwxyz' https://u:pw@host/x".into()),
                parent_cmdline: Some("sh --token s3cr3t".into()),
                user: Some("Alice".into()),
                ..Default::default()
            })
            .auth(AuthInfo { user: Some("alice".into()), command: Some("mysql -pSECRET".into()), ..Default::default() })
            .actor(Actor { user: Some("bob".into()), ..Default::default() })
            .file(FileInfo { path: "/x".into(), owner: Some("root".into()), ..Default::default() })
            .field("nested", serde_json::json!({"a": ["api_key: zzz", 5], "b": "plain"}))
            .raw("raw secret=xyz")
    }

    #[test]
    fn default_policy_redacts() {
        let f = PrivacyFilter::new(PrivacyPolicy::default(), [1; 32]);
        let mut e = event();
        f.apply(&mut e);
        assert_eq!(e.message, "login with [REDACTED] ok");
        let p = e.process.as_ref().unwrap();
        let cmd = p.cmdline.as_deref().unwrap();
        assert!(!cmd.contains("abcdefghijklmnop"), "{cmd}");
        assert!(!cmd.contains("u:pw@"), "{cmd}");
        assert_eq!(p.parent_cmdline.as_deref(), Some("sh --[REDACTED]"));
        assert_eq!(e.fields["nested"]["a"][0], "[REDACTED]");
        assert_eq!(e.fields["nested"]["a"][1], 5);
        assert_eq!(e.fields["nested"]["b"], "plain");
        // collect_raw defaults to false
        assert!(e.raw.is_none());
        // usernames kept by default
        assert_eq!(p.user.as_deref(), Some("Alice"));
    }

    #[test]
    fn switches() {
        let pol = PrivacyPolicy { collect_cmdline: false, collect_raw: true, collect_usernames: false, ..Default::default() };
        let f = PrivacyFilter::new(pol, [7; 32]);
        let mut e = event();
        f.apply(&mut e);
        let p = e.process.as_ref().unwrap();
        assert!(p.cmdline.is_none() && p.parent_cmdline.is_none());
        assert!(e.auth.as_ref().unwrap().command.is_none());
        assert_eq!(e.raw.as_deref(), Some("raw [REDACTED]"));
        // user names hashed; same user (case-insensitive) → same token
        let pu = p.user.clone().unwrap();
        let au = e.auth.as_ref().unwrap().user.clone().unwrap();
        assert!(pu.starts_with("anon:") && pu.len() == 5 + 16);
        assert_eq!(pu, au, "Alice and alice map to the same pseudonym");
        assert_ne!(e.actor.as_ref().unwrap().user.as_deref(), Some("bob"));
        assert!(e.file.as_ref().unwrap().owner.as_deref().unwrap().starts_with("anon:"));
        // idempotent
        let mut again = e.clone();
        f.apply(&mut again);
        assert_eq!(again.process.as_ref().unwrap().user, p.user);
        // a different agent salt gives different tokens
        let g = PrivacyFilter::new(f.policy().clone(), [8; 32]);
        assert_ne!(g.pseudonym("alice"), f.pseudonym("alice"));
        assert_eq!(f.pseudonym("alice"), f.pseudonym("ALICE "));
    }

    #[test]
    fn custom_patterns_and_length() {
        let pol =
            PrivacyPolicy { redact_patterns: vec![r"\b\d{3}-\d{2}-\d{4}\b".into(), "([".into()], max_field_len: 10, ..Default::default() };
        let f = PrivacyFilter::new(pol, [0; 32]);
        assert_eq!(f.invalid_patterns, vec!["([".to_string()]);
        assert_eq!(f.scrub("123-45-6789"), "[REDACTED]");
        assert_eq!(f.scrub("abcdefghijklmno"), "abcdefghij…");
        // case-insensitive even without (?i)
        let f = PrivacyFilter::new(PrivacyPolicy { redact_patterns: vec!["secret".into()], ..Default::default() }, [0; 32]);
        assert_eq!(f.scrub("SeCrEt here"), "[REDACTED] here");
    }

    #[test]
    fn builtin_patterns_cannot_be_switched_off() {
        let f = PrivacyFilter::new(PrivacyPolicy { redact_patterns: Vec::new(), ..Default::default() }, [0; 32]);
        assert_eq!(f.scrub("password=hunter2"), "[REDACTED]");
    }

    #[test]
    fn salt_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("privacy.salt");
        let a = load_or_create_salt(&p).unwrap();
        let b = load_or_create_salt(&p).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
