//! Central privacy stage between the collectors and the buffer.
//!
//! Applies the server-managed [`PrivacyPolicy`] to every event before it is
//! written to disk, independent of whether the collector honoured the policy
//! itself:
//!
//! * `collect_cmdline = false` removes `process.cmdline`,
//!   `process.parent_cmdline` and `auth.command`;
//! * `collect_raw = false` removes `raw`;
//! * secrets ([`ilios_core::redact`]) and matches of the policy's own patterns
//!   (case-insensitive) become `[REDACTED]`
//!   in free text: the message, command lines (also a service's), failure
//!   reasons, registry data, metric labels, the raw record and every string
//!   inside `fields` (recursively). A value whose *name* says that it is a
//!   secret (`fields.password`, a registry value `DefaultPassword`) is
//!   replaced as a whole, also a number or an object;
//! * paths and names (files, processes, services, registry keys, hosts, …) get
//!   the same, but only the unmistakable forms of a secret count there:
//!   `…\1Password 7\1Password.exe` is a path;
//! * `max_field_len` truncates free text;
//! * `collect_usernames = false` replaces user names (`actor.user`,
//!   `process.user`, `auth.user`, `auth.target_user`, `file.owner`,
//!   `service.account`) by `anon:<16 hex>` — a SHA-256 over a random
//!   per-agent salt and the lower-cased name, so the same user maps to the
//!   same token on this agent (correlation keeps working) but tokens cannot be
//!   joined across agents or reversed with a dictionary without the salt.

use std::borrow::Cow;
use std::path::Path;

use anyhow::{Context, Result};
use ilios_core::agent::truncate_chars;
use ilios_core::redact::{self, REDACTED};
use ilios_core::{
    Actor, AuthInfo, Event, EventSource, FileInfo, MetricSample, NetworkInfo, PrivacyPolicy, ProcessInfo, RegistryInfo, ServiceInfo,
};
use regex::Regex;
use sha2::{Digest, Sha256};

/// A compiled privacy policy.
#[derive(Debug, Clone)]
pub struct PrivacyFilter {
    policy: PrivacyPolicy,
    /// Those of the policy; the built-in ones always apply and come first.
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
        // The policy comes from the server and may add patterns, but must not be able to make
        // this host send credentials: the built-in ones do not depend on it. Those of earlier
        // versions may be stored in it, and would damage ordinary messages.
        for p in policy.redact_patterns.iter().filter(|p| !redact::SUPERSEDED.contains(&p.as_str())) {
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

    /// The policy's own patterns; borrowed when nothing matched.
    fn custom<'a>(&self, mut s: Cow<'a, str>) -> Cow<'a, str> {
        for r in &self.patterns {
            if r.is_match(&s) {
                s = Cow::Owned(r.replace_all(&s, REDACTED).into_owned());
            }
        }
        s
    }

    fn name<'a>(&self, s: &'a str) -> Cow<'a, str> {
        self.custom(redact::name(s))
    }

    /// Redact and truncate one string of free text.
    pub fn scrub(&self, s: &str) -> String {
        truncate_chars(self.custom(redact::text(s)).into_owned(), self.policy.max_field_len)
    }

    fn scrub_opt(&self, s: &mut Option<String>) {
        if let Some(v) = s.as_mut() {
            *v = self.scrub(v);
        }
    }

    /// Redact a path or name (never truncated: it identifies something).
    fn scrub_name(&self, s: &mut String) {
        if let Cow::Owned(new) = self.name(s) {
            *s = new;
        }
    }

    fn scrub_name_opt(&self, s: &mut Option<String>) {
        if let Some(v) = s.as_mut() {
            self.scrub_name(v);
        }
    }

    /// Free text stored under `name`: a secret when the name says so, or when
    /// a pattern of the policy takes the two together.
    fn scrub_named(&self, name: &str, value: &mut String) {
        let together = || {
            let joined = format!("{name}={value}");
            self.patterns.iter().any(|r| r.find_iter(&joined).any(|m| m.start() < name.len() && m.end() > name.len() + 1))
        };
        let secret = !value.is_empty() && (redact::is_secret_name(name, true) || together());
        *value = if secret { REDACTED.to_string() } else { self.scrub(value) };
    }

    fn user(&self, s: &mut Option<String>) {
        if self.policy.collect_usernames { self.scrub_name_opt(s) } else { self.anon(s) }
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

    fn scrub_keys<M>(&self, map: &mut M)
    where
        M: IntoIterator<Item = (String, serde_json::Value)> + FromIterator<(String, serde_json::Value)> + Default,
        for<'a> &'a M: IntoIterator<Item = (&'a String, &'a serde_json::Value)>,
    {
        if (&*map).into_iter().any(|(k, _)| matches!(self.name(k), Cow::Owned(_))) {
            *map = std::mem::take(map).into_iter().map(|(k, v)| (self.name(&k).into_owned(), v)).collect();
        }
    }

    fn scrub_json(&self, name: &str, v: &mut serde_json::Value) {
        use serde_json::Value;
        match v {
            Value::String(s) => self.scrub_named(name, s),
            Value::Array(a) => a.iter_mut().for_each(|x| self.scrub_json(name, x)),
            // Also its names can be secrets: {"tokens": {"abc": "bob"}}
            Value::Object(o) if !o.is_empty() && redact::is_secret_name(name, true) => *v = REDACTED.into(),
            Value::Object(o) => {
                self.scrub_keys(o);
                // {"name": "password", "value": "x"}
                let named = ["name", "key"].iter().find_map(|k| o.get(*k)?.as_str()).is_some_and(|n| redact::is_secret_name(n, false));
                if let Some(v @ (Value::String(_) | Value::Number(_))) = o.get_mut("value").filter(|_| named) {
                    *v = REDACTED.into();
                }
                o.iter_mut().for_each(|(k, x)| self.scrub_json(k, x));
            }
            // "tokens": 1500 is an amount.
            Value::Number(_) if redact::is_secret_name(name, false) => *v = REDACTED.into(),
            Value::Number(_) | Value::Bool(_) | Value::Null => {}
        }
    }

    /// Apply the policy to one event in place.
    ///
    /// Every structure is taken apart without `..`: a new field does not
    /// compile until somebody decides here what it can contain. Fields bound to
    /// `_` are numbers, times, or identifiers with a fixed form (hashes, SIDs,
    /// addresses, states) that the agent's own code fills in.
    pub fn apply(&self, ev: &mut Event) {
        let p = &self.policy;
        let Event {
            id: _,
            ts: _,
            observed_at: _,
            agent_id: _,
            system_id: _,
            os: _,
            host: _,
            module: _,
            category: _,
            action: _,
            outcome: _,
            severity: _,
            message,
            actor,
            process,
            file,
            network,
            auth,
            service,
            registry,
            metrics,
            source,
            fields,
            tags,
            raw,
        } = ev;
        *message = self.scrub(message);
        if let Some(Actor { user, domain, id: _, effective_id: _, session: _ }) = actor {
            self.user(user);
            self.scrub_name_opt(domain);
        }
        if let Some(ProcessInfo {
            pid: _,
            ppid: _,
            name,
            exe,
            cmdline,
            cwd,
            user,
            parent_name,
            parent_exe,
            parent_cmdline,
            sha256: _,
            integrity: _,
            elevated: _,
            start_time: _,
            exit_code: _,
            container_id: _,
        }) = process
        {
            for line in [cmdline, parent_cmdline] {
                if p.collect_cmdline { self.scrub_opt(line) } else { *line = None }
            }
            for n in [name, exe, cwd, parent_name, parent_exe] {
                self.scrub_name_opt(n);
            }
            self.user(user);
        }
        if let Some(FileInfo { path, old_path, size: _, sha256: _, old_sha256: _, owner, mode: _, old_mode: _, executable: _, mtime: _ }) =
            file
        {
            self.scrub_name(path);
            self.scrub_name_opt(old_path);
            self.user(owner);
        }
        if let Some(NetworkInfo {
            direction: _,
            protocol: _,
            src_ip: _,
            src_port: _,
            dst_ip: _,
            dst_port: _,
            dst_host,
            bytes_sent: _,
            bytes_received: _,
            dns_query,
            dns_answers,
            state: _,
            interface,
        }) = network
        {
            for n in [dst_host, dns_query, interface] {
                self.scrub_name_opt(n);
            }
            dns_answers.iter_mut().flatten().for_each(|a| self.scrub_name(a));
        }
        if let Some(AuthInfo {
            user,
            domain,
            method,
            service,
            logon_type: _,
            src_ip: _,
            src_port: _,
            src_host,
            reason,
            target_user,
            command,
        }) = auth
        {
            if p.collect_cmdline {
                self.scrub_opt(command)
            } else {
                *command = None
            }
            self.user(user);
            self.user(target_user);
            self.scrub_opt(reason);
            for n in [domain, method, service, src_host] {
                self.scrub_name_opt(n);
            }
        }
        if let Some(ServiceInfo { name, display_name, state: _, previous_state: _, start_type: _, exe, account, pid: _ }) = service {
            self.scrub_name(name);
            self.scrub_name_opt(display_name);
            // Binary path or ExecStart, with its arguments.
            self.scrub_opt(exe);
            self.user(account);
        }
        if let Some(RegistryInfo { key, value_name, value_type: _, value_data, old_value_data }) = registry {
            let name = value_name.clone().unwrap_or_default();
            for data in [value_data, old_value_data].into_iter().flatten() {
                self.scrub_named(&name, data);
            }
            self.scrub_name(key);
            self.scrub_name_opt(value_name);
        }
        for MetricSample { name: _, value: _, unit: _, labels } in metrics {
            labels.iter_mut().for_each(|(k, v)| self.scrub_named(k, v));
        }
        if let Some(EventSource { kind: _, name, provider, code: _, record_id: _ }) = source {
            self.scrub_name_opt(name);
            self.scrub_name_opt(provider);
        }
        self.scrub_keys(fields);
        fields.iter_mut().for_each(|(k, v)| self.scrub_json(k, v));
        tags.iter_mut().for_each(|t| self.scrub_name(t));
        if p.collect_raw { self.scrub_opt(raw) } else { *raw = None }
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
    use ilios_core::EventCategory;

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

    /// A policy stored by an earlier server names the patterns of that time.
    #[test]
    fn stored_patterns_of_earlier_versions_do_no_harm() {
        let stored = redact::SUPERSEDED.map(String::from).to_vec();
        for redact_patterns in [Vec::new(), stored.clone(), [stored, vec!["internal-[0-9]+".into()]].concat()] {
            let custom = redact_patterns.len() == 4;
            let f = PrivacyFilter::new(PrivacyPolicy { redact_patterns, ..Default::default() }, [0; 32]);
            assert_eq!(f.scrub("password changed for user bob"), "password changed for user bob");
            assert_eq!(f.scrub("Authorization: Bearer abc.def"), REDACTED);
            assert_eq!(f.scrub("run internal-42") == "run [REDACTED]", custom);
        }
    }

    /// The `json` parser puts the whole line into the message when it has none,
    /// and what was read from it into the fields.
    #[test]
    fn a_line_of_json_is_scrubbed_in_both_places() {
        use ilios_collectors::logparse::{Parser, ParserKind};
        let line = r#"{"user":"bob","password":"S3CR","pin_token":4711,"token":{"value":"S3CR","n":4711},"auth":{"api_key":4711},
            "headers":{"Authorization":["Bearer S3CR"]},"body":"{\"secret\":\"S3CR\"}","env":[{"name":"DB_PASSWORD","value":"S3CR"}],"pass":"S3CR","used_tokens":12,"ok":true}"#;
        let parsed = Parser::new(ParserKind::Json, None).unwrap().parse(line);
        assert!(parsed.message.contains("S3CR") && parsed.fields.len() > 5, "{parsed:?}");
        let mut e = Event::new("t.m", EventCategory::Log, "log_record").message(parsed.message).raw(line);
        e.fields = parsed.fields.into_iter().collect();
        PrivacyFilter::new(PrivacyPolicy { collect_raw: true, ..Default::default() }, [1; 32]).apply(&mut e);
        let all = serde_json::to_string(&e).unwrap();
        assert!(!all.contains("S3CR") && !all.contains("4711"), "{all}");
        assert!(e.message.contains(r#""user":"bob""#) && e.message.contains(r#""used_tokens":12"#), "{}", e.message);
        assert_eq!((&e.fields["used_tokens"], &e.fields["ok"]), (&12.into(), &true.into()));
        assert_eq!(e.fields["auth"], serde_json::json!({ "api_key": REDACTED }));
    }

    /// An event with `marker` in every string there is. Written out without
    /// `..Default::default()`, so a new field has to be added here as well.
    fn filled(marker: &str) -> Event {
        let s = || marker.to_string();
        let o = || Some(marker.to_string());
        let now = chrono::Utc::now();
        Event {
            id: uuid::Uuid::nil(),
            ts: now,
            observed_at: now,
            agent_id: None,
            system_id: None,
            os: ilios_core::OsFamily::Linux,
            host: s(),
            module: s(),
            category: EventCategory::Log,
            action: s(),
            outcome: Default::default(),
            severity: Default::default(),
            message: s(),
            actor: Some(Actor { user: o(), domain: o(), id: o(), effective_id: o(), session: o() }),
            process: Some(ProcessInfo {
                pid: None,
                ppid: None,
                name: o(),
                exe: o(),
                cmdline: o(),
                cwd: o(),
                user: o(),
                parent_name: o(),
                parent_exe: o(),
                parent_cmdline: o(),
                sha256: o(),
                integrity: o(),
                elevated: None,
                start_time: None,
                exit_code: None,
                container_id: o(),
            }),
            file: Some(FileInfo {
                path: s(),
                old_path: o(),
                size: None,
                sha256: o(),
                old_sha256: o(),
                owner: o(),
                mode: o(),
                old_mode: o(),
                executable: None,
                mtime: None,
            }),
            network: Some(NetworkInfo {
                direction: o(),
                protocol: o(),
                src_ip: o(),
                src_port: None,
                dst_ip: o(),
                dst_port: None,
                dst_host: o(),
                bytes_sent: None,
                bytes_received: None,
                dns_query: o(),
                dns_answers: Some(vec![s()]),
                state: o(),
                interface: o(),
            }),
            auth: Some(AuthInfo {
                user: o(),
                domain: o(),
                method: o(),
                service: o(),
                logon_type: o(),
                src_ip: o(),
                src_port: None,
                src_host: o(),
                reason: o(),
                target_user: o(),
                command: o(),
            }),
            service: Some(ServiceInfo {
                name: s(),
                display_name: o(),
                state: o(),
                previous_state: o(),
                start_type: o(),
                exe: o(),
                account: o(),
                pid: None,
            }),
            registry: Some(RegistryInfo { key: s(), value_name: o(), value_type: o(), value_data: o(), old_value_data: o() }),
            metrics: vec![MetricSample { name: s(), value: 1.0, unit: s(), labels: [("l".to_string(), s())].into() }],
            source: Some(EventSource { kind: s(), name: o(), provider: o(), code: o(), record_id: o() }),
            fields: [("a".to_string(), serde_json::json!({ "b": [marker], marker: 1 })), (s(), serde_json::json!(marker))].into(),
            tags: vec![s()],
            raw: o(),
        }
    }

    fn strings_with(v: &serde_json::Value, needle: &str, path: &str, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) if s.contains(needle) => out.push(path.to_string()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings_with(x, needle, path, out)),
            serde_json::Value::Object(o) => {
                for (k, x) in o {
                    let path = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                    if k.contains(needle) {
                        out.push(format!("key {path}"));
                    }
                    strings_with(x, needle, &path, out);
                }
            }
            _ => {}
        }
    }

    /// Fields that are deliberately not redacted: fixed forms the agent's own
    /// code fills in. Anything else that can carry text must not be here.
    const KEPT: [&str; 29] = [
        "action",
        "actor.effective_id",
        "actor.id",
        "actor.session",
        "auth.logon_type",
        "auth.src_ip",
        "file.mode",
        "file.old_mode",
        "file.old_sha256",
        "file.sha256",
        "host",
        "metrics.name",
        "metrics.unit",
        "module",
        "network.direction",
        "network.dst_ip",
        "network.protocol",
        "network.src_ip",
        "network.state",
        "process.container_id",
        "process.integrity",
        "process.sha256",
        "registry.value_type",
        "service.previous_state",
        "service.start_type",
        "service.state",
        "source.code",
        "source.kind",
        "source.record_id",
    ];

    #[test]
    fn a_secret_survives_only_in_fields_decided_on() {
        for collect_usernames in [true, false] {
            let f = PrivacyFilter::new(PrivacyPolicy { collect_raw: true, collect_usernames, ..Default::default() }, [1; 32]);
            let mut e = filled("password=HUNTER2");
            f.apply(&mut e);
            let mut left = Vec::new();
            strings_with(&serde_json::to_value(&e).unwrap(), "HUNTER2", "", &mut left);
            left.sort();
            assert_eq!(left, KEPT);
        }
    }

    #[test]
    fn values_named_as_secrets_are_replaced() {
        let f = PrivacyFilter::new(PrivacyPolicy::default(), [1; 32]);
        let mut e = event().field("password", "hunter2").field("db", serde_json::json!({"api_key": ["k1", "k2"], "name": "x"}));
        e.fields.insert("secret.type".into(), "private key".into());
        e.registry = Some(RegistryInfo {
            key: r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon".into(),
            value_name: Some("DefaultPassword".into()),
            value_data: Some("hunter2".into()),
            old_value_data: Some("hunter1".into()),
            ..Default::default()
        });
        f.apply(&mut e);
        assert_eq!(e.fields["password"], REDACTED);
        assert_eq!(e.fields["db"], serde_json::json!({"api_key": [REDACTED, REDACTED], "name": "x"}));
        assert_eq!(e.fields["secret.type"], "private key");
        let r = e.registry.unwrap();
        assert_eq!((r.value_data.as_deref(), r.old_value_data.as_deref()), (Some(REDACTED), Some(REDACTED)));
        assert_eq!(r.value_name.as_deref(), Some("DefaultPassword"));
    }

    #[test]
    fn paths_with_telling_words_stay_readable() {
        let f = PrivacyFilter::new(PrivacyPolicy::default(), [1; 32]);
        let mut e = event();
        let path = r"C:\Program Files\1Password 7\1Password.exe";
        e.process.as_mut().unwrap().exe = Some(path.into());
        e.file.as_mut().unwrap().path = path.into();
        f.apply(&mut e);
        assert_eq!(e.process.unwrap().exe.as_deref(), Some(path));
        assert_eq!(e.file.unwrap().path, path);
        // An added pattern counts for paths too.
        let f = PrivacyFilter::new(PrivacyPolicy { redact_patterns: vec!["project-x".into()], ..Default::default() }, [1; 32]);
        let mut e = event();
        e.file.as_mut().unwrap().path = "/srv/project-x/a".into();
        f.apply(&mut e);
        assert_eq!(e.file.unwrap().path, "/srv/[REDACTED]/a");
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
