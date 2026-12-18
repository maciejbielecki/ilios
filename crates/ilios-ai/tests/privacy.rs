//! Data policy, pseudonymization, secret redaction, selection/truncation.

use chrono::{Duration, TimeZone, Utc};
use ilios_ai::{DataPolicy, SanitizeOptions, Sanitizer, sanitize_events, sanitize_events_with};
use ilios_core::{Actor, AuthInfo, Event, EventCategory, FileInfo, NetworkInfo, Outcome, ProcessInfo, ServiceInfo, Severity};

fn ev() -> Event {
    Event::new("linux.auth", EventCategory::Authentication, "login_success")
        .at(Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap())
        .severity(Severity::Medium)
        .outcome(Outcome::Success)
        .message("Accepted password for alice from 10.1.2.3 port 52211 on web-01")
        .actor(Actor { user: Some("alice".into()), domain: Some("CORP".into()), id: Some("1001".into()), ..Default::default() })
        .auth(AuthInfo {
            user: Some("alice".into()),
            src_ip: Some("10.1.2.3".into()),
            src_host: Some("laptop-alice".into()),
            ..Default::default()
        })
        .process(ProcessInfo {
            name: Some("bash".into()),
            exe: Some("/usr/bin/bash".into()),
            cmdline: Some("bash -c 'curl -H \"Authorization: Bearer abcdefghijklmnopqrstuvwxyz\" https://x.example'".into()),
            user: Some("alice".into()),
            ..Default::default()
        })
        .file(FileInfo { path: "/home/alice/.ssh/authorized_keys".into(), owner: Some("alice".into()), ..Default::default() })
        .network(NetworkInfo {
            src_ip: Some("10.1.2.3".into()),
            dst_ip: Some("8.8.8.8".into()),
            dst_host: Some("dns.google".into()),
            ..Default::default()
        })
        .raw("Dec  1 10:00:00 web-01 sshd[1]: Accepted password for alice from 10.1.2.3")
        .field("db_password", "hunter2")
        .field("EventID", 4624)
}

fn with_host(mut e: Event) -> Event {
    e.host = "web-01".into();
    e
}

#[test]
fn strict_policy_pseudonymizes_everything() {
    let s = sanitize_events(&[with_host(ev())], &DataPolicy::strict());
    let j = &s.events_json;
    for real in [
        "alice",
        "10.1.2.3",
        "8.8.8.8",
        "web-01",
        "laptop-alice",
        "dns.google",
        "/home/alice",
        "/usr/bin/bash",
        "CORP",
        "1001",
        "hunter2",
        "abcdefghijklmnopqrstuvwxyz",
    ] {
        assert!(!j.to_lowercase().contains(&real.to_lowercase()), "{real} leaked: {j}");
    }
    assert!(!j.contains("\"raw\""), "raw must be withheld");
    assert!(j.contains("[withheld by data policy]"));
    assert!(j.contains("user_1"));
    assert!(j.contains("ip_1 (private)"));
    assert!(j.contains("(public)"));
    assert!(j.contains("host_"));
    assert!(j.contains("path_"));
    // Event ID field kept, process name kept.
    assert!(j.contains("4624"));
    assert!(j.contains("\"bash\""));
    // Message free text is rewritten consistently with the structured fields.
    let v: serde_json::Value = serde_json::from_str(j).unwrap();
    let msg = v[0]["message"].as_str().unwrap();
    assert!(msg.contains("user_1") && msg.contains("ip_1 (private)"), "{msg}");
    let r = s.redactions;
    assert!(r.usernames_pseudonymized > 0 && r.ips_pseudonymized > 0 && r.hostnames_pseudonymized > 0);
    assert!(r.paths_pseudonymized > 0 && r.cmdlines_withheld > 0 && r.raw_withheld == 1 && r.secrets > 0);
    // No operational ids leave the server.
    assert!(v[0].get("id").is_none() && v[0].get("agent_id").is_none());
}

#[test]
fn permissive_policy_keeps_data_but_redacts_secrets() {
    let s = sanitize_events(&[with_host(ev())], &DataPolicy::permissive());
    let j = &s.events_json;
    for kept in ["alice", "10.1.2.3", "web-01", "/home/alice/.ssh/authorized_keys", "curl", "Accepted password"] {
        assert!(j.contains(kept), "{kept} missing");
    }
    assert!(j.contains("\"raw\""));
    assert!(!j.contains("hunter2"), "secret field value must be redacted");
    assert!(!j.contains("abcdefghijklmnopqrstuvwxyz"), "bearer token must be redacted");
    assert!(j.contains("[REDACTED]"));
    assert!(s.pseudonyms.is_empty());
}

#[test]
fn each_policy_flag_is_independent() {
    let base = DataPolicy::strict();
    let check = |p: DataPolicy, present: &[&str], absent: &[&str]| {
        let j = sanitize_events(&[with_host(ev())], &p).events_json;
        for x in present {
            assert!(j.contains(x), "{p:?}: expected {x}");
        }
        for x in absent {
            assert!(!j.contains(x), "{p:?}: unexpected {x}");
        }
    };
    check(DataPolicy { allow_usernames: true, ..base }, &["alice"], &["10.1.2.3", "web-01", "/usr/bin/bash"]);
    check(DataPolicy { allow_ips: true, ..base }, &["10.1.2.3", "8.8.8.8"], &["alice", "web-01"]);
    // "laptop-alice" becomes "laptop-user_1": a disallowed user name inside an allowed host name is still replaced.
    check(DataPolicy { allow_hostnames: true, ..base }, &["web-01", "laptop-user_1", "dns.google"], &["10.1.2.3", "alice"]);
    check(DataPolicy { allow_file_paths: true, ..base }, &["/usr/bin/bash", "authorized_keys"], &["10.1.2.3"]);
    check(DataPolicy { allow_cmdline: true, ..base }, &["curl -H"], &["10.1.2.3", "abcdefghijklmnopqrstuvwxyz"]);
    check(DataPolicy { allow_raw: true, ..base }, &["\"raw\"", "sshd[1]"], &["10.1.2.3"]);
}

#[test]
fn pseudonyms_are_stable_and_reversible() {
    let a = with_host(ev());
    let mut b = with_host(ev());
    b.auth = Some(AuthInfo { user: Some("ALICE".into()), src_ip: Some("10.9.9.9".into()), ..Default::default() });
    let s = sanitize_events(&[a, b], &DataPolicy::strict());
    let v: serde_json::Value = serde_json::from_str(&s.events_json).unwrap();
    // same user (case-insensitive) → same pseudonym everywhere
    assert_eq!(v[0]["actor"]["user"], "user_1");
    assert_eq!(v[1]["auth"]["user"], "user_1");
    assert_eq!(v[0]["auth"]["src_ip"], "ip_1 (private)");
    assert_ne!(v[1]["auth"]["src_ip"], "ip_1 (private)");
    // reverse mapping for display
    let answer = "user_1 logged in from ip_1 (private) on host_1; user_7 is unknown";
    let restored = s.pseudonyms.restore(answer);
    assert!(restored.contains("alice") && restored.contains("10.1.2.3 (private)") && restored.contains("web-01"));
    assert!(restored.contains("user_7"), "unknown pseudonyms stay as they are");
    // pseudonym map Debug does not reveal values
    assert!(!format!("{:?}", s.pseudonyms).contains("alice"));
}

#[test]
fn well_known_accounts_are_kept() {
    let e = Event::new("windows.eventlog", EventCategory::Service, "service_install")
        .actor(Actor {
            user: Some("SYSTEM".into()),
            domain: Some("NT AUTHORITY".into()),
            id: Some("S-1-5-18".into()),
            ..Default::default()
        })
        .service(ServiceInfo { name: "evil".into(), account: Some("LocalSystem".into()), ..Default::default() });
    let j = sanitize_events(&[e], &DataPolicy::strict()).events_json;
    assert!(j.contains("SYSTEM") && j.contains("NT AUTHORITY") && j.contains("S-1-5-18") && j.contains("LocalSystem"));
}

#[test]
fn secrets_always_redacted_even_when_everything_allowed() {
    let e = Event::new("linux.process", EventCategory::Process, "process_start").process(ProcessInfo {
        cmdline: Some(
            "mysql -u admin -pS3cr3tPw db && export AWS_SECRET_ACCESS_KEY=abcd1234efgh && git clone https://bob:tok3n@git.example/x".into(),
        ),
        ..Default::default()
    });
    let j = sanitize_events(&[e], &DataPolicy::permissive()).events_json;
    for s in ["S3cr3tPw", "abcd1234efgh", "tok3n"] {
        assert!(!j.contains(s), "{s} leaked: {j}");
    }
}

#[test]
fn max_events_keeps_first_last_and_highest_severity() {
    let t0 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let mut events: Vec<Event> =
        (0..20).map(|i| Event::new("m", EventCategory::Log, "x").at(t0 + Duration::minutes(i)).message(format!("event-{i:02}"))).collect();
    events[7].severity = Severity::Critical;
    events[12].severity = Severity::High;
    events.reverse(); // input order must not matter
    let opts = SanitizeOptions { max_events: 4, ..Default::default() };
    let s = sanitize_events_with(&events, &DataPolicy::strict(), &opts);
    let v: serde_json::Value = serde_json::from_str(&s.events_json).unwrap();
    let msgs: Vec<&str> = v.as_array().unwrap().iter().map(|e| e["message"].as_str().unwrap()).collect();
    assert_eq!(msgs, vec!["event-00", "event-07", "event-12", "event-19"]);
    assert_eq!(s.events_included, 4);
    assert_eq!(s.events_total, 20);
    assert_eq!(s.redactions.events_dropped, 16);
}

#[test]
fn token_budget_truncates_and_drops() {
    let t0 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let events: Vec<Event> =
        (0..30).map(|i| Event::new("m", EventCategory::Log, "x").at(t0 + Duration::minutes(i)).message("A".repeat(5000))).collect();
    let opts = SanitizeOptions { max_events: 30, max_tokens: Some(3000), max_field_chars: 2000 };
    let s = sanitize_events_with(&events, &DataPolicy::strict(), &opts);
    assert!(s.estimated_tokens <= 3000, "{}", s.estimated_tokens);
    assert!(s.events_included >= 1 && s.events_included < 30);
    assert!(s.redactions.fields_truncated > 0);
    assert!(s.events_json.contains("[truncated]"));
}

#[test]
fn free_text_sanitizer_shares_pseudonym_space() {
    let mut s = Sanitizer::new(DataPolicy::strict());
    let _ = s.events(&[with_host(ev())], &SanitizeOptions::default());
    let t = s.text("Incident: alice on web-01 contacted 8.8.8.8 and 2001:db8::1");
    assert!(!t.contains("alice") && !t.contains("web-01") && !t.contains("8.8.8.8") && !t.contains("2001:db8::1"), "{t}");
    assert!(t.contains("user_1"));
    let h = s.hostname("db-07");
    assert!(h.starts_with("host_"));
    let (map, _) = s.finish();
    assert_eq!(map.restore(&h), "db-07");
}
