//! The rules here were written for these tests; none is copied from a
//! published collection.

use ilios_core::event::{EventSource, FileInfo, NetworkInfo, ProcessInfo, RegistryInfo};
use ilios_core::{Event, EventCategory, OsFamily};

use super::*;
use crate::testing::test_rule;

fn one(src: &str) -> SigmaDocument {
    let mut v = convert_sigma(src).unwrap();
    assert_eq!(v.len(), 1);
    v.remove(0)
}

fn ok(src: &str) -> Rule {
    let d = one(src);
    assert!(d.problems.is_empty(), "{:?}", d.problems);
    let (rule, _) = d.converted.expect("converted");
    assert!(!rule.enabled, "an imported rule is a draft");
    rule
}

fn refused(src: &str) -> Vec<String> {
    let d = one(src);
    assert!(d.converted.is_none(), "converted:\n{}", d.converted.unwrap().1);
    assert!(!d.problems.is_empty());
    d.problems.iter().map(|p| p.to_string()).collect()
}

fn hits(rule: &Rule, ev: &Event) -> bool {
    !test_rule(rule, std::slice::from_ref(ev)).unwrap().is_empty()
}

fn event(os: OsFamily, category: EventCategory, action: &str) -> Event {
    let mut e = Event::new("test", category, action);
    e.os = os;
    e
}

fn process(exe: &str, cmdline: &str) -> Event {
    let mut e = event(OsFamily::Windows, EventCategory::Process, "process_start");
    e.process = Some(ProcessInfo { exe: Some(exe.into()), cmdline: Some(cmdline.into()), ..Default::default() });
    e
}

/// A rule around a detection, in the shape rules have in practice.
fn rule_with(logsource: &str, detection: &str) -> String {
    let ind = |t: &str| t.trim_matches('\n').lines().map(|l| format!("    {l}\n")).collect::<String>();
    format!("title: Example\nlogsource:\n{}detection:\n{}level: high\n", ind(logsource), ind(detection))
}

const PROC: &str = "category: process_creation\nproduct: windows";

#[test]
fn a_complete_process_rule() {
    let src = r"title: Archive Tool Packs a User Profile
id: 6f3c1a52-0d1e-4a7b-9c55-2f6f0e7d9b10
status: experimental
description: Finds an archive tool that packs whole user profiles with a password.
references:
    - https://example.org/notes/archives
author: ILIOS tests
date: 2025-01-07
tags:
    - attack.collection
    - attack.t1560.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        - Image|endswith:
              - '\rar.exe'
              - '\7z.exe'
        - OriginalFileName: '7z.exe'
    selection_cli:
        CommandLine|contains|all:
            - ' a '
            - ':\Users\'
    filter_main_backup:
        ParentImage|startswith: 'C:\Program Files\Backup*\'
    filter_optional_empty:
        ParentCommandLine: null
    condition: all of selection_* and not 1 of filter_*
falsepositives:
    - Backup scripts
level: high
";
    let doc = one(src);
    assert_eq!(doc.title.as_deref(), Some("Archive Tool Packs a User Profile"));
    assert_eq!(doc.sigma_id.as_deref(), Some("6f3c1a52-0d1e-4a7b-9c55-2f6f0e7d9b10"));
    assert!(doc.notes.iter().any(|n| n.contains("OriginalFileName")), "{:?}", doc.notes);
    let rule = ok(src);
    assert_eq!(rule.id, "sigma-6f3c1a52-0d1e-4a7b-9c55-2f6f0e7d9b10");
    assert_eq!(rule.severity, ilios_core::Severity::High);
    assert_eq!(rule.category, "collection");
    assert_eq!(rule.mitre, ["T1560.001"]);
    assert_eq!(rule.author, "ILIOS tests");
    assert_eq!(rule.os, Some(OsFamily::Windows));

    let mut e = process(r"C:\Tools\RAR.exe", r"rar a -hp x.rar C:\Users\ann");
    e.process.as_mut().unwrap().parent_cmdline = Some("cmd".into());
    assert!(hits(&rule, &e));
    let mut other = e.clone();
    other.process.as_mut().unwrap().cmdline = Some(r"rar x C:\Users\ann".into());
    assert!(!hits(&rule, &other), "both parts of the command line are needed");
    let mut other = e.clone();
    other.process.as_mut().unwrap().parent_exe = Some(r"C:\Program Files\Backup 7\run.exe".into());
    assert!(!hits(&rule, &other), "filter");
    let mut other = e.clone();
    other.process.as_mut().unwrap().parent_cmdline = None;
    assert!(!hits(&rule, &other), "null means the field is missing");
    let mut other = e.clone();
    other.process.as_mut().unwrap().exe = Some(r"C:\x\renamed.exe".into());
    assert!(!hits(&rule, &other));
    other.fields.insert("OriginalFileName".into(), "7z.exe".into());
    assert!(hits(&rule, &other), "the raw Sysmon field is used");
    let mut other = e;
    other.os = OsFamily::Linux;
    assert!(!hits(&rule, &other));
}

#[test]
fn network_file_and_dns() {
    let r = ok(&rule_with(
        "category: network_connection\nproduct: windows",
        "sel:\n    Initiated: 'true'\n    DestinationPort:\n        - 4444\n        - 8081\nlocal:\n    DestinationIp|cidr:\n        - '10.0.0.0/8'\n        - 'fe80::/10'\ncondition: sel and not local",
    ));
    let mut e = event(OsFamily::Windows, EventCategory::Network, "connection_open");
    let net =
        NetworkInfo { direction: Some("outbound".into()), dst_ip: Some("192.0.2.4".into()), dst_port: Some(4444), ..Default::default() };
    e.network = Some(net.clone());
    assert!(hits(&r, &e));
    e.network = Some(NetworkInfo { dst_ip: Some("10.2.3.4".into()), ..net.clone() });
    assert!(!hits(&r, &e));
    e.network = Some(NetworkInfo { direction: Some("inbound".into()), ..net });
    assert!(!hits(&r, &e));

    let r = ok(&rule_with(
        "category: file_event\nproduct: linux",
        "selection:\n    TargetFilename|startswith: '/etc/cron.'\n    TargetFilename|endswith|cased: '.SH'\ncondition: selection",
    ));
    let mut e = event(OsFamily::Linux, EventCategory::File, "file_create");
    e.file = Some(FileInfo { path: "/etc/cron.d/x.SH".into(), ..Default::default() });
    assert!(hits(&r, &e));
    e.file = Some(FileInfo { path: "/etc/cron.d/x.sh".into(), ..Default::default() });
    assert!(!hits(&r, &e));

    let r = ok(&rule_with(
        "category: dns_query\nproduct: windows",
        "selection:\n    QueryName|re: '^[a-z0-9]{20,}\\.example$'\ncondition: selection",
    ));
    let mut e = event(OsFamily::Windows, EventCategory::Network, "dns_query");
    e.network = Some(NetworkInfo { dns_query: Some("abcdefghij0123456789.example".into()), ..Default::default() });
    assert!(hits(&r, &e));
    e.network = Some(NetworkInfo { dns_query: Some("ABCDEFGHIJ0123456789.example".into()), ..Default::default() });
    assert!(!hits(&r, &e), "regular expressions of Sigma are case-sensitive");
}

#[test]
fn registry_key_value_and_numbers() {
    let r = ok(&rule_with(
        "category: registry_set\nproduct: windows",
        r"sel:
    TargetObject|contains: '\CurrentVersion\Policies\'
    TargetObject|endswith: '\EnableExample'
    Details: 'DWORD (0x0000000a)'
condition: sel",
    ));
    let ev = |key: &str, name: Option<&str>, data: &str| {
        let mut e = event(OsFamily::Windows, EventCategory::Registry, "registry_set");
        e.registry =
            Some(RegistryInfo { key: key.into(), value_name: name.map(Into::into), value_data: Some(data.into()), ..Default::default() });
        e
    };
    let key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System";
    assert!(hits(&r, &ev(key, Some("EnableExample"), "10 (0xA)")), "our own module");
    assert!(hits(&r, &ev(key, Some("EnableExample"), "DWORD (0x0000000a)")), "Sysmon");
    assert!(!hits(&r, &ev(key, Some("EnableExample"), "1 (0x1)")));
    assert!(!hits(&r, &ev(key, Some("XEnableExample"), "10 (0xA)")));
    assert!(!hits(&r, &ev(r"HKLM\Software\Other", Some("EnableExample"), "10 (0xA)")));
}

/// The split into key and value name must say the same as the original test
/// on `Key\Value`, for every shape of pattern.
#[test]
fn registry_paths_are_equivalent() {
    fn like(p: &[pattern::Tok], s: &[char]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(pattern::Tok::Many) => (0..=s.len()).any(|i| like(&p[1..], &s[i..])),
            Some(pattern::Tok::One) => !s.is_empty() && like(&p[1..], &s[1..]),
            Some(pattern::Tok::Lit(c)) => s.first().is_some_and(|x| x.eq_ignore_ascii_case(c)) && like(&p[1..], &s[1..]),
        }
    }
    let keys = [r"HKLM\Run", r"HKLM\A\Run", r"HKU\S-1\Run\B", r"HKLM\Ru"];
    let names = [None, Some("a"), Some("Run"), Some("ab"), Some(r"C:\Run")];
    let patterns = [
        r"*\Run\*",
        r"*\Run\a",
        r"HKLM\Run\*",
        r"HKLM\Run",
        r"*Run*",
        r"*a",
        r"*\Run*",
        r"HKLM\*\a",
        r"HKLM\?un\a",
        r"*n?a*",
        r"*\\C:\Run",
        r"HKLM*",
        r"*",
        r"*\A\*\*b",
        r"HKEY_LOCAL_MACHINE\Run\a",
        r"\REGISTRY\MACHINE\Run*",
    ];
    for p in patterns {
        let r = ok(&rule_with("category: registry_set\nproduct: windows", &format!("sel:\n    TargetObject: '{p}'\ncondition: sel")));
        let own = p.replace("HKEY_LOCAL_MACHINE", "HKLM").replace(r"\REGISTRY\MACHINE", "HKLM");
        let toks = pattern::parse(&own).0;
        for key in keys {
            for name in names {
                let mut e = event(OsFamily::Windows, EventCategory::Registry, "registry_set");
                e.registry = Some(RegistryInfo { key: key.into(), value_name: name.map(Into::into), ..Default::default() });
                let full: Vec<char> = match name {
                    Some(n) => format!(r"{key}\{n}"),
                    None => key.into(),
                }
                .chars()
                .collect();
                assert_eq!(hits(&r, &e), like(&toks, &full), "{p} on {key} {name:?}");
            }
        }
    }
}

#[test]
fn windows_logs_and_linux_messages() {
    let r = ok(&rule_with(
        "product: windows\nservice: security",
        "selection:\n    EventID: 4625\n    LogonType: 10\nfilter:\n    TargetUserName|endswith: '$'\ncondition: selection and not filter",
    ));
    let mut e = event(OsFamily::Windows, EventCategory::Authentication, "login_failed");
    e.source =
        Some(EventSource { kind: "eventlog".into(), name: Some("Security".into()), code: Some("4625".into()), ..Default::default() });
    e.fields.insert("LogonType".into(), "10".into());
    e.fields.insert("TargetUserName".into(), "ann".into());
    assert!(hits(&r, &e));
    e.fields.insert("TargetUserName".into(), "PC1$".into());
    assert!(!hits(&r, &e));

    let d = one(&rule_with("product: windows\ncategory: image_load", "s:\n    ImageLoaded|endswith: '\\vault.dll'\ncondition: s"));
    assert!(d.notes[0].contains("Sysmon"));
    assert!(d.converted.unwrap().1.contains("fields.ImageLoaded|endswith"));

    let r = ok(&rule_with(
        "product: linux\nservice: sshd",
        "keywords:\n    - 'maximum authentication attempts exceeded'\n    - 'Bad protocol*from'\ncondition: keywords",
    ));
    let mut e = event(OsFamily::Linux, EventCategory::Log, "log_record");
    e.source = Some(EventSource { kind: "journald".into(), provider: Some("sshd-session".into()), ..Default::default() });
    e.message = "error: maximum authentication attempts exceeded for root from 192.0.2.1".into();
    assert!(hits(&r, &e));
    e.message = "Bad protocol version identification 'x' from 192.0.2.1".into();
    assert!(hits(&r, &e));
    e.message = "Accepted password for ann".into();
    assert!(!hits(&r, &e));
}

#[test]
fn windash_and_integrity() {
    let r = ok(&rule_with(
        PROC,
        "s:\n    CommandLine|contains|windash: ' -delete '\n    IntegrityLevel:\n        - 'High'\n        - 'S-1-16-16384'\ncondition: s",
    ));
    let mut e = process(r"C:\a.exe", "a.exe /delete all");
    e.process.as_mut().unwrap().integrity = Some("system".into());
    assert!(hits(&r, &e));
    e.process.as_mut().unwrap().integrity = Some("medium".into());
    assert!(!hits(&r, &e));
}

#[test]
fn what_cannot_be_translated_is_refused_with_its_line() {
    let cases: &[(&str, &str, &str)] = &[
        (PROC, "s:\n    Image: 'a'\ncondition: s | count() by User > 5", "aggregations"),
        (PROC, "s:\n    Image: 'a'\ntimeframe: 5m\ncondition: s", "timeframe"),
        (PROC, "s:\n    CommandLine|base64offset|contains: 'IEX'\ncondition: s", "base64offset"),
        (PROC, "s:\n    Image|fieldref: ParentImage\ncondition: s", "fieldref"),
        (PROC, "s:\n    Unknown: 'a'\ncondition: s", "Unknown"),
        (PROC, "s:\n    - 'keyword'\ncondition: s", "keywords"),
        (PROC, "s:\n    CommandLine|re: '(?=x)y'\ncondition: s", "regex"),
        (PROC, "s:\n    Image: 'a'\ncondition: s and other", "other"),
        (PROC, "s:\n    IntegrityLevel|startswith: 'S-1-16-'\ncondition: s", "IntegrityLevel"),
        ("category: process_creation\nproduct: linux", "s:\n    OriginalFileName: 'a'\ncondition: s", "OriginalFileName"),
        ("category: process_creation\nproduct: macos", "s:\n    Image: 'a'\ncondition: s", "macos"),
        ("category: webserver", "s:\n    cs-uri: 'a'\ncondition: s", "webserver"),
        ("product: linux\nservice: auth", "k:\n    - 'a'\ncondition: k", "sudo"),
        ("product: windows\nservice: ntlm", "s:\n    EventID: 1\ncondition: s", "ntlm"),
        ("product: windows\ncategory: registry_set", "s:\n    TargetObject|startswith: 'HKCU\\Software'\ncondition: s", "HKCU"),
        ("product: windows\ncategory: registry_set", "s:\n    Details: 'Binary Data'\ncondition: s", "Binary Data"),
        ("product: windows\ncategory: registry_set", "s:\n    Details|contains: 'DWORD'\ncondition: s", "complete value"),
        ("product: windows\nservice: powershell", "s:\n    Payload|contains: 'x'\ncondition: s", "Payload"),
    ];
    for (source, detection, expect) in cases {
        let p = refused(&rule_with(source, detection));
        assert!(p.iter().any(|m| m.contains(expect)), "{detection}: {p:?}");
    }
    // Everything at once, each with its own line.
    let d = one(
        "---\ntitle: Several\nlogsource:\n    category: process_creation\ndetection:\n    s:\n        Foo: 1\n        Bar|wide: 2\n    condition: s\n",
    );
    assert_eq!(d.problems.iter().map(|p| p.line).collect::<Vec<_>>(), [7, 8]);
    assert!(refused("title: x\ncorrelation:\n    type: event_count\n")[0].contains("correlation"));
    assert!(refused("- a\n- b\n")[0].contains("not a Sigma rule"));
}

#[test]
fn several_documents_do_not_disturb_each_other() {
    let good = rule_with(PROC, "s:\n    Image|endswith: '\\x.exe'\ncondition: s");
    let src = format!("# header\n---\n{good}---\ntitle: [broken\n--- # third\n{good}...\n---\n");
    let docs = convert_sigma(&src).unwrap();
    assert_eq!(docs.len(), 3);
    assert!(docs[0].converted.is_some() && docs[2].converted.is_some());
    assert!(docs[1].problems[0].message.contains("YAML"));
    assert!(docs[1].problems[0].line >= docs[1].line);
    assert_eq!(docs[0].line, 2);
    assert!(convert_sigma("\n---\n# nothing\n").is_err());
    assert!(convert_sigma(&"---\na: 1\n".repeat(MAX_SIGMA_DOCUMENTS + 1)).is_err());
}

#[test]
fn hostile_text_in_metadata_stays_text() {
    let src = "title: \"A {{process.cmdline}} 'x' {{\"\ndescription: \"line\\nenabled: true\\u0007\"\nauthor: \"a: b # c\"\ntags: [attack.t1059, \"ATTACK.Execution\", \"\", 7]\nlogsource:\n    category: process_creation\ndetection:\n    s:\n        Image: '*'\n    condition: s\n";
    let r = ok(src);
    assert!(!r.title.contains("{{"));
    assert!(r.description.contains("enabled: true"));
    assert_eq!(r.author, "a: b # c");
    assert_eq!((r.category.as_str(), r.mitre.as_slice()), ("execution", ["T1059".to_string()].as_slice()));
    assert_eq!(r.id, "sigma-a-process-cmdline-x");
}

/// Mutations of a valid rule must never panic.
#[test]
fn garbage_is_survived() {
    let base = rule_with(
        PROC,
        "s:\n    CommandLine|contains|all:\n        - ' -a'\n        - 'b*c'\nf:\n    - Image|re: 'x{2,}'\ncondition: s and not 1 of f*",
    );
    let mut seed = 0x9e37_79b9_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    let bits = ["\n", "---\n", "|", ":", "- ", "'", "*", "\\", "(", "not ", "\u{0}", "é", "  ", "{", "&a ", "null"];
    for _ in 0..3000 {
        let mut chars: Vec<char> = base.chars().collect();
        for _ in 0..=next(4) {
            let at = next(chars.len());
            match next(3) {
                0 => {
                    chars.remove(at);
                }
                1 => {
                    let end = (at + next(30)).min(chars.len());
                    chars.drain(at..end);
                }
                _ => {
                    let b = bits[next(bits.len())];
                    chars.splice(at..at, b.chars());
                }
            }
        }
        let _ = convert_sigma(&chars.into_iter().collect::<String>());
    }
}
