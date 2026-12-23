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

/// The size counted before the condition is built, and the real one.
fn sizes(src: &str) -> (usize, usize) {
    let root = yaml::parse(src).unwrap();
    let mut c = Converter::new(MAX_WORK);
    let source = c.source(root.get("logsource").unwrap()).unwrap();
    let (cond, counted) = c.detection(root.get("detection").unwrap(), &source).unwrap_or_else(|| panic!("{:?}\n{src}", c.problems));
    (counted, cond.size())
}

#[test]
fn the_size_is_known_before_the_rule_is_built() {
    for (logsource, detection, size) in [
        (PROC, "s:\n    Image|endswith: '\\a.exe'\ncondition: s", 3),
        (
            PROC,
            "s:\n    Image|endswith:\n        - '\\a.exe'\n        - '\\b.exe'\n    CommandLine|contains|all:\n        - ' -x'\n        - 'y'\nf:\n    User: null\ncondition: s and not f",
            8,
        ),
        // tests of one field become one list, alone or inside `any`
        (PROC, "a:\n    Image|endswith: '\\a.exe'\nb:\n    Image|endswith: '\\b.exe'\ncondition: 1 of them", 4),
        (PROC, "a:\n    Image|endswith: '\\a.exe'\nb:\n    Image|endswith: '\\b.exe'\nc:\n    User: x\ncondition: a or b or c", 6),
        (
            PROC,
            "a:\n    - Image|endswith: '\\a.exe'\n    - CommandLine|contains: x\nb:\n    Image|endswith: '\\b.exe'\ncondition: (a or b) and not (a and b)",
            12,
        ),
        // used twice, counted twice
        (PROC, "a:\n    Image: x\n    User: y\nb:\n    CommandLine: z\nc:\n    CommandLine: q\ncondition: (a and b) or (a and c)", 11),
        (PROC, "s:\n    CommandLine|windash|contains: ' -enc'\nt:\n    User: x\ncondition:\n    - s\n    - t", 9),
        (
            "category: registry_set\nproduct: windows",
            "s:\n    TargetObject|endswith: '\\Run\\*'\n    Details: 'DWORD (0x00000001)'\ncondition: s",
            0,
        ),
        (
            "product: windows\nservice: security",
            "s:\n    EventID: [4624, 4625]\n    LogonType: 3\nf:\n    IpAddress|cidr: 10.0.0.0/8\ncondition: s and not 1 of f*",
            8,
        ),
        ("product: linux\nservice: sshd", "k:\n    - Failed password\n    - 'Invalid user'\ncondition: k", 6),
    ] {
        let (counted, real) = sizes(&rule_with(logsource, detection));
        assert_eq!(counted, real, "{detection}");
        if size > 0 {
            assert_eq!(real, size, "{detection}");
        }
    }
    // a repetition is left out when the rule is built
    let (counted, real) = sizes(&rule_with(PROC, "a:\n    Image: x\ncondition: a and a"));
    assert!(counted > real, "{counted} {real}");
}

/// Rules put together at random: never larger than counted.
#[test]
fn no_rule_is_larger_than_counted() {
    let mut seed = 0x2545_f491_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let fields = [
        "Image",
        "Image|endswith",
        "CommandLine|contains",
        "CommandLine|contains|all",
        "CommandLine|windash|contains",
        "User",
        "CommandLine|re",
    ];
    let values = ["'a'", "' -b'", "'*c*d'", "'\\e'", "f", "'/g -h'"];
    let names = ["sel_a", "sel_b", "sel_c", "flt_d"];
    let mut dump = String::new();
    for _ in 0..1500 {
        let mut det = String::new();
        for n in names {
            det += &format!("{n}:\n");
            let list = next(3) == 0;
            let first = next(fields.len());
            for i in 0..=next(3) {
                det += if list { "    - " } else { "    " };
                det += &format!("{}: [", fields[(first + i) % fields.len()]);
                for j in 0..=next(3) {
                    det += &format!("{}{}", if j > 0 { ", " } else { "" }, values[next(values.len())]);
                }
                det += "]\n";
            }
        }
        let mut cond = String::new();
        let mut open = 0;
        for i in 0..=next(5) {
            if i > 0 {
                cond += [" and ", " or "][next(2)];
            }
            if next(4) == 0 {
                cond += "not ";
            }
            if next(4) == 0 {
                cond += "(";
                open += 1;
            }
            cond += [names[0], names[1], names[2], names[3], "1 of sel_*", "all of sel_*", "1 of them"][next(7)];
            if open > 0 && next(2) == 0 {
                cond += ")";
                open -= 1;
            }
        }
        cond += &")".repeat(open);
        let src = rule_with(PROC, &format!("{det}condition: {cond}"));
        let (counted, real) = sizes(&src);
        assert!(counted >= real, "{counted} < {real}\n{src}");
        let d = one(&src);
        dump += &d.converted.map_or_else(|| format!("{:?}", d.problems), |(_, y)| y);
    }
    if let Ok(f) = std::env::var("SIGMA_DUMP") {
        std::fs::write(f, dump).unwrap();
    }
}

/// Small sources that stand for very large rules are refused without the
/// work they ask for.
#[test]
fn rules_that_would_grow_out_of_bounds_are_refused_at_once() {
    let list = |n: usize, f: &dyn Fn(usize) -> String| (0..n).map(|i| format!("        - {}\n", f(i))).collect::<String>();
    let registry = "category: registry_set\nproduct: windows";
    let long = "x".repeat(300_000);
    for (what, src) in [
        (
            "a large selection used a thousand times",
            rule_with(PROC, &format!("s:\n    Image:\n{}condition: {}", list(50_000, &|i| format!("v{i}")), vec!["s"; 1000].join(" or "))),
        ),
        (
            "a selection below the limit used a thousand times",
            rule_with(
                PROC,
                &format!("s:\n    Image:\n{}condition: {}", list(4000, &|i| format!("v{i}")), vec!["not s"; 600].join(" and ")),
            ),
        ),
        (
            "every name in every place",
            rule_with(
                PROC,
                &format!(
                    "{}condition: {}",
                    (0..500).map(|i| format!("x{i}:\n    Image: v{i}\n")).collect::<String>(),
                    vec!["1 of x*"; 450].join(" and ")
                ),
            ),
        ),
        ("a long value used often", rule_with(PROC, &format!("s:\n    Image: {long}\ncondition: {}", vec!["not s"; 600].join(" and ")))),
        ("conditions without end", rule_with(PROC, &format!("s:\n    Image: a\ncondition:\n{}", list(60_000, &|_| "s".into())))),
        ("long values with windash", rule_with(PROC, &format!("s:\n    CommandLine|windash: '-a -b -c {long}'\ncondition: s"))),
        (
            "many values with windash",
            rule_with(
                PROC,
                &format!("s:\n    CommandLine|windash:\n{}condition: s", list(4000, &|i| format!("'-a{i} -b -c {}'", "y".repeat(200)))),
            ),
        ),
        (
            "a registry path of backslashes",
            rule_with(registry, &format!("s:\n    TargetObject: '{}'\ncondition: s", "\\a".repeat(200_000))),
        ),
        ("a long name", rule_with(PROC, &format!("s:\n    {}: a\ncondition: s", "x".repeat(1000)))),
        (
            "mappings of many keys",
            rule_with(PROC, &format!("s:\n{}condition: s", (0..50_000).map(|i| format!("    a{i}: b\n")).collect::<String>())),
        ),
    ] {
        let start = std::time::Instant::now();
        let problems = refused(&src);
        let took = start.elapsed();
        assert!(took.as_secs() < 5, "{what}: {took:?}");
        assert!(problems.len() <= MAX_PROBLEMS, "{what}: {}", problems.len());
        println!("{what}: {took:?} {}", truncate(&problems[0], 200));
    }
    // just below the limits, everything is still converted, and in time
    let start = std::time::Instant::now();
    let rule = ok(&rule_with(PROC, &format!("s:\n    Image:\n{}condition: s", list(4900, &|i| format!("'C:\\tool{i}.exe'")))));
    assert_eq!(rule.id, "sigma-example");
    println!("4900 values: {:?}", start.elapsed());
}

#[test]
fn the_work_for_several_files_together_is_limited() {
    let regexes = |n: usize| (0..n).map(|i| format!("        - 'a{i}'\n")).collect::<String>();
    let file = rule_with(PROC, &format!("s:\n    CommandLine|re:\n{}condition: s", regexes(60)));
    let mut budget = SigmaBudget::default();
    let done = (0..100).take_while(|_| convert_sigma_within(&file, &mut budget).is_ok()).count();
    assert!(budget.is_exhausted());
    assert!((3..20).contains(&done), "{done}");
    // a rule that is too large by itself does not count as that
    let mut budget = SigmaBudget::default();
    let large = rule_with(
        PROC,
        &format!("s:\n    Image: a\ncondition: {}", vec!["1 of them"; 600].join(" and "))
            .replace("1 of them", "s and not s or s and not s or s and not s or s and not s or s"),
    );
    assert!(convert_sigma_within(&large, &mut budget).unwrap()[0].converted.is_none());
    assert!(!budget.is_exhausted());
}

/// What compiling costly expressions takes, to see whether `REGEX_WORK` fits.
#[test]
#[ignore = "a measurement, run it in a release build"]
fn costly_expressions() {
    for re in [r"\w{25}", r"\w{35}", r"\w{45}", r"[^a]{300}", r"[^a]{600}", r"[^a]{900}", r"(a|b|\d){0,300}x", "abc.*def[0-9]+"] {
        let values: String = (0..60).map(|i| format!("        - '{re}{i}'\n")).collect();
        let src = rule_with(PROC, &format!("s:\n    CommandLine|re|all:\n{values}condition: s"));
        let start = std::time::Instant::now();
        let d = one(&src);
        println!("{re}: {:?} for 60, converted: {}", start.elapsed(), d.converted.is_some());
    }
}
