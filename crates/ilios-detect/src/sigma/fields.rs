//! Which of our events a Sigma log source means, and where they keep the
//! fields Sigma names. The Windows side follows
//! `ilios-platform-windows/src/eventlog/normalize.rs`.

use ilios_core::OsFamily;

use super::emit::{Cond, TEST_WORK};
use super::pattern::{self, Pattern, Tok};
use super::{Budget, Compare, Modifiers};
use crate::yaml::Node;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Process,
    Network,
    File,
    Registry,
    Dns,
    /// Records of a Windows log, with their event data as it is.
    EventLog,
    /// Text messages of a Linux program.
    Messages,
}

#[derive(Debug, Clone)]
pub(super) struct Source {
    pub os: Option<OsFamily>,
    /// What every event of this source fulfils.
    pub base: Vec<Cond>,
    /// Category of the converted rule when its tags name no tactic.
    pub category: &'static str,
    /// Whether text anywhere in the entry can be searched.
    pub keywords: bool,
    kind: Kind,
}

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";

/// Sigma service → Windows log. Only logs the agents read by default.
const SERVICES: &[(&str, &str)] = &[
    ("security", "Security"),
    ("system", "System"),
    ("application", "Application"),
    ("powershell", POWERSHELL),
    ("powershell-classic", "Windows PowerShell"),
    ("windefend", "Microsoft-Windows-Windows Defender/Operational"),
    ("taskscheduler", "Microsoft-Windows-TaskScheduler/Operational"),
    ("firewall-as", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"),
    ("sysmon", SYSMON),
    ("terminalservices-localsessionmanager", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"),
    ("dns-client", "Microsoft-Windows-DNS-Client/Operational"),
];

/// Categories only Sysmon can supply, with its event ids.
const SYSMON_CATEGORIES: &[(&str, &[&str])] = &[
    ("file_change", &["2"]),
    ("process_termination", &["5"]),
    ("driver_load", &["6"]),
    ("image_load", &["7"]),
    ("create_remote_thread", &["8"]),
    ("raw_access_thread", &["9"]),
    ("process_access", &["10"]),
    ("create_stream_hash", &["15"]),
    ("pipe_created", &["17", "18"]),
    ("wmi_event", &["19", "20", "21"]),
    ("process_tampering", &["25"]),
];

/// Fields of the Sysmon events that share a category with our own modules.
const SYSMON_FIELDS: &[&str] = &[
    "RuleName",
    "UtcTime",
    "User",
    "ProcessGuid",
    "FileVersion",
    "Description",
    "Product",
    "Company",
    "OriginalFileName",
    "LogonGuid",
    "LogonId",
    "TerminalSessionId",
    "Hashes",
    "ParentProcessGuid",
    "ParentUser",
    "SourceIsIpv6",
    "SourceHostname",
    "SourcePortName",
    "DestinationIsIpv6",
    "DestinationPortName",
    "CreationUtcTime",
    "IsExecutable",
    "Archived",
    "QueryStatus",
    "QueryResults",
];

fn values(key: &str, v: &[&str]) -> Cond {
    Cond::Test { key: key.into(), values: v.iter().map(|s| (*s).to_string()).collect() }
}

fn event_log(channel: &str, codes: &[&str]) -> Vec<Cond> {
    let mut base = vec![Cond::test("source.kind", "eventlog"), Cond::test("source.name", channel)];
    if !codes.is_empty() {
        base.push(values("source.code", codes));
    }
    base
}

impl Source {
    /// The events meant by a `logsource`, with a note for the administrator.
    pub fn find(product: Option<&str>, category: Option<&str>, service: Option<&str>) -> Result<(Source, Option<String>), String> {
        let os = match product {
            None => None,
            Some("windows") => Some(OsFamily::Windows),
            Some("linux") => Some(OsFamily::Linux),
            Some(p) => return Err(format!("logsource: there are no agents for the product {p:?}")),
        };
        match (category, service) {
            (Some(_), Some(_)) => Err("logsource: a category together with a service cannot be translated".into()),
            (None, None) => Err("logsource: neither a category nor a service is named".into()),
            (Some(c), None) => Self::category(os, c),
            (None, Some(s)) => Self::service(os, s),
        }
    }

    fn category(os: Option<OsFamily>, c: &str) -> Result<(Source, Option<String>), String> {
        let windows = os == Some(OsFamily::Windows);
        let registry = c.starts_with("registry_");
        if let Some((_, codes)) = SYSMON_CATEGORIES.iter().find(|(n, _)| *n == c)
            && windows
        {
            return Ok((
                Source { os, base: event_log(SYSMON, codes), category: "sysmon", keywords: false, kind: Kind::EventLog },
                Some("Only computers with Sysmon installed, configured to record these events, supply them.".into()),
            ));
        }
        if c == "ps_script" && windows {
            return Ok((
                Source { os, base: event_log(POWERSHELL, &["4104"]), category: "script", keywords: false, kind: Kind::EventLog },
                Some("Script block logging must be switched on in Windows.".into()),
            ));
        }
        let (kind, category, actions): (_, _, &[&str]) = match c {
            "process_creation" => (Kind::Process, "process", &["process_start"]),
            "network_connection" => (Kind::Network, "network", &["connection_open"]),
            "file_event" => (Kind::File, "file", &["file_create"]),
            "file_delete" => (Kind::File, "file", &["file_delete"]),
            "dns_query" => (Kind::Dns, "network", &["dns_query"]),
            "registry_set" => (Kind::Registry, "registry", &["registry_set"]),
            "registry_add" => (Kind::Registry, "registry", &["registry_key_create"]),
            "registry_delete" => (Kind::Registry, "registry", &["registry_delete"]),
            "registry_event" => (Kind::Registry, "registry", &["registry_set", "registry_key_create", "registry_delete"]),
            _ => return Err(format!("logsource: the category {c:?} cannot be translated")),
        };
        if registry && os == Some(OsFamily::Linux) {
            return Err("logsource: Linux has no registry".into());
        }
        let os = if registry { Some(OsFamily::Windows) } else { os };
        let note = match kind {
            Kind::Registry => Some("Agents without Sysmon report only changes of the registry keys they watch.".into()),
            Kind::File => Some("Agents without Sysmon report only files in the folders they watch.".into()),
            _ => None,
        };
        Ok((Source { os, base: vec![values("action", actions)], category, keywords: false, kind }, note))
    }

    fn service(os: Option<OsFamily>, s: &str) -> Result<(Source, Option<String>), String> {
        if os == Some(OsFamily::Linux) {
            let programs: &[&str] = match s {
                "sshd" => &["sshd", "sshd-session", "sshd-auth"],
                "su" => &["su"],
                "login" => &["login"],
                "auth" | "syslog" | "sudo" | "cron" => {
                    return Err(format!(
                        "logsource: the service {s:?} cannot be translated, because the agents store the messages of sudo and cron \
                         in their own words; name the program instead (sshd, su or login)"
                    ));
                }
                _ => return Err(format!("logsource: the Linux service {s:?} cannot be translated")),
            };
            let base = vec![values("source.provider", programs)];
            return Ok((Source { os, base, category: "authentication", keywords: true, kind: Kind::Messages }, None));
        }
        if os != Some(OsFamily::Windows) {
            return Err("logsource: a service needs the product windows or linux".into());
        }
        let Some((_, channel)) = SERVICES.iter().find(|(n, _)| *n == s) else {
            return Err(format!("logsource: the Windows log {s:?} is not one the agents read"));
        };
        let note = match s {
            "sysmon" => Some("Only computers with Sysmon installed supply these events.".into()),
            "taskscheduler" | "dns-client" => Some("Windows keeps this log switched off until it is enabled.".into()),
            _ => None,
        };
        let base = event_log(channel, &[]);
        Ok((Source { os, base, category: "windows_log", keywords: false, kind: Kind::EventLog }, note))
    }

    /// Events the agents leave out by default.
    pub fn suppressed(&self, field: &str, values: &[&Node]) -> bool {
        field == "EventID"
            && self.base.contains(&Cond::test("source.name", "System"))
            && values.iter().any(|v| matches!(v.as_str(), Some("7036" | "7040")))
    }

    /// Where the value of a Sigma field is found.
    pub fn target(&self, name: &str) -> Result<(Target, Option<String>), String> {
        let windows = self.os != Some(OsFamily::Linux);
        let path = |p: &str| Ok((Target::Path(p.into()), None));
        let unknown = || Err(format!("the field {name:?} has no counterpart in our events"));
        if self.kind == Kind::Messages {
            return unknown();
        }
        if windows {
            match name {
                "EventID" => return path("source.code"),
                "Channel" => return path("source.name"),
                "Provider_Name" => return path("source.provider"),
                "Computer" | "ComputerName" => return path("fields.Computer"),
                _ => {}
            }
        }
        if self.kind == Kind::EventLog {
            // The agent moves command lines and script text out of the raw
            // data, because its privacy settings apply to them.
            return match name {
                "CommandLine" => path("process.cmdline"),
                "ParentCommandLine" => path("process.parent_cmdline"),
                "ScriptBlockText" => path("fields.script_text"),
                "Payload" | "ContextInfo" | "TaskContent" | "TaskContentNew" => {
                    Err(format!("the agents do not store the field {name:?} as Windows wrote it"))
                }
                n if !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                    path(&format!("fields.{n}"))
                }
                _ => unknown(),
            };
        }
        match (self.kind, name) {
            (Kind::Process, "Image") | (Kind::Network | Kind::Registry, "Image") => return path("process.exe"),
            (Kind::File | Kind::Dns, "Image") => {
                return Ok((
                    Target::Path("process.exe".into()),
                    Some("Agents without Sysmon (on Linux without auditd) do not know which program caused these events; the field Image is empty there.".into()),
                ));
            }
            (Kind::Process, "CommandLine") => return path("process.cmdline"),
            (Kind::Process, "ParentImage") => return path("process.parent_exe"),
            (Kind::Process, "ParentCommandLine") => return path("process.parent_cmdline"),
            (Kind::Process, "User") => return path("process.user"),
            (Kind::Process, "ProcessId") | (Kind::Network | Kind::File | Kind::Registry | Kind::Dns, "ProcessId") => {
                return path("process.pid");
            }
            (Kind::Process, "ParentProcessId") => return path("process.ppid"),
            (Kind::Process, "CurrentDirectory") => {
                return Ok((
                    Target::Path("process.cwd".into()),
                    windows.then(|| "On Windows only Sysmon supplies the field CurrentDirectory.".into()),
                ));
            }
            (Kind::Process, "IntegrityLevel") if windows => return Ok((Target::Integrity, None)),
            (Kind::Process, "sha256") if windows => return Ok((Target::Hash("SHA256"), Some(sysmon_only(name)))),
            (Kind::Process, "md5") if windows => return Ok((Target::Hash("MD5"), Some(sysmon_only("Hashes")))),
            (Kind::Process, "sha1") if windows => return Ok((Target::Hash("SHA1"), Some(sysmon_only("Hashes")))),
            (Kind::Process, "Imphash" | "imphash") if windows => {
                return Ok((Target::Hash("IMPHASH"), Some(sysmon_only("Hashes"))));
            }
            (Kind::Network, "DestinationIp") => return path("network.dst_ip"),
            (Kind::Network, "DestinationPort") => return path("network.dst_port"),
            (Kind::Network, "DestinationHostname") if windows => {
                return Ok((Target::Path("network.dst_host".into()), Some(sysmon_only(name))));
            }
            (Kind::Network, "SourceIp") => return path("network.src_ip"),
            (Kind::Network, "SourcePort") => return path("network.src_port"),
            (Kind::Network, "Protocol") => return path("network.protocol"),
            (Kind::Network, "Initiated") => return Ok((Target::Initiated, None)),
            (Kind::File, "TargetFilename") => return path("file.path"),
            (Kind::Dns, "QueryName") => return path("network.dns_query"),
            (Kind::Registry, "TargetObject") => return Ok((Target::RegistryPath, None)),
            (Kind::Registry, "Details") => return Ok((Target::RegistryData, None)),
            (Kind::Registry, "EventType") => return Ok((Target::RegistryChange, None)),
            _ => {}
        }
        if windows && SYSMON_FIELDS.contains(&name) {
            return Ok((Target::Path(format!("fields.{name}")), Some(sysmon_only(name))));
        }
        unknown()
    }
}

fn sysmon_only(field: &str) -> String {
    format!("Only Sysmon supplies the field {field}. On computers without it, tests of this field are never true.")
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Target {
    Path(String),
    /// `Key\Value` in Sigma, two fields here.
    RegistryPath,
    RegistryData,
    RegistryChange,
    Integrity,
    Initiated,
    /// One hash of the file, by algorithm.
    Hash(&'static str),
}

impl Target {
    /// The condition for one value. The cost of its variants is taken from
    /// `budget` before they are made.
    pub fn test(&self, v: &Node, m: &Modifiers, budget: &mut Budget) -> Result<Cond, String> {
        let text = v.as_str().unwrap_or_default();
        let path = match self {
            Target::Path(p) => p.as_str(),
            Target::RegistryPath => "registry.key",
            Target::RegistryData => "registry.value_data",
            Target::RegistryChange => "action",
            Target::Integrity => "process.integrity",
            Target::Initiated => "network.direction",
            Target::Hash(_) => "process.sha256",
        };
        let plain = matches!(self, Target::Path(_));
        if v.is_null() || (text.is_empty() && m.compare.is_none()) {
            if m.compare.is_some() {
                return Err("this modifier needs a value".into());
            }
            if !plain && *self != Target::RegistryData {
                return Err("a test for an empty value cannot be translated here".into());
            }
            let missing = Cond::Exists(path.into(), false);
            // The agents drop empty values, other log data keeps them.
            return Ok(if v.is_null() { missing } else { Cond::any(vec![missing, Cond::test(path, "")]) });
        }
        match m.compare {
            Some(Compare::Exists) => {
                if !plain && *self != Target::RegistryData {
                    return Err("the modifier 'exists' cannot be translated here".into());
                }
                return match text.to_ascii_lowercase().as_str() {
                    "true" | "yes" => Ok(Cond::Exists(path.into(), true)),
                    "false" | "no" => Ok(Cond::Exists(path.into(), false)),
                    _ => Err("'exists' takes true or false".into()),
                };
            }
            Some(Compare::Regex | Compare::Cidr | Compare::Number(_)) if !plain => {
                return Err("only text comparisons can be translated for this field".into());
            }
            Some(Compare::Regex) => {
                let flags = if m.flags.is_empty() { String::new() } else { format!("(?{})", m.flags) };
                return Ok(Cond::test(format!("{path}|regex|cs"), format!("{flags}{text}")));
            }
            Some(Compare::Cidr) => return Ok(Cond::test(format!("{path}|cidr"), text)),
            Some(Compare::Number(op)) => return Ok(Cond::test(format!("{path}|{op}"), text)),
            _ => {}
        }
        if text.is_empty() {
            return Err("this modifier needs a value".into());
        }
        let p = pattern::parse(text);
        let p = match m.compare {
            Some(Compare::Contains) => p.surrounded(),
            Some(Compare::StartsWith) => p.prefixed(),
            Some(Compare::EndsWith) => p.suffixed(),
            _ => p,
        };
        let variants = if m.windash { p.windash_count()? } else { 1 };
        // see registry_path()
        let places = match self {
            Target::RegistryPath => 1 + p.0.iter().filter(|t| !matches!(t, Tok::Lit(c) if *c != '\\')).count(),
            _ => 1,
        };
        budget.spend(variants.saturating_mul(places).saturating_mul(p.0.len() + TEST_WORK))?;
        let variants = if m.windash { p.windash()? } else { vec![p] };
        variants.iter().map(|p| self.pattern(path, p, m.cased)).collect::<Result<Vec<_>, _>>().map(Cond::any)
    }

    fn pattern(&self, path: &str, p: &Pattern, cased: bool) -> Result<Cond, String> {
        let exact = || p.as_literal().ok_or_else(|| "only the complete value can be translated for this field".to_string());
        match self {
            Target::Path(_) => Ok(p.test(path, cased)),
            Target::Integrity => {
                // Sysmon names the level, the Security log its SID; both are
                // stored by name.
                let text = p.text().to_ascii_lowercase();
                if !text.contains("s-1-16") {
                    return Ok(p.test(path, false));
                }
                let level = match exact()?.to_ascii_lowercase().as_str() {
                    "s-1-16-0" => "untrusted",
                    "s-1-16-4096" => "low",
                    "s-1-16-8192" => "medium",
                    "s-1-16-12288" => "high",
                    "s-1-16-16384" => "system",
                    _ => return Err("this integrity level is not one we store".into()),
                };
                Ok(Cond::test(path, level))
            }
            Target::Initiated => match exact()?.to_ascii_lowercase().as_str() {
                "true" => Ok(Cond::test(path, "outbound")),
                "false" => Ok(Cond::test(path, "inbound")),
                _ => Err("Initiated is true or false".into()),
            },
            Target::Hash(algorithm) => {
                let hash = exact()?;
                if *algorithm == "SHA256" {
                    return Ok(Cond::test(path, hash));
                }
                Ok(Cond::test("fields.Hashes|contains", format!("{algorithm}={hash}")))
            }
            Target::RegistryChange => match exact()?.to_ascii_lowercase().as_str() {
                "setvalue" => Ok(Cond::test(path, "registry_set")),
                "createkey" => Ok(Cond::test(path, "registry_key_create")),
                "deletekey" => Ok(Cond::all(vec![Cond::test(path, "registry_delete"), Cond::Exists("registry.value_name".into(), false)])),
                "deletevalue" => Ok(Cond::all(vec![Cond::test(path, "registry_delete"), Cond::Exists("registry.value_name".into(), true)])),
                _ => Err("this kind of registry change is not recorded".into()),
            },
            Target::RegistryData => registry_data(path, p, cased),
            Target::RegistryPath => registry_path(p, cased),
        }
    }
}

/// Sysmon writes numbers as `DWORD (0x00000001)`, our module as `1 (0x1)`.
fn registry_data(path: &str, p: &Pattern, cased: bool) -> Result<Cond, String> {
    let text = p.text().to_ascii_lowercase();
    if text.contains("binary data") {
        return Err("Sysmon's 'Binary Data' stands for content that our own registry module records".into());
    }
    if !text.contains("dword") && !text.contains("qword") {
        return Ok(p.test(path, cased));
    }
    let hex = |s: &str| s.strip_prefix("0x").and_then(|h| u32::from_str_radix(h, 16).ok()).map(u64::from);
    let number = p.as_literal().and_then(|l| {
        let l = l.to_ascii_lowercase();
        if let Some(n) = l.strip_prefix("dword (").and_then(|r| r.strip_suffix(')')) {
            return hex(n);
        }
        let (high, low) = l.strip_prefix("qword (")?.strip_suffix(')')?.split_once('-')?;
        Some((hex(high)? << 32) | hex(low)?)
    });
    match number {
        Some(n) => Ok(Cond::any(vec![p.test(path, false), Cond::test(path, format!("{n} (0x{n:X})"))])),
        None => Err("numbers of the registry can only be translated as a complete value, such as 'DWORD (0x00000001)'".into()),
    }
}

/// Sigma sees `Key\Value` as one text. The boundary can be at every backslash
/// of the pattern and inside every wildcard, so each of these places gives
/// one alternative; changes of a key itself have no value name.
fn registry_path(p: &Pattern, cased: bool) -> Result<Cond, String> {
    const KEY: &str = "registry.key";
    const NAME: &str = "registry.value_name";
    let p = own_hive_names(p)?;
    let t = &p.0;
    let part = |toks: &[Tok]| Pattern(toks.to_vec());
    let mut alternatives = Vec::new();
    if t.last() == Some(&Tok::Many) {
        // Covers every value name and none.
        alternatives.push(p.test(KEY, cased));
    } else {
        alternatives.push(Cond::all(vec![p.test(KEY, cased), Cond::Exists(NAME.into(), false)]));
    }
    for (i, tok) in t.iter().enumerate() {
        let (key, name) = match tok {
            Tok::Many if i + 1 == t.len() => continue,
            Tok::Many => (part(&t[..=i]), part(&t[i..])),
            Tok::One | Tok::Lit('\\') => (part(&t[..i]), part(&t[i + 1..])),
            Tok::Lit(_) => continue,
        };
        if key.0.is_empty() {
            continue;
        }
        let name = name.test(NAME, cased);
        alternatives.push(if key.is_anything() { name } else { Cond::all(vec![key.test(KEY, cased), name]) });
    }
    Ok(Cond::any(alternatives))
}

/// The hives as the agents name them: `HKLM` and `HKU`.
fn own_hive_names(p: &Pattern) -> Result<Pattern, String> {
    let lead: String = p.0.iter().map_while(|t| if let Tok::Lit(c) = t { Some(c.to_ascii_lowercase()) } else { None }).collect();
    for (long, short) in [(r"\registry\machine", "HKLM"), (r"\registry\user", "HKU"), ("hkey_local_machine", "HKLM"), ("hkey_users", "HKU")]
    {
        if lead.starts_with(long) {
            let mut out = Pattern::literal(short).0;
            out.extend_from_slice(&p.0[long.len()..]);
            return Ok(Pattern(out));
        }
    }
    let text = p.text().to_ascii_lowercase();
    if ["hkcu\\", "hkey_current_user", "hkcr\\", "hkey_classes_root"].iter().any(|h| text.contains(h)) {
        return Err(
            r"the agents name the settings of users HKU\<SID>\... and classes HKLM\Software\Classes; HKCU and HKCR never occur".into()
        );
    }
    Ok(p.clone())
}
