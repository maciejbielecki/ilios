//! Turns a syslog message of a device into an event.
//!
//! Logins and firewall decisions of common formats become the normalized
//! events that agents send, so that the existing rules apply to them; every
//! other message is a `log_record`. Names in a message come from whoever
//! talked to the device: an address counts only when it is one, and is looked
//! for behind the last separator, because a user name can contain anything.

use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use ilios_core::{AuthInfo, Event, EventCategory, EventSource, NetworkInfo, Outcome, Severity};
use serde_json::{Map, Value, json};

use super::parse::Message;

pub const MODULE: &str = "device.syslog";
/// On every event of a device.
pub const TAG: &str = "device";
/// Clocks of devices are often wrong. A time that is further away than this
/// is replaced by the time of arrival (the original stays in `fields.syslog`).
const MAX_AGE_HOURS: i64 = 24;
const MAX_FUTURE_MINUTES: i64 = 5;

/// How a message arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Tls => "tls",
        }
    }
}

/// The same scale as the Linux agent uses.
fn severity(m: &Message) -> Severity {
    match m.severity() {
        Some(0) => Severity::Critical,
        Some(1 | 2) => Severity::High,
        Some(3) => Severity::Medium,
        Some(4) => Severity::Low,
        _ => Severity::Info,
    }
}

/// What the agents remove from messages in any case.
pub fn redact(text: &str) -> String {
    ilios_core::redact::text(text).into_owned()
}

fn redact_named(name: &str, value: &str) -> String {
    if ilios_core::redact::is_secret_name(name, true) { ilios_core::redact::REDACTED.into() } else { redact(value) }
}

/// The event for `m`, which `sender` sent at `received`.
pub fn build(m: &Message, sender: IpAddr, transport: Transport, received: DateTime<Utc>) -> Event {
    let usable =
        |t: &DateTime<Utc>| *t > received - Duration::hours(MAX_AGE_HOURS) && *t < received + Duration::minutes(MAX_FUTURE_MINUTES);
    let mut ev = Event::new(MODULE, EventCategory::Log, "log_record").severity(severity(m));
    ev.ts = m.time.filter(usable).unwrap_or(received);
    ev.observed_at = received;
    ev.host = sender.to_string();
    ev.tags.push(TAG.into());
    // what a known format says wins over the priority of the message
    let _ = login(m, &mut ev) || filterlog(m, &mut ev) || netfilter(m, &mut ev);
    ev.message = redact(&m.text);
    ev.source = Some(EventSource { kind: "syslog".into(), provider: (!m.app.is_empty()).then(|| m.app.clone()), ..EventSource::default() });

    let mut f = Map::new();
    f.insert("sender".into(), json!(sender.to_string()));
    f.insert("transport".into(), json!(transport.as_str()));
    if let (Some(facility), Some(severity)) = (m.facility(), m.severity()) {
        f.insert("facility".into(), json!(facility));
        f.insert("severity".into(), json!(severity));
    }
    for (k, v) in [("hostname", &m.hostname), ("app", &m.app), ("procid", &m.procid), ("msgid", &m.msgid), ("time", &m.time_text)] {
        if !v.is_empty() {
            f.insert(k.into(), json!(v));
        }
    }
    if !m.data.is_empty() {
        f.insert("data".into(), m.data.iter().map(|(k, v)| (k.clone(), json!(redact_named(k, v)))).collect::<Map<_, _>>().into());
    }
    if m.truncated {
        f.insert("truncated".into(), json!(true));
    }
    ev.fields.insert("syslog".into(), Value::Object(f));
    ev
}

fn address(s: &str) -> Option<String> {
    s.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn firewall(ev: &mut Event, action: &str, network: NetworkInfo) {
    let blocked = action == "firewall_block";
    ev.category = EventCategory::Network;
    ev.action = action.into();
    ev.outcome = if blocked { Outcome::Failure } else { Outcome::Success };
    ev.severity = if blocked { Severity::Low } else { Severity::Info };
    ev.network = Some(network);
}

/// Lines of the Linux packet filter, which many routers are built on:
/// `DROP IN=eth0 OUT= SRC=... DST=... PROTO=TCP SPT=... DPT=...`.
///
/// Programs write what strangers send them, which can look like such a line.
/// So it has to come from the kernel or from a device that names no program,
/// and `OUT=` has to follow, after a prefix of a length the kernel allows
/// (127 characters) with the time in front of it.
fn netfilter(m: &Message, ev: &mut Event) -> bool {
    const PREFIX: usize = 160;
    let text = m.text.as_str();
    let kernel = matches!(m.app.to_ascii_lowercase().as_str(), "" | "kernel" | "kern" | "ulogd" | "firewall");
    // a device without the name of a program: `DROP_WAN: IN=…` has the prefix in its place
    let named = !kernel && m.facility() == Some(0) && text.starts_with("IN=");
    if !kernel && !named {
        return false;
    }
    let Some(start) = text.find("IN=").filter(|i| *i == 0 || !text.as_bytes()[i - 1].is_ascii_alphanumeric()) else { return false };
    if start > PREFIX || !text[start..].split_whitespace().nth(1).is_some_and(|w| w.starts_with("OUT=")) {
        return false;
    }
    let get = |k: &str| {
        text[start..].split_whitespace().find_map(|p| p.split_once('=').filter(|(n, v)| *n == k && !v.is_empty()).map(|(_, v)| v))
    };
    let (Some(src), Some(dst)) = (get("SRC").and_then(address), get("DST").and_then(address)) else { return false };
    let prefix = if named { m.app.as_str() } else { text[..start].trim() };
    let upper = prefix.to_ascii_uppercase();
    let says = |words: &[&str]| words.iter().any(|w| upper.contains(w));
    let action = if says(&["BLOCK", "DROP", "REJECT", "DENY"]) {
        "firewall_block"
    } else if says(&["ALLOW", "ACCEPT"]) {
        "firewall_allow"
    } else {
        "firewall_log"
    };
    let (input, output) = (get("IN"), get("OUT"));
    let direction = match (input, output) {
        (Some(_), None) => Some("inbound"),
        (None, Some(_)) => Some("outbound"),
        (Some(_), Some(_)) => Some("forward"),
        _ => None,
    };
    if !prefix.is_empty() {
        ev.fields.insert("log_prefix".into(), json!(prefix.chars().take(128).collect::<String>()));
    }
    let network = NetworkInfo {
        direction: direction.map(str::to_string),
        protocol: get("PROTO").map(str::to_ascii_lowercase),
        src_ip: Some(src),
        src_port: get("SPT").and_then(|p| p.parse().ok()),
        dst_ip: Some(dst),
        dst_port: get("DPT").and_then(|p| p.parse().ok()),
        interface: input.or(output).map(str::to_string),
        ..Default::default()
    };
    firewall(ev, action, network);
    true
}

/// `filterlog` of pfSense and OPNsense: comma-separated values whose place
/// depends on the IP version.
fn filterlog(m: &Message, ev: &mut Event) -> bool {
    if m.app != "filterlog" {
        return false;
    }
    let v: Vec<&str> = m.text.split(',').collect();
    let get = |i: usize| v.get(i).copied().filter(|s| !s.is_empty());
    let (protocol, source) = match get(8) {
        Some("4") => (16, 18),
        Some("6") => (12, 15),
        _ => return false,
    };
    let (Some(src), Some(dst)) = (get(source).and_then(address), get(source + 1).and_then(address)) else { return false };
    let action = match get(6) {
        Some("block" | "reject") => "firewall_block",
        Some("pass") => "firewall_allow",
        _ => "firewall_log",
    };
    let protocol = get(protocol).map(str::to_ascii_lowercase);
    let has_ports = matches!(protocol.as_deref(), Some("tcp" | "udp"));
    let port = |i: usize| get(i).filter(|_| has_ports).and_then(|p| p.parse().ok());
    let network = NetworkInfo {
        direction: get(7).and_then(|d| match d {
            "in" => Some("inbound".to_string()),
            "out" => Some("outbound".to_string()),
            _ => None,
        }),
        protocol,
        src_ip: Some(src),
        src_port: port(source + 2),
        dst_ip: Some(dst),
        dst_port: port(source + 3),
        interface: get(4).map(str::to_string),
        ..Default::default()
    };
    firewall(ev, action, network);
    true
}

struct Login<'a> {
    ok: bool,
    user: &'a str,
    from: &'a str,
    port: Option<&'a str>,
    service: &'a str,
}

fn login(m: &Message, ev: &mut Event) -> bool {
    let text = m.text.as_str();
    let found = match m.app.as_str() {
        "sshd" | "sshd-session" | "sshd-auth" => openssh(text),
        "dropbear" => dropbear(text),
        _ => mikrotik(text).or_else(|| synology(text)),
    };
    let Some(l) = found else { return false };
    let Some(ip) = address(l.from) else { return false };
    ev.category = EventCategory::Authentication;
    ev.action = if l.ok { "login_success" } else { "login_failed" }.into();
    ev.outcome = if l.ok { Outcome::Success } else { Outcome::Failure };
    ev.severity = if l.ok { Severity::Info } else { Severity::Low };
    ev.auth = Some(AuthInfo {
        user: Some(l.user.chars().take(256).collect::<String>()).filter(|u| !u.is_empty()),
        service: Some(l.service.chars().take(64).collect()),
        src_ip: Some(ip),
        src_port: l.port.and_then(|p| p.parse().ok()),
        ..Default::default()
    });
    true
}

/// `Failed password for invalid user x from 192.0.2.1 port 4711 ssh2`
fn openssh(s: &str) -> Option<Login<'_>> {
    let (ok, rest) = match s.strip_prefix("Accepted ") {
        Some(r) => (true, r),
        None => (false, s.strip_prefix("Failed ")?),
    };
    let (_method, rest) = rest.split_once(" for ")?;
    let (user, rest) = rest.rsplit_once(" from ")?;
    let user = if ok { user } else { user.strip_prefix("invalid user ").unwrap_or(user) };
    let mut words = rest.split_whitespace();
    let from = words.next()?;
    let port = words.next().filter(|w| *w == "port").and_then(|_| words.next());
    Some(Login { ok, user, from, port, service: "sshd" })
}

/// `Bad password attempt for 'root' from 192.0.2.1:4711`,
/// `Login attempt for nonexistent user from 192.0.2.1:4711`,
/// `Password auth succeeded for 'root' from 192.0.2.1:4711`
fn dropbear(s: &str) -> Option<Login<'_>> {
    let (head, peer) = s.rsplit_once(" from ")?;
    let (from, port) = peer.split_whitespace().next()?.rsplit_once(':')?;
    let ok = head.starts_with("Password auth succeeded for ") || head.starts_with("Pubkey auth succeeded for ");
    if !ok && !head.starts_with("Bad password attempt for ") && !head.starts_with("Login attempt for nonexistent user") {
        return None;
    }
    let user = head.split_once('\'').and_then(|(_, r)| r.rsplit_once('\'')).map_or("", |(u, _)| u);
    Some(Login { ok, user, from: from.trim_matches(['[', ']']), port: Some(port), service: "dropbear" })
}

/// `login failure for user admin from 192.0.2.1 via ssh`,
/// `user admin logged in from 192.0.2.1 via winbox`; the topics
/// (`system,error,critical`) may stand in front.
fn mikrotik(s: &str) -> Option<Login<'_>> {
    let s = match s.split_once(' ') {
        Some((topics, rest)) if topics.contains(',') => rest,
        _ => s,
    };
    let (head, service) = s.rsplit_once(" via ")?;
    let (head, from) = head.rsplit_once(" from ")?;
    let (ok, user) = match head.strip_prefix("login failure for user ") {
        Some(u) => (false, u),
        None => (true, head.strip_prefix("user ")?.strip_suffix(" logged in")?),
    };
    Some(Login { ok, user, from, port: None, service })
}

/// `User [admin] from [192.0.2.1] failed to log in via [DSM] due to ...`,
/// `User [admin] from [192.0.2.1] logged in successfully via [DSM].`
fn synology(s: &str) -> Option<Login<'_>> {
    // DSM puts the kind of log in front, which can also be in the text: `Connection: User [`
    let s = s.split_once(": ").filter(|(k, _)| k.len() <= 32 && k.chars().all(|c| c.is_ascii_alphabetic())).map_or(s, |(_, r)| r);
    let rest = s.strip_prefix("User [")?;
    let (user, rest) = rest.rsplit_once("] from [")?;
    let (from, rest) = rest.split_once("] ")?;
    let (ok, rest) = match rest.strip_prefix("failed to log in via [") {
        Some(r) => (false, r),
        None => (true, rest.strip_prefix("logged in successfully via [")?),
    };
    let (service, _) = rest.split_once(']')?;
    Some(Login { ok, user, from, port: None, service })
}

#[cfg(test)]
mod tests {
    use super::super::parse::parse;
    use super::*;

    fn ev(raw: &str) -> Event {
        build(&parse(raw.as_bytes(), false).unwrap(), "192.0.2.1".parse().unwrap(), Transport::Udp, Utc::now())
    }

    #[test]
    fn logins() {
        let table = [
            ("<38>Dec 22 10:00:00 nas sshd[811]: Failed password for root from 203.0.113.9 port 50122 ssh2", false, "root", "sshd"),
            ("<38>Dec 22 10:00:00 nas sshd[811]: Failed none for invalid user x y from 203.0.113.9 port 1 ssh2", false, "x y", "sshd"),
            (
                "<38>Dec 22 10:00:00 nas sshd[811]: Accepted publickey for bob from 203.0.113.9 port 1 ssh2: ED25519 SHA256:x",
                true,
                "bob",
                "sshd",
            ),
            ("<36>dropbear[77]: Bad password attempt for 'admin' from 203.0.113.9:41022", false, "admin", "dropbear"),
            ("<36>dropbear[77]: Login attempt for nonexistent user from 203.0.113.9:41022", false, "", "dropbear"),
            ("<37>dropbear[77]: Password auth succeeded for 'root' from 203.0.113.9:41022", true, "root", "dropbear"),
            ("<14>system,error,critical login failure for user admin from 203.0.113.9 via ssh", false, "admin", "ssh"),
            ("<14>Dec 22 10:00:00 MikroTik user admin logged in from 203.0.113.9 via winbox", true, "admin", "winbox"),
            (
                "<12>Dec 22 10:00:00 ds WebStation: User [eve] from [203.0.113.9] failed to log in via [DSM] due to authorization failure.",
                false,
                "eve",
                "DSM",
            ),
            (
                "<14>1 2026-12-22T10:00:00Z ds System - - - Connection: User [eve] from [203.0.113.9] logged in successfully via [DSM].",
                true,
                "eve",
                "DSM",
            ),
            (
                "<14>1 2026-12-22T10:00:00Z ds Connection - - - User [eve] from [203.0.113.9] logged in successfully via [DSM].",
                true,
                "eve",
                "DSM",
            ),
        ];
        for (raw, ok, user, service) in table {
            let e = ev(raw);
            let a = e.auth.clone().unwrap_or_else(|| panic!("no login: {raw}"));
            assert_eq!(e.action, if ok { "login_success" } else { "login_failed" }, "{raw}");
            assert_eq!((a.user.unwrap_or_default().as_str(), a.service.as_deref()), (user, Some(service)), "{raw}");
            assert_eq!(a.src_ip.as_deref(), Some("203.0.113.9"), "{raw}");
        }
    }

    /// The name of the user is chosen by the one who logs in.
    #[test]
    fn a_user_name_cannot_forge_the_address() {
        for raw in [
            "<38>sshd[1]: Failed password for invalid user a from 198.51.100.1 port 2 ssh2 from 203.0.113.9 port 1 ssh2",
            "<36>dropbear[7]: Bad password attempt for 'a' from 198.51.100.1:2' from 203.0.113.9:1",
            "<14>login failure for user a from 198.51.100.1 via ssh from 203.0.113.9 via ssh",
        ] {
            let a = ev(raw).auth.unwrap();
            assert_eq!(a.src_ip.as_deref(), Some("203.0.113.9"), "{raw}");
            assert!(a.user.unwrap().contains("198.51.100.1"), "{raw}");
        }
        assert_eq!(ev("<14>login failure for user a from somewhere via ssh").action, "log_record");
    }

    /// A program that writes down what it was sent is no firewall and no login.
    #[test]
    fn text_from_strangers_is_no_event_of_the_device() {
        for raw in [
            "<14>nginx: GET /?x=User [admin] from [198.51.100.1] logged in successfully via [DSM]",
            "<14>nginx: IN=eth0 OUT= SRC=198.51.100.1 DST=192.0.2.1 PROTO=TCP DPT=22",
            "<4>kernel: IN=eth0 SRC=198.51.100.1 DST=192.0.2.1",
            "<14>GET /IN=eth0?SRC=198.51.100.1 DST=192.0.2.1",
            "<14>DROP_WAN: IN=eth0 OUT= SRC=198.51.100.1 DST=192.0.2.1 PROTO=TCP DPT=22",
        ] {
            assert_eq!(ev(raw).action, "log_record", "{raw}");
        }
        // nor does a user name hide the login it belongs to
        let e = ev("<38>sshd[1]: Failed password for invalid user IN= OUT= SRC=198.51.100.1 DST=192.0.2.1 from 203.0.113.9 port 1 ssh2");
        assert_eq!((e.action.as_str(), e.auth.unwrap().src_ip.as_deref()), ("login_failed", Some("203.0.113.9")));
    }

    #[test]
    fn firewall_lines() {
        let e = ev("<4>Dec 22 10:00:00 gw kernel: [123.4] DROP_WAN IN=ppp0 OUT= MAC= SRC=203.0.113.9 DST=192.0.2.1 LEN=40 TTL=240 \
                    PROTO=TCP SPT=50100 DPT=23 SYN");
        let n = e.network.unwrap();
        assert_eq!((e.action.as_str(), e.severity), ("firewall_block", Severity::Low));
        assert_eq!((n.src_ip.as_deref(), n.dst_port, n.direction.as_deref()), (Some("203.0.113.9"), Some(23), Some("inbound")));

        let e =
            ev("<134>Dec 22 10:00:00 filterlog[31]: 5,,,1000000103,em0,match,block,in,4,0x0,,240,1,0,DF,6,tcp,40,203.0.113.9,192.0.2.1,\
                    50100,23,0,S,1,,1024,,");
        let n = e.network.unwrap();
        assert_eq!((e.action.as_str(), n.protocol.as_deref(), n.interface.as_deref()), ("firewall_block", Some("tcp"), Some("em0")));
        assert_eq!((n.dst_ip.as_deref(), n.src_port, n.dst_port), (Some("192.0.2.1"), Some(50100), Some(23)));

        let e = ev("<134>filterlog[31]: 9,,,1,igb1,match,pass,out,6,0x00,0x0,64,udp,17,60,2001:db8::5,2001:db8::1,5353,53,60");
        let n = e.network.unwrap();
        assert_eq!((e.action.as_str(), n.direction.as_deref()), ("firewall_allow", Some("outbound")));
        assert_eq!((n.src_ip.as_deref(), n.dst_port), (Some("2001:db8::5"), Some(53)));

        // without the name of a program, and with a long prefix
        for raw in [
            "<4>Dec 22 10:00:00 gw DROP_WAN: IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1 PROTO=UDP",
            r#"<4>Dec 22 10:00:00 gw kernel: [WAN_LOCAL-D-2147483647] DESCR="a rule with a long name that says Block All Traffic" IN=eth8 OUT= SRC=203.0.113.9 DST=192.0.2.1"#,
        ] {
            assert_eq!(ev(raw).action, "firewall_block", "{raw}");
        }
        for raw in ["<4>x: ORIGIN=1 SRC=a DST=b", "<4>IN=eth0 SRC=1.2.3 DST=4", "<4>filterlog: 1,2,3", "<4>filterlog: ,,,,,,,,4"] {
            assert_eq!(ev(raw).action, "log_record", "{raw}");
        }
    }

    #[test]
    fn other_messages_and_times() {
        let e = ev(
            "<131>1 2001-01-01T00:00:00Z ap7 app 9 id [m k=\"token=abcdef\" password=\"abcdef\"] login page used password=hunter2 today",
        );
        assert_eq!((e.category, e.action.as_str(), e.severity), (EventCategory::Log, "log_record", Severity::Medium));
        assert_eq!(e.message, "login page used [REDACTED] today");
        assert!((Utc::now() - e.ts).num_seconds().abs() < 60, "a clock that is years off is not believed");
        let f = &e.fields["syslog"];
        assert_eq!(
            (f["time"].as_str(), f["hostname"].as_str(), f["sender"].as_str()),
            (Some("2001-01-01T00:00:00Z"), Some("ap7"), Some("192.0.2.1"))
        );
        assert_eq!((f["facility"].clone(), f["severity"].clone(), f["data"]["m.k"].clone()), (json!(16), json!(3), json!("[REDACTED]")));
        assert_eq!(f["data"]["m.password"], "[REDACTED]");
        assert_eq!(e.tags, [TAG]);

        let t = Utc::now() - Duration::minutes(30);
        assert_eq!(ev(&format!("<14>1 {} h a - - - x", t.to_rfc3339())).ts.timestamp(), t.timestamp());
    }
}
