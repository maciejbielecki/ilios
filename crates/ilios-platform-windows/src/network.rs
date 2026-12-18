//! `windows.network` — TCP/UDP endpoint tables with owning PIDs
//! (`GetExtendedTcpTable` / `GetExtendedUdpTable`, IPv4 + IPv6) and
//! connection / listener change detection by diffing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleManifest, NetworkInfo, NetworkMonitor, ProbeEnv,
    ProcessInfo,
};
use serde::Deserialize;
use serde_json::json;
use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::util;

pub(crate) const ID: &str = "windows.network";

/// One socket from the endpoint tables.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Sock {
    pub proto: &'static str,
    pub local: IpAddr,
    pub lport: u16,
    pub remote: Option<IpAddr>,
    pub rport: u16,
    pub state: u32,
    pub pid: u32,
}

pub(crate) fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn port_at(b: &[u8], o: usize) -> Option<u16> {
    // Port is stored in network byte order in the low 16 bits of a DWORD.
    let raw = b.get(o..o + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}

fn v4_at(b: &[u8], o: usize) -> Option<IpAddr> {
    let raw: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(raw)))
}

fn v6_at(b: &[u8], o: usize) -> Option<IpAddr> {
    let raw: [u8; 16] = b.get(o..o + 16)?.try_into().ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(raw)))
}

/// Parse `MIB_TCPTABLE_OWNER_PID` (rows: state, laddr, lport, raddr, rport, pid).
pub(crate) fn parse_tcp4(b: &[u8]) -> Vec<Sock> {
    let n = u32_at(b, 0).unwrap_or(0) as usize;
    (0..n)
        .filter_map(|i| {
            let o = 4 + i * 24;
            Some(Sock {
                proto: "tcp",
                state: u32_at(b, o)?,
                local: v4_at(b, o + 4)?,
                lport: port_at(b, o + 8)?,
                remote: v4_at(b, o + 12),
                rport: port_at(b, o + 16)?,
                pid: u32_at(b, o + 20)?,
            })
        })
        .collect()
}

/// Parse `MIB_TCP6TABLE_OWNER_PID` (laddr[16], lscope, lport, raddr[16], rscope, rport, state, pid).
pub(crate) fn parse_tcp6(b: &[u8]) -> Vec<Sock> {
    let n = u32_at(b, 0).unwrap_or(0) as usize;
    (0..n)
        .filter_map(|i| {
            let o = 4 + i * 56;
            Some(Sock {
                proto: "tcp6",
                local: v6_at(b, o)?,
                lport: port_at(b, o + 20)?,
                remote: v6_at(b, o + 24),
                rport: port_at(b, o + 44)?,
                state: u32_at(b, o + 48)?,
                pid: u32_at(b, o + 52)?,
            })
        })
        .collect()
}

/// Parse `MIB_UDPTABLE_OWNER_PID` (laddr, lport, pid).
pub(crate) fn parse_udp4(b: &[u8]) -> Vec<Sock> {
    let n = u32_at(b, 0).unwrap_or(0) as usize;
    (0..n)
        .filter_map(|i| {
            let o = 4 + i * 12;
            Some(Sock {
                proto: "udp",
                local: v4_at(b, o)?,
                lport: port_at(b, o + 4)?,
                remote: None,
                rport: 0,
                state: 0,
                pid: u32_at(b, o + 8)?,
            })
        })
        .collect()
}

/// Parse `MIB_UDP6TABLE_OWNER_PID` (laddr[16], scope, lport, pid).
pub(crate) fn parse_udp6(b: &[u8]) -> Vec<Sock> {
    let n = u32_at(b, 0).unwrap_or(0) as usize;
    (0..n)
        .filter_map(|i| {
            let o = 4 + i * 28;
            Some(Sock {
                proto: "udp6",
                local: v6_at(b, o)?,
                lport: port_at(b, o + 20)?,
                remote: None,
                rport: 0,
                state: 0,
                pid: u32_at(b, o + 24)?,
            })
        })
        .collect()
}

fn fetch(tcp: bool, af: u16) -> Result<Vec<u8>, String> {
    let mut size = 64 * 1024u32;
    for _ in 0..5 {
        let mut buf = vec![0u32; size as usize / 4 + 1];
        let mut sz = (buf.len() * 4) as u32;
        // SAFETY: buffer (4-aligned) valid for `sz` bytes.
        let rc = unsafe {
            if tcp {
                GetExtendedTcpTable(Some(buf.as_mut_ptr() as _), &mut sz, false, af as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            } else {
                GetExtendedUdpTable(Some(buf.as_mut_ptr() as _), &mut sz, false, af as u32, UDP_TABLE_OWNER_PID, 0)
            }
        };
        match rc {
            0 => {
                // SAFETY: reinterpret the u32 buffer as bytes for parsing.
                let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 4) };
                return Ok(bytes.to_vec());
            }
            122 => size = sz + 4096, // ERROR_INSUFFICIENT_BUFFER: table grew
            c => return Err(util::win32_error_text(c)),
        }
    }
    Err("endpoint table kept growing".into())
}

/// All TCP and UDP endpoints (IPv4 + IPv6).
pub(crate) fn sockets() -> Result<Vec<Sock>, String> {
    let mut v = parse_tcp4(&fetch(true, AF_INET.0)?);
    v.extend(parse_tcp6(&fetch(true, AF_INET6.0)?));
    v.extend(parse_udp4(&fetch(false, AF_INET.0)?));
    v.extend(parse_udp6(&fetch(false, AF_INET6.0)?));
    Ok(v)
}

fn is_loopback(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
    }
}

/// Listener identity.
type LKey = (&'static str, IpAddr, u16, u32);
/// Connection identity (proto, local, lport, remote, rport).
type CKey = (&'static str, IpAddr, u16, IpAddr, u16);

#[derive(Debug, Clone, Default)]
pub(crate) struct NetSnap {
    pub listeners: BTreeSet<LKey>,
    pub conns: BTreeMap<CKey, (u32, u32)>, // → (pid, state)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub interval_ms: u64,
    pub ignore_loopback: bool,
    pub udp_ignore_ephemeral: bool,
    pub max_events_per_process_per_minute: u32,
    pub aggregate_window_secs: u64,
    pub report_existing_listeners: bool,
}

fn default_settings() -> serde_json::Value {
    json!({
        "interval_ms": 2000,
        "ignore_loopback": true,
        "udp_ignore_ephemeral": true,
        "max_events_per_process_per_minute": 120,
        "aggregate_window_secs": 60,
        "report_existing_listeners": false
    })
}

/// Build the comparable snapshot with the noise filters applied.
pub(crate) fn build_snap(socks: &[Sock], s: &Settings) -> NetSnap {
    let mut snap = NetSnap::default();
    for k in socks {
        let udp = k.proto.starts_with("udp");
        if udp || k.state == 2 {
            if s.ignore_loopback && is_loopback(&k.local) {
                continue;
            }
            if udp && s.udp_ignore_ephemeral && k.lport >= 49152 {
                continue;
            }
            snap.listeners.insert((k.proto, k.local, k.lport, k.pid));
        } else if matches!(k.state, 3..=5) {
            let Some(r) = k.remote else { continue };
            if s.ignore_loopback && (is_loopback(&r) || is_loopback(&k.local)) {
                continue;
            }
            snap.conns.insert((k.proto, k.local, k.lport, r, k.rport), (k.pid, k.state));
        }
    }
    snap
}

/// Rate limiting / aggregation state across polls.
#[derive(Default)]
pub(crate) struct Noise {
    minute: Option<Instant>,
    per_pid: HashMap<u32, u32>,
    capped: HashMap<u32, u32>,
    agg: HashMap<(u32, &'static str, IpAddr, u16), (Instant, u32)>,
    emitted: HashSet<CKey>,
}

pub(crate) trait ProcLookup {
    fn lookup(&mut self, pid: u32) -> ProcessInfo;
}

/// Pid → name/exe via Toolhelp (refreshed when an unknown pid shows up).
#[derive(Default)]
pub(crate) struct Procs {
    names: HashMap<u32, String>,
    exes: HashMap<u32, Option<String>>,
}

impl ProcLookup for Procs {
    fn lookup(&mut self, pid: u32) -> ProcessInfo {
        if !self.names.contains_key(&pid)
            && let Ok(list) = crate::process::toolhelp()
        {
            self.names = list.into_iter().map(|e| (e.pid, e.name)).collect();
            self.exes.retain(|p, _| self.names.contains_key(p));
        }
        let exe = self.exes.entry(pid).or_insert_with(|| crate::process::image_path(pid)).clone();
        ProcessInfo { pid: Some(pid), name: self.names.get(&pid).cloned(), exe, ..Default::default() }
    }
}

fn net_event(action: &str, net: NetworkInfo, p: ProcessInfo, msg: String) -> Event {
    util::event(ID, EventCategory::Network, action, "polling", "iphelper").network(net).process(p).message(msg)
}

/// Diff two snapshots and apply the noise controls.
pub(crate) fn diff_events(
    old: &NetSnap,
    new: &NetSnap,
    s: &Settings,
    noise: &mut Noise,
    procs: &mut dyn ProcLookup,
    now: Instant,
) -> Vec<Event> {
    let mut out = Vec::new();
    // per-minute rate window
    if noise.minute.is_none_or(|m| now.duration_since(m) >= Duration::from_secs(60)) {
        for (pid, n) in noise.capped.drain() {
            out.push(
                net_event(
                    "connection_open",
                    NetworkInfo::default(),
                    procs.lookup(pid),
                    format!("{n} connection events of pid {pid} suppressed by the rate cap"),
                )
                .field("aggregated", true)
                .field("suppressed_count", n)
                .tag("rate_limited"),
            );
        }
        noise.per_pid.clear();
        noise.minute = Some(now);
    }
    let window = Duration::from_secs(s.aggregate_window_secs);
    let expired: Vec<_> = noise.agg.iter().filter(|(_, (t, _))| now.duration_since(*t) >= window).map(|(k, v)| (*k, *v)).collect();
    for (k, (_, n)) in expired {
        noise.agg.remove(&k);
        if n > 0 {
            let (pid, proto, ip, port) = k;
            out.push(
                net_event(
                    "connection_open",
                    NetworkInfo {
                        protocol: Some(proto.trim_end_matches('6').into()),
                        dst_ip: Some(ip.to_string()),
                        dst_port: Some(port),
                        ..Default::default()
                    },
                    procs.lookup(pid),
                    format!("{n} further short connections to {ip}:{port} aggregated"),
                )
                .field("aggregated", true)
                .field("repeat_count", n),
            );
        }
    }
    let listen_ports: HashSet<(&str, u16)> = new.listeners.iter().chain(old.listeners.iter()).map(|(p, _, port, _)| (*p, *port)).collect();
    let budget = |pid: u32, noise: &mut Noise| -> bool {
        let c = noise.per_pid.entry(pid).or_insert(0);
        *c += 1;
        if *c > s.max_events_per_process_per_minute {
            *noise.capped.entry(pid).or_insert(0) += 1;
            false
        } else {
            true
        }
    };
    for l in new.listeners.difference(&old.listeners) {
        if budget(l.3, noise) {
            out.push(listener_event("listen_start", l, procs));
        }
    }
    for l in old.listeners.difference(&new.listeners) {
        if budget(l.3, noise) {
            out.push(listener_event("listen_stop", l, procs));
        }
    }
    for (k, (pid, state)) in &new.conns {
        if old.conns.contains_key(k) {
            continue;
        }
        let inbound = listen_ports.contains(&(k.0, k.2));
        let ak = (*pid, k.0, k.3, k.4);
        if !inbound {
            match noise.agg.get_mut(&ak) {
                Some((_, n)) => {
                    *n += 1;
                    continue;
                }
                None => {
                    noise.agg.insert(ak, (now, 0));
                }
            }
        }
        if !budget(*pid, noise) {
            continue;
        }
        noise.emitted.insert(*k);
        out.push(conn_event("connection_open", k, *pid, *state, inbound, procs));
    }
    for (k, (pid, state)) in &old.conns {
        if new.conns.contains_key(k) || !noise.emitted.remove(k) {
            continue;
        }
        let inbound = listen_ports.contains(&(k.0, k.2));
        out.push(conn_event("connection_close", k, *pid, *state, inbound, procs));
    }
    out
}

fn listener_event(action: &str, l: &LKey, procs: &mut dyn ProcLookup) -> Event {
    let p = procs.lookup(l.3);
    let msg = format!(
        "{} {} {}:{} ({})",
        if action == "listen_start" { "Listening on" } else { "Stopped listening on" },
        l.0,
        l.1,
        l.2,
        p.name.clone().unwrap_or_else(|| format!("pid {}", l.3))
    );
    net_event(
        action,
        NetworkInfo {
            direction: Some("listen".into()),
            protocol: Some(l.0.trim_end_matches('6').into()),
            src_ip: Some(l.1.to_string()),
            src_port: Some(l.2),
            state: l.0.starts_with("tcp").then(|| "LISTEN".into()),
            ..Default::default()
        },
        p,
        msg,
    )
}

fn conn_event(action: &str, k: &CKey, pid: u32, state: u32, inbound: bool, procs: &mut dyn ProcLookup) -> Event {
    let p = procs.lookup(pid);
    let (src, sport, dst, dport) = if inbound { (k.3, k.4, k.1, k.2) } else { (k.1, k.2, k.3, k.4) };
    let msg = format!(
        "{} {} {}:{} -> {}:{} ({})",
        if action == "connection_open" { "Connection" } else { "Closed connection" },
        if inbound { "inbound" } else { "outbound" },
        src,
        sport,
        dst,
        dport,
        p.name.clone().unwrap_or_else(|| format!("pid {pid}"))
    );
    net_event(
        action,
        NetworkInfo {
            direction: Some(if inbound { "inbound" } else { "outbound" }.into()),
            protocol: Some("tcp".into()),
            src_ip: Some(src.to_string()),
            src_port: Some(sport),
            dst_ip: Some(dst.to_string()),
            dst_port: Some(dport),
            state: Some(tcp_state(state).into()),
            ..Default::default()
        },
        p,
        msg,
    )
}

const DOCS: &str = r#"# windows.network

Reads the TCP and UDP endpoint tables with owning PIDs
(`GetExtendedTcpTable` / `GetExtendedUdpTable`, IPv4 and IPv6) every
`interval_ms` and emits `connection_open`, `connection_close`,
`listen_start` and `listen_stop` with process attribution (name always,
image path when readable).

Noise controls:
* `ignore_loopback` (default on) drops loopback connections and listeners.
* `udp_ignore_ephemeral` drops UDP sockets bound to ephemeral ports (49152+).
* Repeated short outbound connections from one process to the same
  destination within `aggregate_window_secs` are emitted once, then summarised
  (`fields.aggregated = true`, `fields.repeat_count`).
* At most `max_events_per_process_per_minute` events per process; the rest is
  summarised (`fields.suppressed_count`, tag `rate_limited`).

The tables are read every `interval_ms` whether or not the agent is
elevated; elevation only adds image paths of other users' processes.

**Limitation:** polling misses connections that open and close between two
polls. To record every connection, use one of these event sources through
`windows.eventlog`:
* Security 5156 (Windows Filtering Platform): needs the *Audit Filtering
  Platform Connection* policy and an agent that may read the Security log
  (Administrator / LocalSystem); very high volume.
* Sysmon event 3: only if Sysmon is installed and configured to log network
  connections.

Kernel ETW tracing (`windows.etw`) is not implemented in this version.
"#;

/// Capability detail for `network.connections`. The polling interval is the
/// configured `interval_ms` whatever the privilege level.
pub(crate) fn poll_detail(interval_ms: u64) -> String {
    format!(
        "polling every {interval_ms} ms (with or without elevation): connections shorter than the interval are missed; \
         to record every connection use Security 5156 via windows.eventlog (needs the Filtering Platform Connection audit policy and an Administrator/LocalSystem agent) \
         or Sysmon event 3 via windows.eventlog if Sysmon is installed; kernel ETW tracing is not implemented in this version"
    )
}

/// Endpoint-table polling monitor.
#[derive(Debug, Default)]
pub struct NetworkCollector;

#[async_trait]
impl Collector for NetworkCollector {
    fn manifest(&self) -> ModuleManifest {
        util::manifest(util::ManifestSpec {
            id: ID,
            name: "Windows network connections",
            description: "TCP/UDP endpoint tables with owning processes; connection and listener change detection with noise controls.",
            schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "interval_ms": { "type": "integer", "minimum": 250, "maximum": 600000 },
                    "ignore_loopback": { "type": "boolean" },
                    "udp_ignore_ephemeral": { "type": "boolean" },
                    "max_events_per_process_per_minute": { "type": "integer", "minimum": 1, "maximum": 100000 },
                    "aggregate_window_secs": { "type": "integer", "minimum": 0, "maximum": 3600 },
                    "report_existing_listeners": { "type": "boolean", "description": "Emit listen_start for listeners found at start-up." }
                }
            }),
            defaults: default_settings(),
            enabled_by_default: true,
            capabilities: &["network.connections", "network.listeners", "network.process_attribution"],
            permissions: &["iphlpapi:read (image paths of other users' processes need Administrator)"],
            docs: DOCS,
        })
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let s: Settings = match util::parse_settings(&default_settings(), &env.settings) {
            Ok(s) => s,
            Err(e) => return vec![Capability::unavailable("network.connections", e.to_string())],
        };
        match tokio::task::spawn_blocking(sockets).await {
            Ok(Ok(socks)) => {
                let pids: HashSet<u32> = socks.iter().map(|s| s.pid).filter(|p| *p > 4).collect();
                let readable = pids.iter().filter(|p| crate::process::image_path(**p).is_some()).count();
                vec![
                    Capability::limited("network.connections", "polling", poll_detail(s.interval_ms)),
                    Capability::supported("network.listeners", "iphelper"),
                    if readable == pids.len() {
                        Capability::supported("network.process_attribution", "iphelper")
                    } else {
                        Capability::limited(
                            "network.process_attribution",
                            "iphelper",
                            format!(
                                "pid and process name always; image path readable for {readable} of {} owning processes (others need elevation)",
                                pids.len()
                            ),
                        )
                    },
                ]
            }
            Ok(Err(e)) => vec![Capability::unavailable("network.connections", e)],
            Err(e) => vec![Capability::unavailable("network.connections", e.to_string())],
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let s: Settings = util::parse_settings(&default_settings(), &ctx.settings)?;
        let interval = Duration::from_millis(s.interval_ms.max(250));
        // State moves into the blocking task and back each poll (process
        // lookups are blocking Win32 calls).
        let mut state = Some((None::<NetSnap>, Noise::default(), Procs::default()));
        ctx.health.healthy();
        loop {
            let (mut prev, mut noise, mut procs) = state.take().unwrap_or_default();
            let s2 = s.clone();
            let (res, st) = tokio::task::spawn_blocking(move || {
                let res = sockets().map(|socks| {
                    let snap = build_snap(&socks, &s2);
                    let old = match prev.take() {
                        Some(o) => o,
                        None if s2.report_existing_listeners => NetSnap { listeners: BTreeSet::new(), conns: snap.conns.clone() },
                        None => snap.clone(),
                    };
                    let evs = diff_events(&old, &snap, &s2, &mut noise, &mut procs, Instant::now());
                    prev = Some(snap);
                    evs
                });
                (res, (prev, noise, procs))
            })
            .await
            .map_err(CollectorError::other)?;
            state = Some(st);
            match res {
                Ok(evs) => {
                    for ev in evs {
                        ctx.sink.emit(ev).await?;
                    }
                }
                Err(e) => ctx.health.error(format!("endpoint table read failed: {e}")),
            }
            if util::sleep_or_cancel(&ctx.cancel, interval).await {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl NetworkMonitor for NetworkCollector {
    async fn connections(&self) -> Result<Vec<NetworkInfo>, CollectorError> {
        let socks = tokio::task::spawn_blocking(sockets).await.map_err(CollectorError::other)?.map_err(CollectorError::Other)?;
        Ok(socks
            .into_iter()
            .map(|k| {
                let udp = k.proto.starts_with("udp");
                NetworkInfo {
                    direction: (udp || k.state == 2).then(|| "listen".to_string()),
                    protocol: Some(k.proto.trim_end_matches('6').to_string()),
                    src_ip: Some(k.local.to_string()),
                    src_port: Some(k.lport),
                    dst_ip: k.remote.filter(|r| !r.is_unspecified()).map(|r| r.to_string()),
                    dst_port: Some(k.rport).filter(|p| *p != 0),
                    state: (!udp).then(|| tcp_state(k.state).to_string()),
                    ..Default::default()
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl ProcLookup for Fake {
        fn lookup(&mut self, pid: u32) -> ProcessInfo {
            ProcessInfo { pid: Some(pid), name: Some(format!("p{pid}.exe")), ..Default::default() }
        }
    }

    fn settings() -> Settings {
        serde_json::from_value(default_settings()).unwrap()
    }

    #[test]
    fn poll_detail_names_real_alternatives_only() {
        let d = poll_detail(1500);
        assert!(d.starts_with("polling every 1500 ms (with or without elevation)"), "{d}");
        assert!(d.contains("Security 5156 via windows.eventlog") && d.contains("Sysmon event 3"), "{d}");
        assert!(d.contains("kernel ETW tracing is not implemented"), "{d}");
        assert!(!d.contains("use windows.etw"), "{d}");
        assert!(!DOCS.contains("use `windows.etw`") && DOCS.contains("is not implemented in this version"));
    }

    #[test]
    fn parses_tables() {
        // one TCP4 row: ESTABLISHED 10.0.0.5:50000 -> 93.184.216.34:443 pid 1234
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(5u32.to_le_bytes());
        b.extend([10, 0, 0, 5]);
        b.extend([0xC3, 0x50, 0, 0]); // 50000 BE
        b.extend([93, 184, 216, 34]);
        b.extend([0x01, 0xBB, 0, 0]); // 443 BE
        b.extend(1234u32.to_le_bytes());
        let v = parse_tcp4(&b);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].lport, v[0].rport, v[0].pid, v[0].state), (50000, 443, 1234, 5));
        assert_eq!(v[0].remote.unwrap().to_string(), "93.184.216.34");
        // truncated table is not trusted beyond its bytes
        assert!(parse_tcp4(&b[..20]).is_empty());
        let mut u = 1u32.to_le_bytes().to_vec();
        u.extend([0u8; 16]);
        u.extend(0u32.to_le_bytes());
        u.extend([0x00, 0x35, 0, 0]);
        u.extend(8u32.to_le_bytes());
        let v = parse_udp6(&u);
        assert_eq!((v[0].lport, v[0].pid, v[0].proto), (53, 8, "udp6"));
    }

    fn sock(state: u32, l: &str, lp: u16, r: &str, rp: u16, pid: u32) -> Sock {
        Sock { proto: "tcp", local: l.parse().unwrap(), lport: lp, remote: Some(r.parse().unwrap()), rport: rp, state, pid }
    }

    #[test]
    fn diff_listen_open_close_and_noise() {
        let s = settings();
        let mut noise = Noise::default();
        let t0 = Instant::now();
        let a = build_snap(&[sock(2, "0.0.0.0", 8080, "0.0.0.0", 0, 10)], &s);
        let b = build_snap(
            &[
                sock(2, "0.0.0.0", 8080, "0.0.0.0", 0, 10),
                sock(2, "0.0.0.0", 4444, "0.0.0.0", 0, 11),
                sock(5, "10.0.0.5", 8080, "203.0.113.9", 51000, 10),
                sock(5, "10.0.0.5", 50001, "198.51.100.1", 443, 12),
                sock(5, "127.0.0.1", 50002, "127.0.0.1", 9000, 12),
            ],
            &s,
        );
        let evs = diff_events(&a, &b, &s, &mut noise, &mut Fake, t0);
        let acts: Vec<&str> = evs.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(acts.iter().filter(|a| **a == "connection_open").count(), 2, "{acts:?}");
        assert!(acts.contains(&"listen_start"));
        let inbound = evs.iter().find(|e| e.network.as_ref().unwrap().direction.as_deref() == Some("inbound")).unwrap();
        assert_eq!(inbound.network.as_ref().unwrap().src_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(inbound.process.as_ref().unwrap().name.as_deref(), Some("p10.exe"));
        // close of an emitted connection
        let evs = diff_events(&b, &a, &s, &mut noise, &mut Fake, t0 + Duration::from_secs(1));
        assert_eq!(evs.iter().filter(|e| e.action == "connection_close").count(), 2);
        assert!(evs.iter().any(|e| e.action == "listen_stop"));
        // repeated short outbound connection to the same destination is aggregated
        let c1 = build_snap(&[sock(5, "10.0.0.5", 50010, "198.51.100.1", 443, 12)], &s);
        let evs = diff_events(&a, &c1, &s, &mut noise, &mut Fake, t0 + Duration::from_secs(2));
        assert!(evs.iter().all(|e| e.action != "connection_open"), "aggregated within window");
        let evs = diff_events(&c1, &a, &s, &mut noise, &mut Fake, t0 + Duration::from_secs(70));
        assert!(evs.iter().any(|e| e.fields.get("repeat_count") == Some(&json!(1))));
    }

    #[test]
    fn rate_cap() {
        let mut s = settings();
        s.max_events_per_process_per_minute = 2;
        let mut noise = Noise::default();
        let t0 = Instant::now();
        let empty = NetSnap::default();
        let socks: Vec<Sock> = (0..5).map(|i| sock(2, "0.0.0.0", 9000 + i, "0.0.0.0", 0, 77)).collect();
        let snap = build_snap(&socks, &s);
        assert_eq!(diff_events(&empty, &snap, &s, &mut noise, &mut Fake, t0).len(), 2);
        let evs = diff_events(&snap, &snap, &s, &mut noise, &mut Fake, t0 + Duration::from_secs(61));
        assert_eq!(evs[0].fields["suppressed_count"], 3);
    }

    #[test]
    fn live_tables_contain_our_listener() {
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let socks = sockets().unwrap();
        assert!(socks.iter().any(|s| s.state == 2 && s.lport == port && s.pid == std::process::id()));
    }
}
