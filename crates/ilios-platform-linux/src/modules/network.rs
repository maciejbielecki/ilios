//! `linux.network` — sockets from `/proc/net/{tcp,tcp6,udp,udp6}` with
//! process attribution, diffed into connection/listener events; DNS queries
//! from `resolvectl monitor` when systemd-resolved is in use.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, EventSource, ModuleManifest, NetworkInfo,
    NetworkMonitor, Outcome, ProbeEnv, ProcessInfo, Severity,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::netlink::network_namespace;
use crate::procfs::{parse_cmdline, socket_inodes};
use crate::util::{Backoff, manifest, parse_settings, read_trim, sleep_or_cancel, user_name, which};

pub const ID: &str = "linux.network";

// ---------------------------------------------------------------------------
// /proc/net parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sock {
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

pub const TCP_ESTABLISHED: u8 = 0x01;
pub const TCP_SYN_SENT: u8 = 0x02;
pub const TCP_SYN_RECV: u8 = 0x03;
pub const TCP_CLOSE: u8 = 0x07;
pub const TCP_LISTEN: u8 = 0x0A;

pub fn tcp_state_name(s: u8) -> &'static str {
    match s {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        0x0C => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

/// Decode `0100007F:1F90` / 32-hex-digit IPv6 addresses (host byte order words).
pub fn parse_addr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(u32::from_str_radix(ip, 16).ok()?.to_ne_bytes())),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&u32::from_str_radix(&ip[i * 8..i * 8 + 8], 16).ok()?.to_ne_bytes());
            }
            let v6 = Ipv6Addr::from(b);
            match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            }
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Parse a `/proc/net/{tcp,udp}{,6}` table.
pub fn parse_table(text: &str, proto: Proto) -> Vec<Sock> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 {
                return None;
            }
            Some(Sock {
                proto,
                local: parse_addr(f[1])?,
                remote: parse_addr(f[2])?,
                state: u8::from_str_radix(f[3], 16).ok()?,
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
            })
        })
        .collect()
}

pub fn read_sockets() -> Vec<Sock> {
    let mut v = Vec::new();
    for (f, p) in [("tcp", Proto::Tcp), ("tcp6", Proto::Tcp), ("udp", Proto::Udp), ("udp6", Proto::Udp)] {
        if let Ok(t) = std::fs::read_to_string(format!("/proc/net/{f}")) {
            v.extend(parse_table(&t, p));
        }
    }
    v
}

fn ephemeral_low() -> u16 {
    read_trim("/proc/sys/net/ipv4/ip_local_port_range")
        .and_then(|s| s.split_whitespace().next().and_then(|p| p.parse().ok()))
        .unwrap_or(32768)
}

// ---------------------------------------------------------------------------
// Diffing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Owner {
    pid: Option<u32>,
    name: Option<String>,
    exe: Option<String>,
    cmdline: Option<String>,
    user: Option<String>,
}

fn owner_of(inode: u64, uid: u32, inodes: &HashMap<u64, u32>) -> Owner {
    let pid = inodes.get(&inode).copied();
    let rd = |f: &str| pid.and_then(|p| std::fs::read(format!("/proc/{p}/{f}")).ok());
    Owner {
        pid,
        name: rd("comm").map(|c| String::from_utf8_lossy(&c).trim().to_string()),
        exe: pid.and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok()).map(|p| p.display().to_string()),
        cmdline: rd("cmdline").and_then(|c| parse_cmdline(&c)),
        user: user_name(uid).or_else(|| Some(uid.to_string())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ConnKey {
    proto: &'static str,
    local: SocketAddr,
    remote: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ListenKey {
    proto: &'static str,
    local: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub interval_secs: u64,
    pub ignore_loopback: bool,
    pub emit_close: bool,
    /// Report bound, unconnected UDP sockets on non-ephemeral ports as listeners.
    pub udp_listeners: bool,
    /// Merge identical new connections (same process, direction, peer, port) per interval.
    pub aggregate: bool,
    /// Upper bound of connection events per interval (a summary is emitted beyond).
    pub max_events_per_interval: usize,
    /// `auto` (when systemd-resolved is running), `off`.
    pub dns: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interval_secs: 5,
            ignore_loopback: true,
            emit_close: true,
            udp_listeners: true,
            aggregate: true,
            max_events_per_interval: 500,
            dns: "auto".into(),
        }
    }
}

struct Tracker {
    cfg: Config,
    eph_low: u16,
    conns: BTreeMap<ConnKey, (Owner, u8)>,
    listens: BTreeMap<ListenKey, Owner>,
    first: bool,
}

fn is_loopback(ip: &IpAddr) -> bool {
    ip.is_loopback()
}

impl Tracker {
    fn new(cfg: Config) -> Self {
        Tracker { cfg, eph_low: ephemeral_low(), conns: BTreeMap::new(), listens: BTreeMap::new(), first: true }
    }

    /// Classify sockets into listeners and active connections.
    #[allow(clippy::type_complexity)]
    fn classify<'s>(&self, socks: &'s [Sock]) -> (HashMap<ListenKey, &'s Sock>, HashMap<ConnKey, &'s Sock>) {
        let mut l = HashMap::new();
        let mut c = HashMap::new();
        for s in socks {
            match s.proto {
                Proto::Tcp if s.state == TCP_LISTEN => {
                    if !(self.cfg.ignore_loopback && is_loopback(&s.local.ip())) {
                        l.insert(ListenKey { proto: "tcp", local: s.local }, s);
                    }
                }
                Proto::Tcp if matches!(s.state, TCP_ESTABLISHED | TCP_SYN_SENT | TCP_SYN_RECV) => {
                    if !(self.cfg.ignore_loopback && (is_loopback(&s.remote.ip()) || is_loopback(&s.local.ip()))) {
                        c.insert(ConnKey { proto: "tcp", local: s.local, remote: s.remote }, s);
                    }
                }
                Proto::Udp if self.cfg.udp_listeners && s.state == TCP_CLOSE && s.remote.port() == 0 => {
                    let p = s.local.port();
                    if p != 0 && p < self.eph_low && !(self.cfg.ignore_loopback && is_loopback(&s.local.ip())) {
                        l.insert(ListenKey { proto: "udp", local: s.local }, s);
                    }
                }
                _ => {}
            }
        }
        (l, c)
    }

    fn net(&self, proto: &str, direction: &str, local: SocketAddr, remote: Option<SocketAddr>, state: Option<&str>) -> NetworkInfo {
        let (src, dst) = match (direction, remote) {
            ("inbound", Some(r)) => (Some(r), Some(local)),
            ("outbound", Some(r)) => (Some(local), Some(r)),
            _ => (None, Some(local)),
        };
        NetworkInfo {
            direction: Some(direction.into()),
            protocol: Some(proto.into()),
            src_ip: src.map(|a| a.ip().to_string()),
            src_port: src.map(|a| a.port()),
            dst_ip: dst.map(|a| a.ip().to_string()),
            dst_port: dst.map(|a| a.port()),
            state: state.map(str::to_string),
            ..Default::default()
        }
    }

    fn event(&self, action: &str, net: NetworkInfo, o: &Owner, privacy: &ilios_core::PrivacyPolicy) -> Event {
        let label = format!(
            "{} {}:{} → {}:{}",
            o.name.clone().unwrap_or_else(|| "?".into()),
            net.src_ip.clone().unwrap_or_default(),
            net.src_port.map(|p| p.to_string()).unwrap_or_default(),
            net.dst_ip.clone().unwrap_or_default(),
            net.dst_port.map(|p| p.to_string()).unwrap_or_default()
        );
        let mut ev = Event::new(ID, EventCategory::Network, action)
            .severity(Severity::Info)
            .outcome(Outcome::Success)
            .message(format!("{action} {label}"))
            .source(EventSource { kind: "procfs".into(), name: Some("/proc/net".into()), ..Default::default() });
        ev.process = Some(ProcessInfo {
            pid: o.pid,
            name: o.name.clone(),
            exe: o.exe.clone(),
            cmdline: privacy.apply_cmdline(o.cmdline.clone()),
            user: o.user.clone(),
            ..Default::default()
        });
        ev.network = Some(net);
        ev
    }

    /// One diff step; returns events.
    fn step(&mut self, socks: &[Sock], privacy: &ilios_core::PrivacyPolicy) -> Vec<Event> {
        let (listens, conns) = self.classify(socks);
        let new_l: Vec<&ListenKey> = listens.keys().filter(|k| !self.listens.contains_key(k)).collect();
        let new_c: Vec<&ConnKey> = conns.keys().filter(|k| !self.conns.contains_key(k)).collect();
        let inodes = if new_l.is_empty() && new_c.is_empty() { HashMap::new() } else { socket_inodes() };
        let mut out = Vec::new();
        let report = !self.first;
        // Listeners
        let listen_ports: HashSet<(&str, u16)> = listens.keys().map(|k| (k.proto, k.local.port())).collect();
        for k in new_l {
            let s = listens[k];
            let o = owner_of(s.inode, s.uid, &inodes);
            if report {
                let mut ev = self.event("listen_start", self.net(k.proto, "listen", k.local, None, Some("LISTEN")), &o, privacy);
                if k.local.ip().is_unspecified() {
                    ev.severity = Severity::Low;
                    ev.fields.insert("all_interfaces".into(), true.into());
                }
                out.push(ev);
            }
            self.listens.insert(k.clone(), o);
        }
        let gone_l: Vec<ListenKey> = self.listens.keys().filter(|k| !listens.contains_key(k)).cloned().collect();
        for k in gone_l {
            if let Some(o) = self.listens.remove(&k) {
                out.push(self.event("listen_stop", self.net(k.proto, "listen", k.local, None, None), &o, privacy));
            }
        }
        // Connections
        // (direction, process name, pid, peer ip, service port) → (first event, count)
        type GroupKey = (String, String, Option<u32>, String, u16);
        let mut groups: BTreeMap<GroupKey, (Event, u64)> = BTreeMap::new();
        let mut conn_events = Vec::new();
        for k in new_c {
            let s = conns[k];
            let o = owner_of(s.inode, s.uid, &inodes);
            let inbound = listen_ports.contains(&(k.proto, k.local.port())) || s.state == TCP_SYN_RECV;
            let dir = if inbound { "inbound" } else { "outbound" };
            if report {
                let ev = self.event(
                    "connection_open",
                    self.net(k.proto, dir, k.local, Some(k.remote), Some(tcp_state_name(s.state))),
                    &o,
                    privacy,
                );
                if self.cfg.aggregate {
                    let port = if inbound { k.local.port() } else { k.remote.port() };
                    let key = (dir.to_string(), o.name.clone().unwrap_or_default(), o.pid, k.remote.ip().to_string(), port);
                    groups.entry(key).and_modify(|(_, n)| *n += 1).or_insert((ev, 1));
                } else {
                    conn_events.push(ev);
                }
            }
            self.conns.insert(k.clone(), (o, s.state));
        }
        for (_, (mut ev, n)) in groups {
            if n > 1 {
                ev.fields.insert("count".into(), n.into());
                ev.fields.insert("aggregated".into(), true.into());
                ev.message = format!("{} (×{n})", ev.message);
            }
            conn_events.push(ev);
        }
        let gone_c: Vec<ConnKey> = self.conns.keys().filter(|k| !conns.contains_key(k)).cloned().collect();
        for k in gone_c {
            if let Some((o, _)) = self.conns.remove(&k)
                && self.cfg.emit_close
            {
                let inbound = listen_ports.contains(&(k.proto, k.local.port()));
                let dir = if inbound { "inbound" } else { "outbound" };
                conn_events.push(self.event("connection_close", self.net(k.proto, dir, k.local, Some(k.remote), None), &o, privacy));
            }
        }
        let max = self.cfg.max_events_per_interval.max(1);
        if conn_events.len() > max {
            let dropped = conn_events.len() - max;
            conn_events.truncate(max);
            let mut ev = Event::new(ID, EventCategory::Network, "connection_burst")
                .severity(Severity::Low)
                .message(format!("{dropped} further connection events in this interval were summarised (max_events_per_interval={max})"))
                .source(EventSource { kind: "procfs".into(), name: Some("/proc/net".into()), ..Default::default() });
            ev.fields.insert("suppressed".into(), dropped.into());
            conn_events.push(ev);
        }
        out.extend(conn_events);
        self.first = false;
        out
    }
}

// ---------------------------------------------------------------------------
// DNS via systemd-resolved
// ---------------------------------------------------------------------------

/// Whether DNS lookups of ordinary programs go through systemd-resolved.
pub fn dns_coverage() -> Result<(), String> {
    if !crate::util::process_running("systemd-resolve") {
        return Err("systemd-resolved is not running; no DNS query source".into());
    }
    if which("resolvectl").is_none() {
        return Err("resolvectl not found".into());
    }
    let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let ns: Vec<&str> = resolv.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(str::trim).collect();
    let nss = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
    let nss_resolve = nss.lines().any(|l| l.trim_start().starts_with("hosts:") && l.contains("resolve"));
    if ns.iter().all(|n| *n == "127.0.0.53" || *n == "127.0.0.54") || nss_resolve {
        Ok(())
    } else {
        Err(format!(
            "/etc/resolv.conf points to {} (not the systemd-resolved stub) and nsswitch does not use nss-resolve: only lookups made through resolved (resolvectl, D-Bus/varlink clients) are visible",
            ns.join(", ")
        ))
    }
}

/// Parse one `resolvectl monitor --json=short` line.
pub fn parse_dns_line(line: &str) -> Option<Event> {
    let v: Value = serde_json::from_str(line).ok()?;
    let questions = v.get("question")?.as_array()?;
    let name = questions.iter().find_map(|q| q.get("name")?.as_str())?.to_string();
    let types: Vec<String> = questions.iter().filter_map(|q| q.get("type")?.as_u64()).map(rr_type).collect();
    let mut answers = Vec::new();
    for a in v.get("answer").and_then(Value::as_array).into_iter().flatten() {
        let rr = a.get("rr").unwrap_or(a);
        if let Some(addr) = rr.get("address").and_then(Value::as_array) {
            let b: Vec<u8> = addr.iter().filter_map(Value::as_u64).map(|x| x as u8).collect();
            match b.len() {
                4 => answers.push(Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()),
                16 => {
                    let arr: [u8; 16] = b.try_into().ok()?;
                    answers.push(Ipv6Addr::from(arr).to_string());
                }
                _ => {}
            }
        } else if let Some(obj) = rr.as_object() {
            for (k, val) in obj {
                if k != "key"
                    && let Some(s) = val.as_str()
                {
                    answers.push(s.to_string());
                }
            }
        }
    }
    let state = v.get("state").and_then(Value::as_str).unwrap_or("unknown").to_string();
    let ok = state == "success";
    if !ok {
        // Failure replies carry the zone's SOA/NS records, not answers.
        answers.clear();
    }
    let mut ev = Event::new(ID, EventCategory::Network, "dns_query")
        .severity(Severity::Info)
        .outcome(if ok { Outcome::Success } else { Outcome::Failure })
        .message(format!("dns {name} {} → {}", types.join(","), if answers.is_empty() { state.clone() } else { answers.join(", ") }))
        .source(EventSource { kind: "resolved".into(), name: Some("resolvectl monitor".into()), ..Default::default() });
    ev.network = Some(NetworkInfo {
        protocol: Some("dns".into()),
        dns_query: Some(name),
        dns_answers: (!answers.is_empty()).then_some(answers),
        ..Default::default()
    });
    ev.fields.insert("query_types".into(), json!(types));
    ev.fields.insert("dns_state".into(), state.into());
    Some(ev)
}

fn rr_type(t: u64) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        other => format!("TYPE{other}"),
    }
}

async fn dns_loop(ctx: CollectorContext) -> Result<(), CollectorError> {
    let Some(bin) = which("resolvectl") else { return Ok(()) };
    let mut backoff = Backoff::new(Duration::from_secs(2), Duration::from_secs(120));
    loop {
        let started = Instant::now();
        let child = tokio::process::Command::new(&bin)
            .args(["monitor", "--json=short", "--no-pager"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        if let Ok(mut child) = child
            && let Some(out) = child.stdout.take()
        {
            let mut lines = BufReader::new(out).lines();
            loop {
                let l = tokio::select! {
                    _ = ctx.cancel.cancelled() => return Ok(()),
                    l = lines.next_line() => l,
                };
                match l {
                    Ok(Some(l)) => {
                        if let Some(ev) = parse_dns_line(&l) {
                            ctx.sink.emit(ev).await?;
                        }
                    }
                    _ => break,
                }
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        ctx.health.error("resolvectl monitor exited; restarting");
        if started.elapsed() > Duration::from_secs(60) {
            backoff.reset();
        }
        if !sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

pub struct Network;

#[async_trait]
impl Collector for Network {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Network connections",
            "TCP connections and TCP/UDP listeners from /proc/net with process attribution, diffed into \
             connection_open/close and listen_start/stop events; DNS queries via systemd-resolved when available.",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "interval_secs": {"type": "integer", "minimum": 1, "maximum": 300, "default": 5},
                "ignore_loopback": {"type": "boolean", "default": true},
                "emit_close": {"type": "boolean", "default": true},
                "udp_listeners": {"type": "boolean", "default": true},
                "aggregate": {"type": "boolean", "default": true},
                "max_events_per_interval": {"type": "integer", "minimum": 1, "default": 500},
                "dns": {"type": "string", "enum": ["auto", "off"], "default": "auto"}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({
            "interval_secs": 5, "ignore_loopback": true, "emit_close": true, "udp_listeners": true,
            "aggregate": true, "max_events_per_interval": 500, "dns": "auto"
        });
        m.enabled_by_default = true;
        m.capabilities = vec![
            "network.connections".into(),
            "network.listeners".into(),
            "network.process_attribution".into(),
            "network.dns".into(),
            "network.realtime".into(),
        ];
        m.permissions = vec!["root (process attribution of other users' sockets, resolvectl monitor)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        let sockets = if std::path::Path::new("/proc/net/tcp").exists() {
            network_namespace()
        } else {
            Err("/proc/net/tcp not available".to_string())
        };
        let root = crate::util::euid() == 0;
        let iv = cfg.interval_secs;
        let conn = match &sockets {
            Ok(()) => Capability::limited(
                "network.connections",
                "procfs",
                format!("snapshot diffing every {iv}s: connections shorter than the interval can be missed"),
            ),
            Err(e) => Capability::unavailable("network.connections", e.clone()),
        };
        let listen = match &sockets {
            Ok(()) => Capability::supported("network.listeners", "procfs"),
            Err(e) => Capability::unavailable("network.listeners", e.clone()),
        };
        let attr = if let Err(e) = &sockets {
            Capability::unavailable("network.process_attribution", e.clone())
        } else if root {
            Capability::supported("network.process_attribution", "procfs")
        } else {
            Capability::limited("network.process_attribution", "procfs", "not root: sockets of other users cannot be mapped to processes")
                .privileged()
        };
        let dns = if cfg.dns == "off" {
            Capability::unavailable("network.dns", "disabled by configuration (dns=off)")
        } else if !root {
            Capability::unavailable("network.dns", "resolvectl monitor requires root").privileged()
        } else {
            match dns_coverage() {
                Ok(()) => Capability::supported("network.dns", "systemd-resolved"),
                Err(e) if crate::util::process_running("systemd-resolve") => Capability::limited("network.dns", "systemd-resolved", e),
                Err(e) => Capability::unavailable("network.dns", e),
            }
        };
        vec![
            conn,
            listen,
            attr,
            dns,
            Capability::not_implemented(
                "network.realtime",
                "netlink sock_diag / eBPF connect tracing is not implemented; /proc/net snapshots are diffed instead",
            ),
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let interval = Duration::from_secs(cfg.interval_secs.clamp(1, 300));
        let dns_task = (cfg.dns == "auto" && crate::util::euid() == 0 && crate::util::process_running("systemd-resolve")).then(|| {
            let c = ctx.clone();
            tokio::spawn(dns_loop(c))
        });
        let mut tr = Tracker::new(cfg);
        match network_namespace() {
            Ok(()) => ctx.health.healthy(),
            Err(e) => ctx.health.degraded(e),
        }
        let privacy = ctx.privacy.clone();
        let result = loop {
            let socks = tokio::task::spawn_blocking(read_sockets).await.map_err(CollectorError::other)?;
            let pv = privacy.clone();
            let (t, evs) = tokio::task::spawn_blocking(move || {
                let e = tr.step(&socks, &pv);
                (tr, e)
            })
            .await
            .map_err(CollectorError::other)?;
            tr = t;
            let mut err = None;
            for ev in evs {
                if let Err(e) = ctx.sink.emit(ev).await {
                    err = Some(e);
                    break;
                }
            }
            if let Some(e) = err {
                break Err(e);
            }
            if !sleep_or_cancel(&ctx.cancel, interval).await {
                break Ok(());
            }
        };
        if let Some(t) = dns_task {
            t.abort();
        }
        result
    }
}

#[async_trait]
impl NetworkMonitor for Network {
    async fn connections(&self) -> Result<Vec<NetworkInfo>, CollectorError> {
        let socks = tokio::task::spawn_blocking(read_sockets).await.map_err(CollectorError::other)?;
        Ok(socks
            .into_iter()
            .map(|s| NetworkInfo {
                direction: (s.state == TCP_LISTEN).then(|| "listen".to_string()),
                protocol: Some(s.proto.as_str().into()),
                src_ip: Some(s.local.ip().to_string()),
                src_port: Some(s.local.port()),
                dst_ip: Some(s.remote.ip().to_string()),
                dst_port: Some(s.remote.port()),
                state: Some(if s.proto == Proto::Tcp { tcp_state_name(s.state).to_string() } else { "UDP".into() }),
                ..Default::default()
            })
            .collect())
    }
}

const DOCS: &str = r#"# linux.network

Reads `/proc/net/tcp`, `tcp6`, `udp` and `udp6` every `interval_secs`
(default 5 s) and diffs the socket tables:

* `listen_start` / `listen_stop` — TCP listeners and (with `udp_listeners`)
  bound, unconnected UDP sockets on non-ephemeral ports. The listening address
  is in `network.dst_ip` / `dst_port`; listeners on all interfaces are `low`
  and carry `fields.all_interfaces`.
* `connection_open` / `connection_close` — TCP connections in
  ESTABLISHED / SYN_SENT / SYN_RECV. `network.direction` is `inbound` when the
  local port is a listening port, else `outbound`; `src_*` is the initiator.
* Process attribution: socket inode → pid via `/proc/<pid>/fd`, giving
  `process.pid/name/exe/cmdline/user` (cmdline follows `collect_cmdline`).

Noise controls: loopback traffic and loopback listeners are ignored by
default; identical new connections in one interval (same process, direction,
peer and port) are aggregated into one event with `fields.count`; at most
`max_events_per_interval` connection events are emitted per interval, the
rest is summarised in a `connection_burst` event. Sockets existing at start
form the baseline and are not reported.

Limitation: this is snapshot diffing, so connections shorter than the
interval can be missed (`network.connections` is reported `limited`).
netlink sock_diag / eBPF connect tracing is not implemented.

## DNS
When systemd-resolved runs and the agent is root, `resolvectl monitor
--json=short` is followed and every resolved query becomes `dns_query`
(`network.dns_query`, `network.dns_answers`, `fields.query_types`,
`fields.dns_state`). Only lookups that go through resolved are visible: if
`/etc/resolv.conf` does not point at the stub resolver (127.0.0.53) and
nsswitch does not use `resolve`, `network.dns` is reported `limited`. DNS
events carry no process attribution.

The socket tables belong to a network namespace. If the agent's service was
given one of its own (`PrivateNetwork=yes`), the socket capabilities are
reported `unavailable` and the module is `degraded`."#;

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   114        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0201A8C0:0016 0501A8C0:D431 01 00000000:00000000 02:000A3D70 00000000     0        0 1003 4 0000000000000000 20 4 30 10 -1
   3: 0201A8C0:B0A2 22D8B85D:01BB 01 00000000:00000000 02:000A3D70 00000000  1000        0 1004 2 0000000000000000 20 4 30 10 -1
   4: 0201A8C0:B0A4 22D8B85D:01BB 06 00000000:00000000 03:00001770 00000000     0        0 0 3 0000000000000000";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 2001 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000201A8C0:0050 0000000000000000FFFF00000901A8C0:C350 01 00000000:00000000 00:00000000 00000000    33        0 2002 1 0000000000000000 20 4 0 10 -1
   2: B80D0120000000000000000001000000:0050 B80D0120000000000000000002000000:E000 01 00000000:00000000 00:00000000 00000000    33        0 2003 1 0000000000000000 20 4 0 10 -1";

    #[test]
    fn parse_tables() {
        let v4 = parse_table(TCP, Proto::Tcp);
        assert_eq!(v4.len(), 5);
        assert_eq!(v4[0].local, "0.0.0.0:22".parse().unwrap());
        assert_eq!(v4[1].local, "127.0.0.1:5432".parse().unwrap());
        assert_eq!(v4[2].remote, "192.168.1.5:54321".parse().unwrap());
        assert_eq!(v4[3].remote, "93.184.216.34:443".parse().unwrap());
        assert_eq!(v4[3].uid, 1000);
        let v6 = parse_table(TCP6, Proto::Tcp);
        assert_eq!(v6[0].local, "[::]:80".parse().unwrap());
        assert_eq!(v6[1].remote, "192.168.1.9:50000".parse().unwrap(), "v4-mapped shown as v4");
        assert_eq!(v6[2].local, "[2001:db8::1]:80".parse().unwrap());
        assert_eq!(v6[2].remote.ip().to_string(), "2001:db8::2");
    }

    #[test]
    fn diffing_and_aggregation() {
        let p = ilios_core::PrivacyPolicy::default();
        let mut t = Tracker::new(Config::default());
        let base = parse_table(TCP, Proto::Tcp);
        assert!(t.step(&base, &p).is_empty(), "baseline is silent");
        let mut next = base.clone();
        next.remove(2); // inbound ssh connection closed
        next.push(Sock {
            proto: Proto::Tcp,
            local: "192.168.1.2:40000".parse().unwrap(),
            remote: "10.0.0.9:443".parse().unwrap(),
            state: TCP_ESTABLISHED,
            uid: 0,
            inode: 9,
        });
        next.push(Sock {
            proto: Proto::Tcp,
            local: "192.168.1.2:40001".parse().unwrap(),
            remote: "10.0.0.9:443".parse().unwrap(),
            state: TCP_ESTABLISHED,
            uid: 0,
            inode: 10,
        });
        next.push(Sock {
            proto: Proto::Tcp,
            local: "0.0.0.0:8080".parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            state: TCP_LISTEN,
            uid: 0,
            inode: 11,
        });
        next.push(Sock {
            proto: Proto::Tcp,
            local: "127.0.0.1:9000".parse().unwrap(),
            remote: "127.0.0.1:40000".parse().unwrap(),
            state: TCP_ESTABLISHED,
            uid: 0,
            inode: 12,
        });
        let evs = t.step(&next, &p);
        let acts: Vec<&str> = evs.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(
            acts.iter().filter(|a| **a == "connection_open").count(),
            1,
            "two identical outbound connections aggregated, loopback ignored: {acts:?}"
        );
        let open = evs.iter().find(|e| e.action == "connection_open").unwrap();
        assert_eq!(open.fields["count"], 2);
        assert_eq!(open.network.as_ref().unwrap().direction.as_deref(), Some("outbound"));
        assert_eq!(open.network.as_ref().unwrap().dst_port, Some(443));
        let ls = evs.iter().find(|e| e.action == "listen_start").unwrap();
        assert_eq!(ls.network.as_ref().unwrap().dst_port, Some(8080));
        assert_eq!(ls.fields["all_interfaces"], true);
        let close = evs.iter().find(|e| e.action == "connection_close").unwrap();
        assert_eq!(close.network.as_ref().unwrap().direction.as_deref(), Some("inbound"));
        assert_eq!(close.network.as_ref().unwrap().src_ip.as_deref(), Some("192.168.1.5"));
    }

    #[test]
    fn event_cap() {
        let p = ilios_core::PrivacyPolicy::default();
        let mut t = Tracker::new(Config { aggregate: false, max_events_per_interval: 3, ..Default::default() });
        t.step(&[], &p);
        let socks: Vec<Sock> = (0..10)
            .map(|i| Sock {
                proto: Proto::Tcp,
                local: format!("10.0.0.1:{}", 40000 + i).parse().unwrap(),
                remote: "10.0.0.2:80".parse().unwrap(),
                state: TCP_ESTABLISHED,
                uid: 0,
                inode: 100 + i as u64,
            })
            .collect();
        let evs = t.step(&socks, &p);
        assert_eq!(evs.len(), 4);
        assert_eq!(evs[3].action, "connection_burst");
        assert_eq!(evs[3].fields["suppressed"], 7);
    }

    #[test]
    fn dns_lines() {
        let l = r#"{"state":"success","question":[{"class":1,"type":1,"name":"example.com"},{"class":1,"type":28,"name":"example.com"}],"answer":[{"rr":{"key":{"class":1,"type":1,"name":"example.com"},"address":[172,66,147,243]},"raw":"x","ifindex":2},{"rr":{"key":{"class":1,"type":28,"name":"example.com"},"address":[38,6,71,0,0,16,0,0,0,0,0,0,172,66,147,243]},"raw":"y","ifindex":2}]}"#;
        let e = parse_dns_line(l).unwrap();
        let n = e.network.as_ref().unwrap();
        assert_eq!(n.dns_query.as_deref(), Some("example.com"));
        assert_eq!(n.dns_answers.as_ref().unwrap(), &vec!["172.66.147.243".to_string(), "2606:4700:10::ac42:93f3".to_string()]);
        assert_eq!(e.fields["query_types"], json!(["A", "AAAA"]));
        let e = parse_dns_line(r#"{"state":"rcode-failure","question":[{"class":1,"type":1,"name":"nx.invalid"}]}"#).unwrap();
        assert_eq!(e.outcome, Outcome::Failure);
        assert!(parse_dns_line("not json").is_none());
    }
}
