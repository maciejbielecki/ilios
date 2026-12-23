//! Syslog intake for devices without an agent (`[syslog]` in `server.toml`,
//! off by default).
//!
//! The listeners take messages only from registered senders ([`Device`]); any
//! other sender is dropped and noted in a short list, so that an administrator
//! can register it. Messages become events ([`event`]) and take the way of
//! agent events ([`crate::ingest`]): search, rules, retention.
//!
//! The source address of a UDP datagram can be forged. Whatever reacts to
//! events by itself must therefore leave out those of devices
//! ([`only_from_device`]).

pub mod event;
pub mod parse;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ilios_core::OsFamily;
use ilios_notify::Trigger;
use ipnet::IpNet;
use serde::Serialize;
use serde_json::json;
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;

use self::event::Transport;
use self::parse::{Framer, MAX_MESSAGE};
use crate::agents::OFFLINE_REPORT_PAUSE;
use crate::agents::registry::AgentIdentity;
use crate::auth::clientip;
use crate::grpc::SharedTls;
use crate::http::limits::ConnLimits;
use crate::notify_service::outbox;
use crate::state::AppState;
use crate::system_status::{Component, Level};

/// Messages waiting to be stored. Together with [`MAX_MESSAGE`] this bounds
/// the memory a flood can take.
const QUEUE: usize = 4096;
/// Messages stored at once.
const BATCH: usize = 500;
/// How long the first message of a batch waits for more.
const GATHER: Duration = Duration::from_millis(250);
const MAX_CONNECTIONS: usize = 512;
const MAX_CONNECTIONS_PER_DEVICE: usize = 16;
/// Connections of senders that are not registered. They have places of their
/// own, so that they cannot take those of the devices.
const MAX_UNKNOWN_CONNECTIONS: usize = 16;
const MAX_UNKNOWN_PER_ADDRESS: usize = 2;
/// A stream without any message for this long is closed: the device may have
/// lost its power without saying so.
const IDLE: Duration = Duration::from_secs(2 * 3600);
/// Unregistered senders that are remembered.
const MAX_UNKNOWN: usize = 200;
const RELOAD: Duration = Duration::from_secs(60);
/// How long lost messages are mentioned in the system status.
const RECENT: chrono::Duration = chrono::Duration::hours(1);

/// Tokens refilled at a steady rate.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(capacity: f64) -> Self {
        Bucket { tokens: capacity, at: Instant::now() }
    }

    fn take(&mut self, per_second: f64, capacity: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + (now - self.at).as_secs_f64() * per_second).min(capacity);
        self.at = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

/// What a device did since the server started.
#[derive(Debug)]
pub struct Activity {
    bucket: Mutex<Bucket>,
    pub received: AtomicU64,
    pub dropped: AtomicU64,
    pub last_dropped: Mutex<Option<DateTime<Utc>>>,
}

impl Activity {
    fn drop_one(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        *lock(&self.last_dropped) = Some(Utc::now());
    }

    pub fn last_dropped(&self) -> Option<DateTime<Utc>> {
        *lock(&self.last_dropped)
    }
}

/// A registered sender.
#[derive(Debug, Clone)]
pub struct Device {
    pub id: Uuid,
    pub system_id: Uuid,
    pub name: String,
    pub address: IpNet,
    pub enabled: bool,
    pub max_per_minute: u32,
    pub activity: Arc<Activity>,
}

/// The registered senders by address.
#[derive(Debug, Default)]
struct Table {
    exact: HashMap<IpAddr, Arc<Device>>,
    /// Longest prefix first.
    networks: Vec<Arc<Device>>,
}

impl Table {
    fn new(devices: impl IntoIterator<Item = Device>) -> Self {
        let mut t = Table::default();
        for d in devices.into_iter().map(Arc::new) {
            if d.address.prefix_len() == d.address.max_prefix_len() {
                t.exact.insert(d.address.addr(), d);
            } else {
                t.networks.push(d);
            }
        }
        t.networks.sort_by_key(|d| std::cmp::Reverse(d.address.prefix_len()));
        t
    }

    fn find(&self, ip: IpAddr) -> Option<&Arc<Device>> {
        self.exact.get(&ip).or_else(|| self.networks.iter().find(|d| d.address.contains(&ip)))
    }

    fn all(&self) -> impl Iterator<Item = &Arc<Device>> {
        self.exact.values().chain(&self.networks)
    }
}

/// A sender that is not registered.
#[derive(Debug, Clone, Serialize)]
pub struct Unknown {
    pub address: IpAddr,
    pub transport: &'static str,
    pub messages: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// What the last message says about its sender, and how it starts.
    pub hostname: String,
    pub app: String,
    pub sample: String,
}

#[derive(Debug, Default)]
struct UnknownSenders {
    by_address: HashMap<IpAddr, Unknown>,
    dropped: u64,
}

impl UnknownSenders {
    fn note(&mut self, ip: IpAddr, transport: Transport, message: Option<parse::Message>) {
        self.dropped += 1;
        let now = Utc::now();
        if self.by_address.len() >= MAX_UNKNOWN && !self.by_address.contains_key(&ip) {
            // forged addresses come once each: they push out each other, not
            // a real device that keeps sending
            let least = self.by_address.values().min_by_key(|u| (u.messages, u.last_seen)).map(|u| u.address);
            least.and_then(|a| self.by_address.remove(&a));
        }
        let u = self.by_address.entry(ip).or_insert_with(|| Unknown {
            address: ip,
            transport: transport.as_str(),
            messages: 0,
            first_seen: now,
            last_seen: now,
            hostname: String::new(),
            app: String::new(),
            sample: String::new(),
        });
        u.messages += 1;
        u.last_seen = now;
        u.transport = transport.as_str();
        if let Some(m) = message {
            u.sample = event::redact(&m.text).chars().take(200).collect();
            (u.hostname, u.app) = (m.hostname, m.app);
        }
    }
}

/// State of one listener.
#[derive(Debug, Clone, Serialize)]
pub struct Listener {
    /// The address of `server.toml`.
    pub configured: String,
    /// Where it listens; `null` while it does not.
    pub listening: Option<SocketAddr>,
    pub error: Option<String>,
}

struct Item {
    device: Arc<Device>,
    sender: IpAddr,
    transport: Transport,
    raw: Vec<u8>,
    truncated: bool,
    received: DateTime<Utc>,
}

/// The intake of this server.
pub struct Syslog {
    table: RwLock<Arc<Table>>,
    unknown: Mutex<UnknownSenders>,
    listeners: Mutex<BTreeMap<&'static str, Listener>>,
    total: Mutex<Bucket>,
    max_per_second: f64,
    queue: mpsc::Sender<Item>,
    waiting: Arc<tokio::sync::Mutex<mpsc::Receiver<Item>>>,
    connections: Arc<ConnLimits>,
    unknown_connections: Arc<ConnLimits>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seconds of the total rate that may arrive at once.
const TOTAL_BURST: f64 = 5.0;

impl Syslog {
    fn new(max_per_second: u32) -> Self {
        let (queue, rx) = mpsc::channel(QUEUE);
        let max_per_second = f64::from(max_per_second);
        Syslog {
            table: RwLock::default(),
            unknown: Mutex::default(),
            listeners: Mutex::default(),
            total: Mutex::new(Bucket::full(max_per_second * TOTAL_BURST)),
            max_per_second,
            queue,
            waiting: Arc::new(tokio::sync::Mutex::new(rx)),
            connections: ConnLimits::new(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_DEVICE, &[]),
            unknown_connections: ConnLimits::new(MAX_UNKNOWN_CONNECTIONS, MAX_UNKNOWN_PER_ADDRESS, &[]),
        }
    }

    fn table(&self) -> Arc<Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub fn device(&self, id: Uuid) -> Option<Arc<Device>> {
        self.table().all().find(|d| d.id == id).cloned()
    }

    pub fn listeners(&self) -> BTreeMap<&'static str, Listener> {
        lock(&self.listeners).clone()
    }

    /// Unregistered senders, the latest first, and all messages dropped
    /// because of them.
    pub fn unknown(&self) -> (Vec<Unknown>, u64) {
        let u = lock(&self.unknown);
        let mut v: Vec<Unknown> = u.by_address.values().cloned().collect();
        v.sort_by_key(|u| std::cmp::Reverse(u.last_seen));
        (v, u.dropped)
    }

    /// The device a message comes from, unless it must be dropped.
    fn admit(&self, ip: IpAddr, transport: Transport, raw: &[u8]) -> Option<Arc<Device>> {
        let Some(d) = self.table().find(ip).cloned() else {
            lock(&self.unknown).note(ip, transport, parse::parse(raw, false));
            return None;
        };
        if !d.enabled {
            return None;
        }
        d.activity.received.fetch_add(1, Ordering::Relaxed);
        let per_minute = f64::from(d.max_per_minute);
        // the share of the device first: a device over it costs the others nothing
        let ok = lock(&d.activity.bucket).take(per_minute / 60.0, per_minute)
            && lock(&self.total).take(self.max_per_second, self.max_per_second * TOTAL_BURST);
        if !ok {
            d.activity.drop_one();
            return None;
        }
        Some(d)
    }

    fn set_listener(&self, transport: Transport, configured: &str, listening: Result<SocketAddr, String>) {
        let (listening, error) = match listening {
            Ok(a) => (Some(a), None),
            Err(e) => (None, Some(e)),
        };
        lock(&self.listeners).insert(transport.as_str(), Listener { configured: configured.to_string(), listening, error });
    }
}

/// The intake of this server, also when no listener is configured.
pub fn of(state: &AppState) -> Arc<Syslog> {
    state.ext.get_or_insert_with(|| Syslog::new(state.config.syslog.max_per_second))
}

/// Read the registered devices again (after a change, and now and then).
pub async fn reload(state: &AppState) -> Result<(), sqlx::Error> {
    let syslog = of(state);
    let rows =
        sqlx::query("SELECT d.id, d.address, d.max_per_minute, a.system_id, a.name, a.status FROM devices d JOIN agents a ON a.id = d.id")
            .fetch_all(&state.db_work)
            .await?;
    let known: HashMap<Uuid, Arc<Activity>> = syslog.table().all().map(|d| (d.id, d.activity.clone())).collect();
    let mut devices = Vec::with_capacity(rows.len());
    for r in rows {
        let id: Uuid = r.try_get("id")?;
        let Some(address) = parse_address(&r.try_get::<String, _>("address")?) else { continue };
        let max_per_minute = r.try_get::<i32, _>("max_per_minute")?.max(1) as u32;
        let activity = known.get(&id).cloned().unwrap_or_else(|| {
            Arc::new(Activity {
                bucket: Mutex::new(Bucket::full(max_per_minute.into())),
                received: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                last_dropped: Mutex::new(None),
            })
        });
        devices.push(Device {
            id,
            system_id: r.try_get("system_id")?,
            name: r.try_get("name")?,
            address,
            enabled: r.try_get::<String, _>("status")? == "active",
            max_per_minute,
            activity,
        });
    }
    let table = Arc::new(Table::new(devices));
    lock(&syslog.unknown).by_address.retain(|ip, _| table.find(*ip).is_none());
    *syslog.table.write().unwrap_or_else(PoisonError::into_inner) = table;
    Ok(())
}

/// An address or a network, in its shortest form.
pub fn parse_address(s: &str) -> Option<IpNet> {
    let s = s.trim();
    let net = s.parse::<IpNet>().or_else(|_| s.parse::<IpAddr>().map(|ip| clientip::normalize(ip).into())).ok()?;
    Some(net.trunc())
}

/// How [`parse_address`] is written.
pub fn address_text(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() { net.addr().to_string() } else { net.to_string() }
}

/// Whether the detections of `incident` come from devices only. Such an
/// incident may be the work of somebody who forged a source address, so
/// nothing may happen because of it unless a person says so.
pub async fn only_from_device(conn: impl sqlx::PgExecutor<'_>, incident: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM incidents i JOIN agents a ON a.id = i.agent_id WHERE i.id = $1 AND a.kind = 'device')
            AND NOT EXISTS (SELECT 1 FROM detections d JOIN agents a ON a.id = d.agent_id WHERE d.incident_id = $1 AND a.kind = 'agent')",
    )
    .bind(incident)
    .fetch_one(conn)
    .await
}

/// Start what `[syslog]` configures. `tls`: the certificate of the server.
pub fn start(state: &AppState, tls: SharedTls) {
    let cfg = &state.config.syslog;
    let configured: Vec<(Transport, String)> =
        [(Transport::Udp, &cfg.udp_bind), (Transport::Tcp, &cfg.tcp_bind), (Transport::Tls, &cfg.tls_bind)]
            .into_iter()
            .map(|(t, bind)| (t, bind.trim().to_string()))
            .filter(|(_, bind)| !bind.is_empty())
            .collect();
    if configured.is_empty() {
        return;
    }
    let syslog = of(state);
    for (transport, bind) in configured {
        syslog.set_listener(transport, &bind, Err("not started yet".into()));
        let (st, syslog, tls) = (state.clone(), syslog.clone(), tls.clone());
        let name = match transport {
            Transport::Udp => "syslog.udp",
            Transport::Tcp => "syslog.tcp",
            Transport::Tls => "syslog.tls",
        };
        state.tasks.spawn(name, move || listen(st.clone(), syslog.clone(), transport, bind.clone(), tls.clone()));
    }
    let (st, s) = (state.clone(), syslog.clone());
    state.tasks.spawn("syslog.store", move || store(st.clone(), s.clone()));
    let st = state.clone();
    state.tasks.spawn("syslog.devices", move || watch(st.clone()));
}

// ---------------------------------------------------------------- listeners

/// Bind, tell the status, receive. A port that is taken is tried again: it
/// must not keep the rest of the server from working.
async fn listen(state: AppState, syslog: Arc<Syslog>, transport: Transport, bind: String, tls: SharedTls) {
    let stop = state.tasks.stop_token();
    // nobody is registered before the table has been read
    while let Err(e) = reload(&state).await {
        tracing::warn!("reading the syslog devices: {e}");
        if stop.run_until_cancelled(tokio::time::sleep(Duration::from_secs(5))).await.is_none() {
            return;
        }
    }
    let mut pause = Duration::from_secs(1);
    loop {
        let bound = match transport {
            Transport::Udp => UdpSocket::bind(&bind).await.map(Socket::Udp),
            Transport::Tcp | Transport::Tls => TcpListener::bind(&bind).await.map(Socket::Stream),
        };
        match bound.and_then(|s| Ok((s.local_addr()?, s))) {
            Ok((addr, socket)) => {
                tracing::info!("syslog ({}) listening on {addr}", transport.as_str());
                syslog.set_listener(transport, &bind, Ok(addr));
                match socket {
                    Socket::Udp(s) => stop.run_until_cancelled(receive(&syslog, s)).await,
                    Socket::Stream(s) => {
                        let tls = (transport == Transport::Tls).then(|| tls.clone());
                        stop.run_until_cancelled(accept(&syslog, s, tls)).await
                    }
                };
                return;
            }
            Err(e) => {
                tracing::error!("syslog ({}) cannot listen on {bind}: {e}", transport.as_str());
                syslog.set_listener(transport, &bind, Err(e.to_string()));
            }
        }
        if stop.run_until_cancelled(tokio::time::sleep(pause)).await.is_none() {
            return;
        }
        pause = (pause * 2).min(Duration::from_secs(60));
    }
}

enum Socket {
    Udp(UdpSocket),
    Stream(TcpListener),
}

impl Socket {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Socket::Udp(s) => s.local_addr(),
            Socket::Stream(s) => s.local_addr(),
        }
    }
}

/// One datagram is one message.
async fn receive(syslog: &Syslog, socket: UdpSocket) {
    let mut buf = vec![0u8; 65_536];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("syslog (udp): {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let ip = clientip::normalize(from.ip());
        let raw = &buf[..n.min(MAX_MESSAGE)];
        let Some(device) = syslog.admit(ip, Transport::Udp, raw) else { continue };
        let item =
            Item { device, sender: ip, transport: Transport::Udp, raw: raw.to_vec(), truncated: n > MAX_MESSAGE, received: Utc::now() };
        // waiting would only move the loss into the buffer of the system
        if let Err(e) = syslog.queue.try_send(item) {
            e.into_inner().device.activity.drop_one();
        }
    }
}

/// Take connections of registered devices. The connections end with this
/// future.
async fn accept(syslog: &Arc<Syslog>, listener: TcpListener, tls: Option<SharedTls>) {
    let transport = if tls.is_some() { Transport::Tls } else { Transport::Tcp };
    let mut connections = JoinSet::new();
    loop {
        let (tcp, remote) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("syslog ({}) accept failed: {e}", transport.as_str());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        while connections.try_join_next().is_some() {}
        let ip = clientip::normalize(remote.ip());
        let limits = match syslog.table().find(ip) {
            Some(d) if d.enabled => &syslog.connections,
            Some(_) => continue,
            None if transport == Transport::Tls => {
                lock(&syslog.unknown).note(ip, transport, None);
                continue;
            }
            // read one message below, so that the list can show it
            None => &syslog.unknown_connections,
        };
        let Ok(permit) = limits.admit(ip) else {
            tracing::debug!(%remote, "syslog ({}): too many connections", transport.as_str());
            continue;
        };
        let (syslog, tls) = (syslog.clone(), tls.clone());
        connections.spawn(async move {
            match tls {
                None => stream(&syslog, tcp, ip, transport).await,
                Some(tls) => {
                    let cfg = tls.read().unwrap_or_else(PoisonError::into_inner).clone();
                    if let Some(s) = crate::grpc::tls_handshake("syslog", cfg, tcp, remote, &permit).await {
                        stream(&syslog, s, ip, transport).await;
                    }
                }
            }
            drop(permit);
        });
    }
}

/// Read the messages of one connection.
async fn stream(syslog: &Syslog, mut io: impl AsyncRead + Unpin, ip: IpAddr, transport: Transport) {
    let mut framer = Framer::default();
    let mut buf = vec![0u8; 8192];
    loop {
        // somebody unknown gets just long enough to say something
        let registered = syslog.table().find(ip).is_some_and(|d| d.enabled);
        let patience = if registered { IDLE } else { Duration::from_secs(5) };
        let n = match tokio::time::timeout(patience, io.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => break,
        };
        for (raw, truncated) in framer.feed(&buf[..n]) {
            if !take(syslog, raw, truncated, ip, transport).await {
                return;
            }
        }
        if !registered {
            break;
        }
    }
    if let Some(raw) = framer.finish() {
        take(syslog, raw, false, ip, transport).await;
    }
}

/// `false` when the connection is not worth keeping.
async fn take(syslog: &Syslog, raw: Vec<u8>, truncated: bool, ip: IpAddr, transport: Transport) -> bool {
    let Some(device) = syslog.admit(ip, transport, &raw) else {
        return syslog.table().find(ip).is_some_and(|d| d.enabled);
    };
    // a full queue slows the sender down
    syslog.queue.send(Item { device, sender: ip, transport, raw, truncated, received: Utc::now() }).await.is_ok()
}

// ------------------------------------------------------------------ storing

async fn store(state: AppState, syslog: Arc<Syslog>) {
    let stop = state.tasks.stop_token();
    let mut rx = syslog.waiting.lock().await;
    let mut batch = Vec::with_capacity(BATCH);
    loop {
        batch.clear();
        let first = tokio::select! {
            biased;
            i = rx.recv() => i,
            _ = stop.cancelled() => return,
        };
        batch.extend(first);
        let _ = tokio::time::timeout(GATHER, async {
            while batch.len() < BATCH {
                batch.extend(rx.recv().await);
            }
        })
        .await;
        let mut by_device: BTreeMap<Uuid, Vec<&Item>> = BTreeMap::new();
        for i in &batch {
            by_device.entry(i.device.id).or_default().push(i);
        }
        for (id, items) in by_device {
            // removed or switched off in the meantime
            let Some(device) = syslog.device(id).filter(|d| d.enabled) else { continue };
            if !store_of(&state, &device, &items).await {
                items.iter().for_each(|i| i.device.activity.drop_one());
            }
        }
    }
}

/// `false` when the messages are lost.
async fn store_of(state: &AppState, device: &Device, items: &[&Item]) -> bool {
    let whole_network = device.address.prefix_len() != device.address.max_prefix_len();
    let now = Utc::now();
    let identity = AgentIdentity {
        agent_id: device.id,
        system_id: device.system_id,
        os: OsFamily::Linux,
        // empty: the address of the sender stays the host of the event
        hostname: if whole_network { String::new() } else { device.name.clone() },
        name: device.name.clone(),
        serial: String::new(),
        cert_not_before: now,
        cert_not_after: now,
    };
    let envelopes: Vec<(String, Vec<u8>)> = items
        .iter()
        .filter_map(|i| {
            let ev = event::build(&parse::parse(&i.raw, i.truncated)?, i.sender, i.transport, i.received);
            Some((ev.id.to_string(), serde_json::to_vec(&ev).ok()?))
        })
        .collect();
    let stop = state.tasks.stop_token();
    let mut pause = Duration::from_secs(1);
    loop {
        match crate::ingest::ingest(state, &identity, envelopes.clone()).await {
            Ok(_) => return true,
            Err(e) if crate::db::is_transient(&e) => {
                tracing::warn!("syslog messages not stored yet: {e}");
                if stop.run_until_cancelled(tokio::time::sleep(pause)).await.is_none() {
                    return false;
                }
                pause = (pause * 2).min(Duration::from_secs(30));
            }
            Err(e) => {
                tracing::error!(device = %device.id, lost = items.len(), "syslog messages cannot be stored: {e}");
                return false;
            }
        }
    }
}

// ------------------------------------------------------- silence and status

/// Keep the table up to date and report devices that went silent.
async fn watch(state: AppState) {
    let stop = state.tasks.stop_token();
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut observing_since = Utc::now();
    let mut checked_at = observing_since;
    let mut reloaded = Instant::now();
    loop {
        if stop.run_until_cancelled(tick.tick()).await.is_none() {
            return;
        }
        let now = Utc::now();
        let listening = of(&state).listeners().values().any(|l| l.listening.is_some());
        // suspended, or nothing could arrive: that is not the silence of a device
        if (now - checked_at).num_seconds() > 90 || !listening {
            observing_since = now;
        }
        checked_at = now;
        let mut result = check_silence(&state, observing_since).await;
        if result.is_ok() && reloaded.elapsed() >= RELOAD {
            result = reload(&state).await;
            reloaded = Instant::now();
        }
        if let Err(e) = result {
            tracing::warn!("checking the syslog devices: {e}");
            observing_since = Utc::now();
        }
    }
}

/// Report devices silent since before `silence_minutes`, and those that are
/// back, through the notifications about agents.
pub async fn check_silence(state: &AppState, observing_since: DateTime<Utc>) -> Result<(), sqlx::Error> {
    const SILENT: &str = "GREATEST(a.last_seen_at, $1) < now() - make_interval(mins => d.silence_minutes)";
    let changes = [
        (
            Trigger::AgentOffline,
            // a device that never sent anything is not set up yet
            format!(
                "UPDATE agents a SET offline_notified_at = now(), offline_reported_at = now() FROM devices d WHERE d.id = a.id AND a.status = 'active'
                 AND a.offline_notified_at IS NULL AND a.last_seen_at IS NOT NULL AND d.silence_minutes IS NOT NULL AND {SILENT}
                 AND (a.offline_reported_at IS NULL OR a.offline_reported_at < now() - interval '{OFFLINE_REPORT_PAUSE}')
                 RETURNING a.id"
            ),
        ),
        (
            Trigger::AgentOnline,
            "UPDATE agents a SET offline_notified_at = NULL FROM devices d WHERE d.id = a.id
             AND a.offline_notified_at IS NOT NULL AND a.last_seen_at > a.offline_notified_at AND $1::timestamptz IS NOT NULL
             RETURNING a.id"
                .to_string(),
        ),
    ];
    let mut tx = state.db_work.begin().await?;
    let mut any = false;
    for (trigger, sql) in changes {
        let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(observing_since).fetch_all(&mut *tx).await?;
        for id in ids {
            outbox::enqueue(&mut tx, trigger, id, json!({})).await?;
            any = true;
        }
    }
    tx.commit().await?;
    if any {
        crate::notify_service::wake(state);
    }
    Ok(())
}

/// `None` when no listener is configured.
pub fn component(state: &AppState) -> Option<Component> {
    let syslog = state.ext.get::<Syslog>()?;
    let listeners = syslog.listeners();
    if listeners.is_empty() {
        return None;
    }
    let table = syslog.table();
    let broken: Vec<String> =
        listeners.iter().filter_map(|(t, l)| Some(format!("{t} {}: {}", l.configured, l.error.as_deref()?))).collect();
    let recently = |d: &&Arc<Device>| d.activity.last_dropped().is_some_and(|t| Utc::now() - t < RECENT);
    let mut losing: Vec<&str> = table.all().filter(recently).map(|d| d.name.as_str()).collect();
    losing.sort_unstable();
    let (unknown, unknown_dropped) = syslog.unknown();
    let (level, detail) = if !broken.is_empty() {
        (Level::Failed, format!("Cannot receive syslog messages ({}).", broken.join("; ")))
    } else if !losing.is_empty() {
        let names = losing.iter().take(5).copied().collect::<Vec<_>>().join(", ");
        (Level::Warning, format!("Messages of these devices were dropped in the last hour because there were too many: {names}."))
    } else {
        (Level::Ok, format!("Receiving syslog messages of {} registered devices.", table.all().count()))
    };
    let data = json!({
        "listeners": listeners, "devices": table.all().count(), "losing": losing.len(),
        "unknown_senders": unknown.len(), "unknown_dropped": unknown_dropped,
    });
    Some(Component { id: "syslog", name: "Syslog intake", state: level, detail, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(address: &str, per_minute: u32) -> Device {
        Device {
            id: Uuid::new_v4(),
            system_id: Uuid::new_v4(),
            name: address.into(),
            address: parse_address(address).unwrap(),
            enabled: true,
            max_per_minute: per_minute,
            activity: Arc::new(Activity {
                bucket: Mutex::new(Bucket::full(per_minute.into())),
                received: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
                last_dropped: Mutex::new(None),
            }),
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_most_specific_device_wins() {
        let t = Table::new([device("192.0.2.0/24", 1), device("192.0.2.7", 1), device("192.0.2.0/28", 1), device("2001:db8::/64", 1)]);
        let name = |a: &str| t.find(ip(a)).map(|d| d.name.clone());
        assert_eq!(name("192.0.2.7").as_deref(), Some("192.0.2.7"));
        assert_eq!(name("192.0.2.8").as_deref(), Some("192.0.2.0/28"));
        assert_eq!(name("192.0.2.99").as_deref(), Some("192.0.2.0/24"));
        assert_eq!(name("2001:db8::9").as_deref(), Some("2001:db8::/64"));
        assert_eq!(name("198.51.100.1"), None);
    }

    #[test]
    fn addresses_have_one_spelling() {
        for (s, want) in [
            ("192.0.2.7/24", "192.0.2.0/24"),
            (" 192.0.2.7 ", "192.0.2.7"),
            ("192.0.2.7/32", "192.0.2.7"),
            ("2001:DB8:0::1", "2001:db8::1"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
        ] {
            assert_eq!(address_text(&parse_address(s).unwrap()), want);
        }
        assert!(parse_address("router.lan").is_none());
    }

    #[test]
    fn a_noisy_device_is_held_back_and_the_others_are_not() {
        let s = Syslog::new(1000);
        *s.table.write().unwrap() = Arc::new(Table::new([device("192.0.2.1", 60), device("192.0.2.2", 6000)]));
        let sent = |a: &str, n: usize| (0..n).filter(|_| s.admit(ip(a), Transport::Udp, b"<1>x").is_some()).count();
        assert!((60..70).contains(&sent("192.0.2.1", 500)));
        assert_eq!(sent("192.0.2.2", 500), 500);
        let noisy = s.table().find(ip("192.0.2.1")).cloned().unwrap().activity.clone();
        assert_eq!(noisy.received.load(Ordering::Relaxed), 500);
        assert!(noisy.dropped.load(Ordering::Relaxed) > 400 && noisy.last_dropped().is_some());
        // the limit for all together
        let s = Syslog::new(10);
        *s.table.write().unwrap() = Arc::new(Table::new([device("192.0.2.2", 6000)]));
        assert!((0..500).filter(|_| s.admit(ip("192.0.2.2"), Transport::Udp, b"<1>x").is_some()).count() < 60);
    }

    #[test]
    fn forged_senders_do_not_push_out_a_real_one() {
        let s = Syslog::new(1000);
        for _ in 0..3 {
            assert!(s.admit(ip("192.0.2.1"), Transport::Udp, b"<14>Dec 22 10:00:00 gw kernel: up password=x").is_none());
        }
        for i in 0..5000u32 {
            s.admit(IpAddr::V4((0x0a00_0000 + i).into()), Transport::Udp, b"\xff");
        }
        let (list, dropped) = s.unknown();
        assert_eq!((list.len(), dropped), (MAX_UNKNOWN, 5003));
        let gw = list.iter().find(|u| u.address == ip("192.0.2.1")).unwrap();
        assert_eq!((gw.messages, gw.hostname.as_str(), gw.app.as_str(), gw.sample.as_str()), (3, "gw", "kernel", "up [REDACTED]"));
    }
}
