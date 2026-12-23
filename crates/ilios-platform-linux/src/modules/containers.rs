//! `linux.containers` — Docker / Podman engine events and container security
//! posture through the engine's REST API on its unix socket.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Actor, Capability, Collector, CollectorContext, CollectorError, CursorKeeper, Event, EventCategory, EventSource, ModuleManifest,
    Outcome, PrivacyPolicy, ProbeEnv, ProcessInfo, Severity, record_event_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::sources::SAVE_EVERY;
use crate::util::{Backoff, StateFile, manifest, parse_settings, sleep_or_cancel};

pub const ID: &str = "linux.containers";

pub const DEFAULT_SOCKETS: &[&str] = &["/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock"];
const MAX_BODY: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 client over a unix socket
// ---------------------------------------------------------------------------

/// Response body reader handling `Content-Length`, chunked and close-delimited bodies.
pub struct Body<R> {
    r: R,
    chunked: bool,
    remaining: Option<usize>,
    done: bool,
}

impl<R: tokio::io::AsyncBufRead + Unpin> Body<R> {
    /// Next piece of the body, `None` at the end.
    pub async fn next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        if self.chunked {
            let mut line = String::new();
            if self.r.read_line(&mut line).await? == 0 {
                self.done = true;
                return Ok(None);
            }
            let size_hex = line.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("bad chunk size {size_hex:?}")))?;
            if size == 0 {
                self.done = true;
                return Ok(None);
            }
            if size > MAX_BODY {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "chunk too large"));
            }
            let mut buf = vec![0u8; size];
            self.r.read_exact(&mut buf).await?;
            let mut crlf = [0u8; 2];
            self.r.read_exact(&mut crlf).await?;
            return Ok(Some(buf));
        }
        let mut buf = vec![0u8; 64 * 1024];
        let want = self.remaining.map(|r| r.min(buf.len())).unwrap_or(buf.len());
        if want == 0 {
            self.done = true;
            return Ok(None);
        }
        let n = self.r.read(&mut buf[..want]).await?;
        if n == 0 {
            self.done = true;
            return Ok(None);
        }
        if let Some(r) = self.remaining.as_mut() {
            *r -= n;
        }
        buf.truncate(n);
        Ok(Some(buf))
    }
}

/// Parse the status line and headers; returns (status, chunked, content_length).
pub fn parse_head(head: &str) -> Option<(u16, bool, Option<usize>)> {
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut chunked = false;
    let mut len = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                len = v.parse().ok();
            }
        }
    }
    Some((status, chunked, len))
}

/// Send a GET request; returns the status and a body reader.
pub async fn get(sock: &Path, path: &str) -> std::io::Result<(u16, Body<BufReader<UnixStream>>)> {
    let mut s = UnixStream::connect(sock).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ilios-agent\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut r = BufReader::new(s);
    let mut head = String::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed in headers"));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        head.push_str(&line);
        if head.len() > 64 * 1024 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "headers too large"));
        }
    }
    let (status, chunked, len) =
        parse_head(head.trim_end()).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad HTTP response"))?;
    Ok((status, Body { r, chunked, remaining: if chunked { None } else { len }, done: false }))
}

/// GET and parse a JSON document (with a timeout).
pub async fn get_json(sock: &Path, path: &str) -> Result<Value, CollectorError> {
    let fut = async {
        let (status, mut body) = get(sock, path).await?;
        let mut all = Vec::new();
        while let Some(b) = body.next().await? {
            all.extend_from_slice(&b);
            if all.len() > MAX_BODY {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "response too large"));
            }
        }
        Ok::<_, std::io::Error>((status, all))
    };
    let (status, all) =
        tokio::time::timeout(Duration::from_secs(15), fut).await.map_err(|_| CollectorError::other(format!("{path}: timeout")))??;
    if status != 200 {
        return Err(CollectorError::other(format!(
            "{path}: HTTP {status}: {}",
            String::from_utf8_lossy(&all).chars().take(200).collect::<String>()
        )));
    }
    serde_json::from_slice(&all).map_err(|e| CollectorError::other(format!("{path}: {e}")))
}

// ---------------------------------------------------------------------------
// Posture
// ---------------------------------------------------------------------------

const DANGEROUS_CAPS: &[&str] = &[
    "ALL",
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "NET_ADMIN",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "BPF",
    "PERFMON",
    "SYS_BOOT",
    "MKNOD",
];
const SENSITIVE_MOUNTS: &[&str] =
    &["/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var/run", "/run", "/var/lib/docker", "/home", "/usr"];

/// Security-relevant settings of a container from its inspect document.
pub fn posture(inspect: &Value) -> Vec<String> {
    let hc = &inspect["HostConfig"];
    let mut f = Vec::new();
    if hc["Privileged"].as_bool() == Some(true) {
        f.push("privileged".into());
    }
    for (k, flag) in [("NetworkMode", "host_network"), ("PidMode", "host_pid"), ("IpcMode", "host_ipc"), ("UsernsMode", "host_userns")] {
        if hc[k].as_str() == Some("host") {
            f.push(flag.to_string());
        }
    }
    for c in hc["CapAdd"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let c = c.trim_start_matches("CAP_").to_ascii_uppercase();
        if DANGEROUS_CAPS.contains(&c.as_str()) {
            f.push(format!("cap_add:{c}"));
        }
    }
    for s in hc["SecurityOpt"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        let s = s.replace(':', "=");
        if s == "seccomp=unconfined" {
            f.push("seccomp_unconfined".into());
        } else if s == "apparmor=unconfined" {
            f.push("apparmor_unconfined".into());
        } else if s == "label=disable" {
            f.push("selinux_disabled".into());
        }
    }
    for m in inspect["Mounts"].as_array().into_iter().flatten() {
        let src = m["Source"].as_str().unwrap_or("");
        let rw = m["RW"].as_bool().unwrap_or(true);
        if src.ends_with("/docker.sock") || src.ends_with("/podman.sock") || src.ends_with("/containerd.sock") {
            f.push(format!("engine_socket_mount:{src}"));
        } else if SENSITIVE_MOUNTS.contains(&src.trim_end_matches('/').to_string().as_str()) || src == "/" {
            f.push(format!("sensitive_mount:{src}{}", if rw { ":rw" } else { ":ro" }));
        }
    }
    let user = inspect["Config"]["User"].as_str().unwrap_or("");
    if user.is_empty() || user == "0" || user == "root" || user.starts_with("0:") || user.starts_with("root:") {
        f.push("runs_as_root".into());
    }
    f
}

fn posture_severity(flags: &[String]) -> Severity {
    let high = flags.iter().any(|f| {
        f == "privileged"
            || f == "host_pid"
            || f.starts_with("engine_socket_mount")
            || f == "cap_add:SYS_ADMIN"
            || f == "cap_add:ALL"
            || (f.starts_with("sensitive_mount:") && f.ends_with(":rw"))
    });
    if high {
        Severity::High
    } else if flags.iter().any(|f| f != "runs_as_root") {
        Severity::Medium
    } else {
        Severity::Info
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

fn base(action: &str, id: &str, name: &str, image: &str, engine: &str, sock: &Path) -> Event {
    let mut ev = Event::new(ID, EventCategory::Container, action).outcome(Outcome::Success).source(EventSource {
        kind: engine.into(),
        name: Some(sock.display().to_string()),
        ..Default::default()
    });
    ev.fields.insert("container_id".into(), id.into());
    if !name.is_empty() {
        ev.fields.insert("name".into(), name.trim_start_matches('/').into());
        ev.fields.insert("container_name".into(), name.trim_start_matches('/').into());
    }
    if !image.is_empty() {
        ev.fields.insert("image".into(), image.into());
    }
    ev
}

/// Structured posture fields used by the detection rules: `privileged`,
/// `host_pid`, `host_network` (bool), `cap_add` (all added capabilities) and
/// `mounts` (host source paths).
pub fn posture_fields(ev: &mut Event, inspect: &Value) {
    let hc = &inspect["HostConfig"];
    ev.fields.insert("privileged".into(), (hc["Privileged"].as_bool() == Some(true)).into());
    ev.fields.insert("host_pid".into(), (hc["PidMode"].as_str() == Some("host")).into());
    ev.fields.insert("host_network".into(), (hc["NetworkMode"].as_str() == Some("host")).into());
    let caps: Vec<String> = hc["CapAdd"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|c| c.trim_start_matches("CAP_").to_ascii_uppercase())
        .collect();
    ev.fields.insert("cap_add".into(), json!(caps));
    let mounts: Vec<&str> =
        inspect["Mounts"].as_array().into_iter().flatten().filter_map(|m| m["Source"].as_str()).filter(|s| !s.is_empty()).collect();
    ev.fields.insert("mounts".into(), json!(mounts));
    if let Some(img) = inspect["Config"]["Image"].as_str()
        && !ev.fields.contains_key("image")
    {
        ev.fields.insert("image".into(), img.into());
    }
}

fn short(id: &str) -> &str {
    &id[..id.len().min(12)]
}

/// Map one engine event (Docker/Podman compat `/events` object). `inspect`
/// is the container's inspect document when available.
pub fn map_engine_event(e: &Value, inspect: Option<&Value>, engine: &str, sock: &Path, privacy: &PrivacyPolicy) -> Option<Event> {
    let typ = e["Type"].as_str().unwrap_or("");
    let action_raw = e["Action"].as_str().or_else(|| e["status"].as_str()).unwrap_or("");
    let attrs = &e["Actor"]["Attributes"];
    let id = e["Actor"]["ID"].as_str().or_else(|| e["id"].as_str()).unwrap_or("");
    let name = attrs["name"].as_str().unwrap_or("");
    let image = attrs["image"].as_str().or_else(|| e["from"].as_str()).unwrap_or("");
    let (verb, arg) = match action_raw.split_once(": ") {
        Some((v, a)) => (v, Some(a)),
        None => (action_raw, None),
    };
    let mut ev = match (typ, verb) {
        ("container", "create") => base("container_create", id, name, image, engine, sock).severity(Severity::Info),
        ("container", "start") => {
            let mut ev = base("container_start", id, name, image, engine, sock).severity(Severity::Info);
            if let Some(i) = inspect {
                let flags = posture(i);
                ev.severity = posture_severity(&flags);
                posture_fields(&mut ev, i);
                if let Some(cmd) = container_cmd(i)
                    && let Some(c) = privacy.apply_cmdline(Some(cmd))
                {
                    ev.fields.insert("command".into(), c.into());
                }
                if !flags.is_empty() {
                    ev.fields.insert("posture".into(), json!(flags));
                }
            }
            ev
        }
        ("container", "die") => {
            let code: Option<i64> = attrs["exitCode"].as_str().and_then(|c| c.parse().ok()).or_else(|| attrs["exitCode"].as_i64());
            let mut ev = base("container_stop", id, name, image, engine, sock).severity(Severity::Info);
            if let Some(c) = code {
                ev.fields.insert("exit_code".into(), c.into());
                if c != 0 {
                    ev.outcome = Outcome::Failure;
                    ev.severity = Severity::Low;
                }
            }
            ev
        }
        ("container", "destroy" | "remove") => base("container_destroy", id, name, image, engine, sock).severity(Severity::Info),
        ("container", "oom") => base("container_oom", id, name, image, engine, sock).severity(Severity::Medium),
        ("container", "pause") => base("container_pause", id, name, image, engine, sock).severity(Severity::Info),
        ("container", "unpause") => base("container_unpause", id, name, image, engine, sock).severity(Severity::Info),
        ("container", "exec_start" | "exec") => {
            let mut ev = base("container_exec", id, name, image, engine, sock).severity(Severity::Medium);
            let cmd = arg.map(str::to_string);
            let user = attrs["user"].as_str().filter(|u| !u.is_empty()).map(str::to_string);
            ev.process = Some(ProcessInfo {
                cmdline: privacy.apply_cmdline(cmd.clone()),
                container_id: Some(id.to_string()),
                user: user.clone(),
                ..Default::default()
            });
            if let Some(u) = user {
                ev.actor = Some(Actor { user: Some(u), ..Default::default() });
            }
            if let Some(x) = attrs["execID"].as_str() {
                ev.fields.insert("exec_id".into(), x.into());
            }
            if attrs["privileged"].as_str() == Some("true") {
                ev.severity = Severity::High;
                ev.fields.insert("exec_privileged".into(), true.into());
            }
            ev
        }
        ("image", "pull") => {
            let mut ev = Event::new(ID, EventCategory::Container, "image_pull")
                .severity(Severity::Info)
                .outcome(Outcome::Success)
                .source(EventSource { kind: engine.into(), name: Some(sock.display().to_string()), ..Default::default() });
            ev.fields.insert("image".into(), id.into());
            ev
        }
        _ => return None,
    };
    if let Some(t) = e["timeNano"].as_i64() {
        if let Some(ts) = chrono::DateTime::<chrono::Utc>::from_timestamp(t / 1_000_000_000, (t % 1_000_000_000) as u32) {
            ev.ts = ts;
        }
    } else if let Some(t) = e["time"].as_i64()
        && let Some(ts) = chrono::DateTime::<chrono::Utc>::from_timestamp(t, 0)
    {
        ev.ts = ts;
    }
    let label = if name.is_empty() { short(id).to_string() } else { name.trim_start_matches('/').to_string() };
    ev.message = match ev.action.as_str() {
        "container_exec" => format!(
            "exec in container {label}{}",
            ev.process.as_ref().and_then(|p| p.cmdline.clone()).map(|c| format!(": {c}")).unwrap_or_default()
        ),
        "image_pull" => format!("image pulled: {id}"),
        a => format!(
            "{} {label} ({image}){}",
            a.replace('_', " "),
            ev.fields.get("posture").map(|p| format!(" posture: {p}")).unwrap_or_default()
        ),
    };
    if let Some(s) = ev.source.as_mut() {
        s.code = Some(action_raw.split(':').next().unwrap_or("").to_string());
    }
    Some(ev)
}

fn container_cmd(i: &Value) -> Option<String> {
    let path = i["Path"].as_str()?;
    let args: Vec<&str> = i["Args"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    Some(std::iter::once(path).chain(args).collect::<Vec<_>>().join(" "))
}

// ---------------------------------------------------------------------------
// Collector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Sockets to try in order; empty = defaults plus `$XDG_RUNTIME_DIR/podman/podman.sock` of the agent.
    pub sockets: Vec<String>,
    /// Report posture of already running containers at start (once per container).
    pub initial_posture: bool,
    pub retry_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { sockets: Vec::new(), initial_posture: true, retry_secs: 30 }
    }
}

fn candidate_sockets(cfg: &Config) -> Vec<PathBuf> {
    if !cfg.sockets.is_empty() {
        return cfg.sockets.iter().map(PathBuf::from).collect();
    }
    let mut v: Vec<PathBuf> = DEFAULT_SOCKETS.iter().map(PathBuf::from).collect();
    if let Ok(x) = std::env::var("XDG_RUNTIME_DIR") {
        v.push(Path::new(&x).join("podman/podman.sock"));
    }
    v
}

/// Find a socket that answers `/version`; returns (socket, engine, version).
pub async fn discover(cfg: &Config) -> Result<(PathBuf, String, String), String> {
    let mut reasons = Vec::new();
    for s in candidate_sockets(cfg) {
        if !s.exists() {
            continue;
        }
        match get_json(&s, "/version").await {
            Ok(v) => {
                let podman =
                    v["Components"].as_array().into_iter().flatten().any(|c| c["Name"].as_str().is_some_and(|n| n.contains("Podman")));
                let engine = if podman { "podman" } else { "docker" };
                return Ok((s, engine.into(), v["Version"].as_str().unwrap_or("?").to_string()));
            }
            Err(e) => reasons.push(format!("{}: {e}", s.display())),
        }
    }
    if reasons.is_empty() {
        Err(format!(
            "no Docker/Podman API socket found (checked {})",
            candidate_sockets(cfg).iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
        ))
    } else {
        Err(reasons.join("; "))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    last_time_nano: i64,
    posture_reported: BTreeSet<String>,
}

const EVENTS_FILTER: &str = "%7B%22type%22%3A%5B%22container%22%2C%22image%22%5D%7D";

async fn stream_events(
    ctx: &CollectorContext,
    sock: &Path,
    engine: &str,
    state: &mut State,
    keeper: &mut CursorKeeper<State>,
) -> Result<(), CollectorError> {
    let path = if state.last_time_nano > 0 {
        format!("/events?since={}&filters={EVENTS_FILTER}", state.last_time_nano / 1_000_000_000)
    } else {
        format!("/events?filters={EVENTS_FILTER}")
    };
    let (status, mut body) = get(sock, &path).await?;
    if status != 200 {
        return Err(CollectorError::other(format!("/events: HTTP {status}")));
    }
    ctx.health.healthy();
    let mut buf: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(SAVE_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let chunk = {
            // One future for the whole piece: dropped half-way it would lose what it has read.
            let next = body.next();
            tokio::pin!(next);
            loop {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => return Ok(()),
                    _ = tick.tick() => keeper.tick(),
                    c = &mut next => break c?,
                }
            }
        };
        let Some(chunk) = chunk else { return Err(CollectorError::other("event stream closed by engine")) };
        buf.extend_from_slice(&chunk);
        let mut consumed = 0;
        let mut items = Vec::new();
        {
            let mut it = serde_json::Deserializer::from_slice(&buf).into_iter::<Value>();
            loop {
                match it.next() {
                    Some(Ok(v)) => {
                        consumed = it.byte_offset();
                        items.push(v);
                    }
                    Some(Err(e)) if e.is_eof() => break,
                    Some(Err(e)) => return Err(CollectorError::other(format!("bad event JSON: {e}"))),
                    None => break,
                }
            }
        }
        buf.drain(..consumed);
        if buf.len() > MAX_BODY {
            return Err(CollectorError::other("event stream buffer overflow"));
        }
        for v in items {
            let t = v["timeNano"].as_i64().unwrap_or_else(|| v["time"].as_i64().unwrap_or(0).saturating_mul(1_000_000_000));
            if t != 0 && t <= state.last_time_nano {
                continue;
            }
            let inspect = if v["Type"] == "container" && v["Action"] == "start" {
                let id = v["Actor"]["ID"].as_str().unwrap_or("");
                get_json(sock, &format!("/containers/{id}/json")).await.ok()
            } else {
                None
            };
            if let Some(mut ev) = map_engine_event(&v, inspect.as_ref(), engine, sock, &ctx.privacy) {
                // Time in nanoseconds and container id are part of the record.
                if t != 0
                    && let Some(id) = record_event_id(&ctx.host, ID, &v.to_string(), &ev.action, 0)
                {
                    ev.id = id;
                }
                ctx.sink.emit(ev).await?;
            }
            if inspect.is_some()
                && let Some(id) = v["Actor"]["ID"].as_str()
            {
                state.posture_reported.insert(id.to_string());
            }
            if (v["Action"] == "destroy" || v["Action"] == "remove")
                && let Some(id) = v["Actor"]["ID"].as_str()
            {
                state.posture_reported.remove(id);
            }
            state.last_time_nano = state.last_time_nano.max(t);
            keeper.push(state.clone());
        }
    }
}

async fn initial_posture(ctx: &CollectorContext, sock: &Path, engine: &str, state: &mut State) -> Result<(), CollectorError> {
    let list = get_json(sock, "/containers/json").await?;
    for c in list.as_array().into_iter().flatten() {
        let Some(id) = c["Id"].as_str() else { continue };
        if state.posture_reported.contains(id) {
            continue;
        }
        let Ok(i) = get_json(sock, &format!("/containers/{id}/json")).await else { continue };
        let flags = posture(&i);
        let name = i["Name"].as_str().unwrap_or("");
        let image = i["Config"]["Image"].as_str().unwrap_or("");
        let mut ev = base("container_posture", id, name, image, engine, sock).severity(posture_severity(&flags));
        ev.message = format!(
            "running container {} ({image}) posture: {}",
            name.trim_start_matches('/'),
            if flags.is_empty() { "-".into() } else { flags.join(", ") }
        );
        ev.fields.insert("posture".into(), json!(flags));
        posture_fields(&mut ev, &i);
        ctx.sink.emit(ev).await?;
        state.posture_reported.insert(id.to_string());
    }
    Ok(())
}

pub struct Containers;

#[async_trait]
impl Collector for Containers {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "Containers (Docker / Podman)",
            "Container lifecycle, exec and image pulls from the Docker or Podman API event stream, with security \
             posture flags (privileged, host namespaces, engine socket / sensitive mounts, added capabilities).",
        );
        m.config_schema = json!({
            "type": "object",
            "properties": {
                "sockets": {"type": "array", "items": {"type": "string"}, "default": [], "description": "API sockets to try; empty = /var/run/docker.sock, /run/docker.sock, /run/podman/podman.sock, $XDG_RUNTIME_DIR/podman/podman.sock"},
                "initial_posture": {"type": "boolean", "default": true},
                "retry_secs": {"type": "integer", "minimum": 5, "maximum": 3600, "default": 30}
            },
            "additionalProperties": false
        });
        m.default_settings = json!({"sockets": [], "initial_posture": true, "retry_secs": 30});
        m.enabled_by_default = true;
        m.capabilities = vec!["container.lifecycle".into(), "container.exec".into(), "container.posture".into()];
        m.permissions = vec!["connect to the engine socket (root or docker group)".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: Config = parse_settings(&env.settings).unwrap_or_default();
        match discover(&cfg).await {
            Ok((sock, engine, ver)) => {
                let mech = format!("{engine}-api");
                let _ = (sock, ver);
                vec![
                    Capability::supported("container.lifecycle", mech.clone()),
                    Capability::supported("container.exec", mech.clone()),
                    Capability::supported("container.posture", mech),
                ]
            }
            Err(e) => {
                let denied = e.contains("ermission denied");
                ["container.lifecycle", "container.exec", "container.posture"]
                    .iter()
                    .map(|c| {
                        let cap = Capability::unavailable(*c, e.clone());
                        if denied { cap.privileged() } else { cap }
                    })
                    .collect()
            }
        }
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: Config = parse_settings(&ctx.settings)?;
        let sf = StateFile::new(&ctx.state_dir, "containers.json");
        let mut state: State = sf.load().unwrap_or_default();
        let health = ctx.health.clone();
        let mut keeper = CursorKeeper::new(&ctx.sink, SAVE_EVERY, move |s: &State| {
            sf.save(s).inspect_err(|e| health.error(format!("cannot persist the event position: {e}"))).is_ok()
        });
        let mut backoff = Backoff::new(Duration::from_secs(cfg.retry_secs.clamp(5, 3600)), Duration::from_secs(600));
        loop {
            match discover(&cfg).await {
                Ok((sock, engine, version)) => {
                    tracing::info!(module = ID, socket = %sock.display(), engine = %engine, version = %version, "container engine found");
                    if state.last_time_nano == 0 {
                        state.last_time_nano = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
                        // Before the first event: a crash must not move the beginning.
                        keeper.push(state.clone());
                        keeper.save_now();
                    }
                    if cfg.initial_posture
                        && let Err(e) = initial_posture(&ctx, &sock, &engine, &mut state).await
                    {
                        if matches!(e, CollectorError::SinkClosed) {
                            return Err(e);
                        }
                        ctx.health.degraded(format!("posture scan failed: {e}"));
                    }
                    keeper.push(state.clone());
                    let started = Instant::now();
                    match stream_events(&ctx, &sock, &engine, &mut state, &mut keeper).await {
                        Ok(()) => {
                            keeper.finish().await;
                            return Ok(());
                        }
                        Err(CollectorError::SinkClosed) => return Err(CollectorError::SinkClosed),
                        Err(e) => ctx.health.error(format!("{engine} event stream: {e}")),
                    }
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff.reset();
                    }
                }
                Err(e) => ctx.health.degraded(format!("waiting for a container engine: {e}")),
            }
            if !sleep_or_cancel(&ctx.cancel, backoff.next_delay()).await {
                keeper.finish().await;
                return Ok(());
            }
            keeper.tick();
        }
    }
}

const DOCS: &str = r#"# linux.containers

Talks to the Docker Engine API (or Podman's Docker-compatible API) over its
unix socket with a built-in minimal HTTP/1.1 client — no Docker CLI or
library needed. Sockets tried: `/var/run/docker.sock`, `/run/docker.sock`,
`/run/podman/podman.sock`, `$XDG_RUNTIME_DIR/podman/podman.sock` (or the
`sockets` setting). When none answers, all capabilities are `unavailable`
with the reason and the collector keeps retrying every `retry_secs`.

The `/events` stream (types container and image) is followed; the position
(`timeNano`) is persisted and the stream resumed with `since=` after a
reconnect or restart, skipping already seen events. It is saved only for events
that are stored: after a crash the rest is reported again, with the same ids.

| Engine event | Event (`category=container`) |
|--------------|------------------------------|
| create / start | `container_create` / `container_start` (start is inspected: `fields.privileged`, `host_pid`, `host_network` (bool), `cap_add`, `mounts` (host paths), `posture`, `command`; all events carry `container_id`, `name`, `image`) |
| die | `container_stop` with `fields.exit_code` (failure when ≠ 0) |
| destroy | `container_destroy` |
| exec_start | `container_exec` (`process.cmdline`, `process.container_id`, `fields.exec_id`) |
| oom, pause, unpause | `container_oom`, `container_pause`, `container_unpause` |
| image pull | `image_pull` |

Posture flags: `privileged`, `host_network`, `host_pid`, `host_ipc`,
`host_userns`, `cap_add:<CAP>` (dangerous capabilities only),
`seccomp_unconfined`, `apparmor_unconfined`, `selinux_disabled`,
`engine_socket_mount:<path>`, `sensitive_mount:<path>:rw|ro`, `runs_as_root`.
Privileged, host PID, engine socket, SYS_ADMIN and writable sensitive mounts
make the event `high`. Containers already running at start are reported once
as `container_posture`. Commands follow `collect_cmdline`."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_head() {
        assert_eq!(parse_head("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked"), Some((200, true, None)));
        assert_eq!(parse_head("HTTP/1.1 404 Not Found\r\nContent-Length: 42"), Some((404, false, Some(42))));
        assert!(parse_head("garbage").is_none());
    }

    #[tokio::test]
    async fn chunked_body() {
        let data: &[u8] = b"5\r\nhello\r\n7;ext=1\r\n world!\r\n0\r\n\r\n";
        let mut b = Body { r: BufReader::new(data), chunked: true, remaining: None, done: false };
        let mut out = Vec::new();
        while let Some(c) = b.next().await.unwrap() {
            out.extend(c);
        }
        assert_eq!(out, b"hello world!");
        let mut b = Body { r: BufReader::new(&b"abcdefXYZ"[..]), chunked: false, remaining: Some(6), done: false };
        let mut out = Vec::new();
        while let Some(c) = b.next().await.unwrap() {
            out.extend(c);
        }
        assert_eq!(out, b"abcdef");
    }

    #[tokio::test]
    async fn unix_socket_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ilios-dock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("docker.sock");
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![0u8; 4096];
                let _ = s.read(&mut b).await;
                let body = r#"{"Version":"27.0.1","Components":[{"Name":"Engine"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let cfg = Config { sockets: vec![sock.display().to_string()], ..Default::default() };
        let (s, engine, ver) = discover(&cfg).await.unwrap();
        assert_eq!((engine.as_str(), ver.as_str()), ("docker", "27.0.1"));
        assert_eq!(s, sock);
        std::fs::remove_dir_all(&dir).ok();
        let none = Config { sockets: vec!["/nonexistent/docker.sock".into()], ..Default::default() };
        assert!(discover(&none).await.unwrap_err().contains("no Docker/Podman API socket"));
    }

    #[test]
    fn posture_flags() {
        let i = json!({
            "Path": "sh", "Args": ["-c", "sleep 1"],
            "HostConfig": {"Privileged": true, "NetworkMode": "host", "PidMode": "", "CapAdd": ["SYS_ADMIN", "CHOWN"], "SecurityOpt": ["seccomp=unconfined"]},
            "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": true}, {"Source": "/etc", "Destination": "/host/etc", "RW": false}, {"Source": "/srv/data", "Destination": "/data", "RW": true}],
            "Config": {"User": ""}
        });
        let f = posture(&i);
        assert_eq!(
            f,
            vec![
                "privileged",
                "host_network",
                "cap_add:SYS_ADMIN",
                "seccomp_unconfined",
                "engine_socket_mount:/var/run/docker.sock",
                "sensitive_mount:/etc:ro",
                "runs_as_root"
            ]
        );
        assert_eq!(posture_severity(&f), Severity::High);
        let safe = json!({"HostConfig": {"NetworkMode": "bridge"}, "Mounts": [], "Config": {"User": "1000"}});
        assert!(posture(&safe).is_empty());
    }

    #[test]
    fn engine_events() {
        let p = PrivacyPolicy::default();
        let s = Path::new("/var/run/docker.sock");
        let start = json!({"Type": "container", "Action": "start", "Actor": {"ID": "abcdef1234567890", "Attributes": {"name": "web", "image": "nginx:1"}}, "time": 1700000000, "timeNano": 1700000000123456789i64});
        let i = json!({"Path": "nginx", "Args": ["-g", "daemon off;"], "HostConfig": {"PidMode": "host"}, "Config": {"User": "101"}});
        let e = map_engine_event(&start, Some(&i), "docker", s, &p).unwrap();
        assert_eq!(e.action, "container_start");
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.fields["posture"], json!(["host_pid"]));
        assert_eq!(
            (e.fields["host_pid"].as_bool(), e.fields["privileged"].as_bool(), e.fields["host_network"].as_bool()),
            (Some(true), Some(false), Some(false))
        );
        assert_eq!(e.fields["cap_add"], json!([]));
        assert_eq!(e.fields["mounts"], json!([]));
        assert_eq!(e.fields["name"], "web");
        assert_eq!(e.fields["image"], "nginx:1");
        let destroy = json!({"Type": "container", "Action": "destroy", "Actor": {"ID": "abc", "Attributes": {"name": "web"}}});
        assert_eq!(map_engine_event(&destroy, None, "docker", s, &p).unwrap().action, "container_destroy");
        assert_eq!(e.fields["command"], "nginx -g daemon off;");
        assert_eq!(e.ts.timestamp_subsec_nanos(), 123456789);
        let exec = json!({"Type": "container", "Action": "exec_start: sh -c id", "Actor": {"ID": "abcdef1234567890", "Attributes": {"name": "web", "execID": "e1", "image": "nginx:1"}}, "time": 1700000001});
        let e = map_engine_event(&exec, None, "docker", s, &p).unwrap();
        assert_eq!(e.action, "container_exec");
        assert_eq!(e.process.as_ref().unwrap().cmdline.as_deref(), Some("sh -c id"));
        assert_eq!(e.process.as_ref().unwrap().container_id.as_deref(), Some("abcdef1234567890"));
        let die = json!({"Type": "container", "Action": "die", "Actor": {"ID": "abc", "Attributes": {"exitCode": "137", "name": "web"}}, "time": 1700000002});
        let e = map_engine_event(&die, None, "docker", s, &p).unwrap();
        assert_eq!((e.action.as_str(), e.outcome), ("container_stop", Outcome::Failure));
        assert_eq!(e.fields["exit_code"], 137);
        let stop = json!({"Type": "container", "Action": "stop", "Actor": {"ID": "abc", "Attributes": {}}});
        assert!(map_engine_event(&stop, None, "docker", s, &p).is_none(), "die is authoritative, stop/kill skipped");
        let np = PrivacyPolicy { collect_cmdline: false, ..Default::default() };
        let e = map_engine_event(&exec, None, "docker", s, &np).unwrap();
        assert!(e.process.as_ref().unwrap().cmdline.is_none() && !e.message.contains("sh -c"));
    }
}
