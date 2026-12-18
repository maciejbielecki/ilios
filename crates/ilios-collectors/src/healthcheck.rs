//! `agent.healthcheck` — application availability monitoring.
//!
//! Runs configured `http`, `tcp` and `process` checks, each on its own
//! interval with its own timeout, and emits state-change events
//! (`health_failed` / `health_ok`, plus `api_unavailable` for HTTP API
//! checks), `app_restart` when a watched process restarts, per-check latency
//! metrics, and `performance_anomaly` when latency deviates strongly from the
//! check's own rolling baseline. There is deliberately no "run a command"
//! check type.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, MetricSample, ModuleKind, ModuleManifest, OsFamily,
    Outcome, ProbeEnv, ProcessInfo, Severity,
};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;
use tokio::task::JoinSet;

use crate::util;

/// Module id.
pub const ID: &str = "agent.healthcheck";

/// Check type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckType {
    Http,
    Tcp,
    Process,
}

/// One check (flat; fields not relevant to the type are rejected).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: CheckType,
    #[serde(default = "d_interval")]
    pub interval_secs: u64,
    #[serde(default = "d_timeout")]
    pub timeout_ms: u64,
    /// Consecutive failures before the check is reported failed.
    #[serde(default = "d_fail")]
    pub failure_threshold: u32,
    /// Consecutive successes before a failed check is reported healthy again.
    #[serde(default = "d_ok")]
    pub success_threshold: u32,
    // --- http
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    /// Accepted status codes (empty = any 2xx/3xx).
    #[serde(default)]
    pub expected_status: Vec<u16>,
    #[serde(default)]
    pub body_regex: Option<String>,
    #[serde(default)]
    pub tls_verify: Option<bool>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// HTTP API endpoint: also emit `api_unavailable` when it fails.
    #[serde(default)]
    pub api: Option<bool>,
    #[serde(default)]
    pub follow_redirects: Option<bool>,
    // --- tcp
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    // --- process
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub min_count: Option<u32>,
}

fn d_interval() -> u64 {
    30
}
fn d_timeout() -> u64 {
    5000
}
fn d_fail() -> u32 {
    2
}
fn d_ok() -> u32 {
    1
}

/// Latency anomaly detection against a rolling baseline.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AnomalySettings {
    pub enabled: bool,
    /// Number of recent successful samples forming the baseline.
    pub window: usize,
    /// Samples needed before anomalies are reported.
    pub min_samples: usize,
    /// Latency must exceed `mean * factor` ...
    pub factor: f64,
    /// ... and `mean + z_score * stddev` ...
    pub z_score: f64,
    /// ... and this absolute value in milliseconds.
    pub min_latency_ms: f64,
}

impl Default for AnomalySettings {
    fn default() -> Self {
        AnomalySettings { enabled: true, window: 30, min_samples: 10, factor: 3.0, z_score: 4.0, min_latency_ms: 100.0 }
    }
}

/// Typed settings of `agent.healthcheck`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HealthSettings {
    pub checks: Vec<CheckSpec>,
    pub latency_anomaly: AnomalySettings,
    /// Emit one `metric` event per check run (`app.check.latency_ms`, `app.check.up`).
    pub emit_metrics: bool,
}

impl Default for HealthSettings {
    fn default() -> Self {
        HealthSettings { checks: Vec::new(), latency_anomaly: AnomalySettings::default(), emit_metrics: true }
    }
}

impl CheckSpec {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("name must not be empty".into());
        }
        if !(1..=86_400).contains(&self.interval_secs) {
            return Err("interval_secs must be between 1 and 86400".into());
        }
        if !(1..=120_000).contains(&self.timeout_ms) {
            return Err("timeout_ms must be between 1 and 120000".into());
        }
        if self.failure_threshold == 0 || self.success_threshold == 0 {
            return Err("failure_threshold and success_threshold must be >= 1".into());
        }
        let http_fields = self.url.is_some()
            || self.method.is_some()
            || !self.expected_status.is_empty()
            || self.body_regex.is_some()
            || self.tls_verify.is_some()
            || !self.headers.is_empty()
            || self.api.is_some()
            || self.follow_redirects.is_some();
        let tcp_fields = self.host.is_some() || self.port.is_some();
        let proc_fields = self.process_name.is_some() || self.min_count.is_some();
        match self.kind {
            CheckType::Http => {
                if tcp_fields || proc_fields {
                    return Err(
                        "only url/method/expected_status/body_regex/tls_verify/headers/api/follow_redirects apply to http checks".into()
                    );
                }
                let url = self.url.as_deref().ok_or("http checks require url")?;
                let u = reqwest::Url::parse(url).map_err(|e| format!("invalid url: {e}"))?;
                if !matches!(u.scheme(), "http" | "https") {
                    return Err("url must use http or https".into());
                }
                if let Some(m) = &self.method
                    && !matches!(m.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
                {
                    return Err("method must be GET, HEAD or OPTIONS".into());
                }
                if let Some(r) = &self.body_regex {
                    Regex::new(r).map_err(|e| format!("invalid body_regex: {e}"))?;
                }
                for s in &self.expected_status {
                    if !(100..=599).contains(s) {
                        return Err(format!("invalid expected_status {s}"));
                    }
                }
                for (k, v) in &self.headers {
                    reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| format!("header {k:?}: {e}"))?;
                    reqwest::header::HeaderValue::from_str(v).map_err(|_| format!("header {k:?}: invalid value"))?;
                }
            }
            CheckType::Tcp => {
                if http_fields || proc_fields {
                    return Err("only host/port apply to tcp checks".into());
                }
                if self.host.as_deref().is_none_or(|h| h.trim().is_empty()) || self.port.is_none() {
                    return Err("tcp checks require host and port".into());
                }
            }
            CheckType::Process => {
                if http_fields || tcp_fields {
                    return Err("only process_name/min_count apply to process checks".into());
                }
                if self.process_name.as_deref().is_none_or(|p| p.trim().is_empty()) {
                    return Err("process checks require process_name".into());
                }
            }
        }
        Ok(())
    }

    fn target(&self) -> String {
        match self.kind {
            CheckType::Http => self.url.clone().unwrap_or_default(),
            CheckType::Tcp => format!("{}:{}", self.host.as_deref().unwrap_or(""), self.port.unwrap_or(0)),
            CheckType::Process => self.process_name.clone().unwrap_or_default(),
        }
    }
}

impl HealthSettings {
    fn validate(&self) -> Result<(), CollectorError> {
        let mut names = BTreeSet::new();
        for (i, c) in self.checks.iter().enumerate() {
            c.validate().map_err(|e| util::config_err(ID, format!("checks[{i}] ({:?}): {e}", c.name)))?;
            if !names.insert(c.name.clone()) {
                return Err(util::config_err(ID, format!("checks[{i}]: duplicate name {:?}", c.name)));
            }
        }
        let a = &self.latency_anomaly;
        if a.window < 2 || a.min_samples < 2 || a.min_samples > a.window || a.factor < 1.0 || a.z_score < 0.0 {
            return Err(util::config_err(ID, "latency_anomaly: need window >= min_samples >= 2, factor >= 1, z_score >= 0"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// State machines
// ---------------------------------------------------------------------------

/// Reported status of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Up,
    Down,
}

/// Debounced up/down state.
#[derive(Debug)]
pub struct CheckState {
    pub status: Status,
    fails: u32,
    oks: u32,
}

impl Default for CheckState {
    fn default() -> Self {
        CheckState { status: Status::Unknown, fails: 0, oks: 0 }
    }
}

impl CheckState {
    /// Feed one result; returns the new status when it changed.
    pub fn observe(&mut self, ok: bool, fail_threshold: u32, ok_threshold: u32) -> Option<Status> {
        if ok {
            self.oks += 1;
            self.fails = 0;
            let need = if self.status == Status::Down { ok_threshold } else { 1 };
            if self.status != Status::Up && self.oks >= need {
                self.status = Status::Up;
                return Some(Status::Up);
            }
        } else {
            self.fails += 1;
            self.oks = 0;
            if self.status != Status::Down && self.fails >= fail_threshold {
                self.status = Status::Down;
                return Some(Status::Down);
            }
        }
        None
    }
}

/// Rolling latency baseline with edge-triggered anomaly detection.
#[derive(Debug, Default)]
pub struct LatencyBaseline {
    samples: VecDeque<f64>,
    pub anomalous: bool,
}

/// Anomaly transition.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Anomaly {
    Started { mean: f64, stddev: f64 },
    Ended,
}

impl LatencyBaseline {
    pub fn observe(&mut self, ms: f64, cfg: &AnomalySettings) -> Option<Anomaly> {
        let n = self.samples.len();
        let (mean, sd) = if n == 0 {
            (0.0, 0.0)
        } else {
            let mean = self.samples.iter().sum::<f64>() / n as f64;
            let var = self.samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
            (mean, var.sqrt())
        };
        let is_anom =
            cfg.enabled && n >= cfg.min_samples && ms > mean * cfg.factor && ms > mean + cfg.z_score * sd && ms > cfg.min_latency_ms;
        let out = match (is_anom, self.anomalous) {
            (true, false) => Some(Anomaly::Started { mean, stddev: sd }),
            (false, true) => Some(Anomaly::Ended),
            _ => None,
        };
        self.anomalous = is_anom;
        if !is_anom {
            // anomalies are kept out of the baseline
            self.samples.push_back(ms);
            while self.samples.len() > cfg.window {
                self.samples.pop_front();
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

/// Outcome of one check execution.
#[derive(Debug, Clone, Default)]
pub struct Outcome1 {
    pub ok: bool,
    pub latency_ms: f64,
    pub error: Option<String>,
    pub status_code: Option<u16>,
    /// Process check: (pid, start time) of matching processes.
    pub processes: BTreeSet<(u32, u64)>,
}

struct HttpProbe {
    client: reqwest::Client,
    method: reqwest::Method,
    body_re: Option<Regex>,
}

const MAX_BODY: usize = 1024 * 1024;

async fn run_http(spec: &CheckSpec, p: &HttpProbe) -> Outcome1 {
    let start = Instant::now();
    let url = spec.url.clone().unwrap_or_default();
    let mut o = Outcome1::default();
    match p.client.request(p.method.clone(), &url).send().await {
        Ok(mut resp) => {
            let code = resp.status().as_u16();
            o.status_code = Some(code);
            let status_ok = if spec.expected_status.is_empty() { (200..400).contains(&code) } else { spec.expected_status.contains(&code) };
            let mut body_ok = true;
            if let Some(re) = &p.body_re {
                let mut body = Vec::new();
                loop {
                    match resp.chunk().await {
                        Ok(Some(c)) => {
                            body.extend_from_slice(&c);
                            if body.len() >= MAX_BODY {
                                body.truncate(MAX_BODY);
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            o.error = Some(format!("reading body: {e}"));
                            body_ok = false;
                            break;
                        }
                    }
                }
                if body_ok && !re.is_match(&String::from_utf8_lossy(&body)) {
                    body_ok = false;
                    o.error = Some("body does not match body_regex".into());
                }
            }
            if !status_ok {
                o.error = Some(format!("unexpected status {code}"));
            }
            o.ok = status_ok && body_ok;
        }
        Err(e) => {
            o.error = Some(if e.is_timeout() {
                format!("timeout after {} ms", spec.timeout_ms)
            } else if e.is_connect() {
                format!("connection failed: {}", error_chain(&e))
            } else {
                error_chain(&e)
            });
        }
    }
    o.latency_ms = start.elapsed().as_secs_f64() * 1000.0;
    o
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    util::truncate(&s, 500)
}

async fn run_tcp(spec: &CheckSpec) -> Outcome1 {
    let start = Instant::now();
    let host = spec.host.clone().unwrap_or_default();
    let port = spec.port.unwrap_or(0);
    let mut o = Outcome1::default();
    let fut = tokio::net::TcpStream::connect((host.as_str(), port));
    match tokio::time::timeout(Duration::from_millis(spec.timeout_ms), fut).await {
        Ok(Ok(_s)) => o.ok = true,
        Ok(Err(e)) => o.error = Some(format!("connect failed: {e}")),
        Err(_) => o.error = Some(format!("timeout after {} ms", spec.timeout_ms)),
    }
    o.latency_ms = start.elapsed().as_secs_f64() * 1000.0;
    o
}

fn name_matches(proc_name: &str, wanted: &str) -> bool {
    if cfg!(windows) {
        let p = proc_name.to_ascii_lowercase();
        let w = wanted.to_ascii_lowercase();
        p == w || p.strip_suffix(".exe") == Some(w.as_str()) || w.strip_suffix(".exe") == Some(p.as_str())
    } else {
        proc_name == wanted
    }
}

/// Match by process name or executable file name. Linux truncates the
/// process name (`comm`) to 15 bytes, so the executable name is the reliable
/// match there; the truncated prefix is accepted when the executable path is
/// not readable (other users' processes without privileges).
fn process_matches(p: &sysinfo::Process, wanted: &str) -> bool {
    let name = p.name().to_string_lossy();
    if name_matches(&name, wanted) {
        return true;
    }
    if let Some(exe) = p.exe().and_then(|e| e.file_name()) {
        return name_matches(&exe.to_string_lossy(), wanted);
    }
    cfg!(target_os = "linux") && name.len() == 15 && wanted.len() > 15 && wanted.starts_with(name.as_ref())
}

async fn run_process(spec: &CheckSpec, sys: &mut Option<sysinfo::System>) -> Outcome1 {
    let start = Instant::now();
    let wanted = spec.process_name.clone().unwrap_or_default();
    let mut s = sys.take().unwrap_or_default();
    let (s, procs) = tokio::task::spawn_blocking(move || {
        s.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
        );
        let set: BTreeSet<(u32, u64)> = s
            .processes()
            .values()
            .filter(|p| p.thread_kind().is_none() && process_matches(p, &wanted))
            .map(|p| (p.pid().as_u32(), p.start_time()))
            .collect();
        (s, set)
    })
    .await
    .unwrap_or_default();
    *sys = Some(s);
    let min = spec.min_count.unwrap_or(1) as usize;
    let mut o = Outcome1 { ok: procs.len() >= min, processes: procs, ..Default::default() };
    if !o.ok {
        o.error = Some(format!("{} matching process(es) running, at least {min} required", o.processes.len()));
    }
    o.latency_ms = start.elapsed().as_secs_f64() * 1000.0;
    o
}

// ---------------------------------------------------------------------------
// Event construction
// ---------------------------------------------------------------------------

fn base(spec: &CheckSpec, action: &str) -> Event {
    Event::new(ID, EventCategory::Application, action)
        .field("check", spec.name.clone())
        .field(
            "check_type",
            match spec.kind {
                CheckType::Http => "http",
                CheckType::Tcp => "tcp",
                CheckType::Process => "process",
            },
        )
        .field("target", spec.target())
}

fn result_fields(mut ev: Event, o: &Outcome1) -> Event {
    ev = ev.field("latency_ms", (o.latency_ms * 100.0).round() / 100.0);
    if let Some(c) = o.status_code {
        ev = ev.field("status_code", c);
    }
    if let Some(e) = &o.error {
        ev = ev.field("error", e.clone());
    }
    ev
}

/// Events for one result (pure; used by the runner and tests).
pub fn events_for(
    spec: &CheckSpec,
    state: &mut CheckState,
    baseline: &mut LatencyBaseline,
    prev_procs: &mut Option<BTreeSet<(u32, u64)>>,
    o: &Outcome1,
    anomaly: &AnomalySettings,
    emit_metrics: bool,
) -> Vec<Event> {
    let mut evs = Vec::new();
    let was = state.status;
    if let Some(new) = state.observe(o.ok, spec.failure_threshold, spec.success_threshold) {
        match new {
            Status::Down => {
                let why = o.error.clone().unwrap_or_else(|| "check failed".into());
                evs.push(
                    result_fields(base(spec, "health_failed"), o)
                        .severity(Severity::Medium)
                        .outcome(Outcome::Failure)
                        .field("consecutive_failures", spec.failure_threshold)
                        .message(format!("health check {:?} failed: {why}", spec.name)),
                );
                if spec.kind == CheckType::Http && spec.api == Some(true) {
                    evs.push(
                        result_fields(base(spec, "api_unavailable"), o)
                            .severity(Severity::High)
                            .outcome(Outcome::Failure)
                            .message(format!("API {} unavailable: {why}", spec.target())),
                    );
                }
            }
            Status::Up => {
                let recovered = was == Status::Down;
                evs.push(
                    result_fields(base(spec, "health_ok"), o)
                        .severity(Severity::Info)
                        .outcome(Outcome::Success)
                        .field("recovered", recovered)
                        .message(if recovered {
                            format!("health check {:?} recovered", spec.name)
                        } else {
                            format!("health check {:?} is healthy", spec.name)
                        }),
                );
            }
            Status::Unknown => {}
        }
    }
    if spec.kind == CheckType::Process {
        if let Some(prev) = prev_procs.as_ref()
            && !prev.is_empty()
            && !o.processes.is_empty()
            && *prev != o.processes
        {
            let old: Vec<u32> = prev.difference(&o.processes).map(|p| p.0).collect();
            let new: Vec<u32> = o.processes.difference(prev).map(|p| p.0).collect();
            if !old.is_empty() && !new.is_empty() {
                evs.push(
                    base(spec, "app_restart")
                        .severity(Severity::Low)
                        .field("app", spec.process_name.clone().unwrap_or_default())
                        .field("old_pids", json!(old))
                        .field("new_pids", json!(new))
                        .process(ProcessInfo { pid: new.first().copied(), name: spec.process_name.clone(), ..Default::default() })
                        .message(format!("process {:?} restarted (pid {:?} -> {:?})", spec.target(), old, new)),
                );
            }
        }
        *prev_procs = Some(o.processes.clone());
    }
    if o.ok && spec.kind != CheckType::Process {
        match baseline.observe(o.latency_ms, anomaly) {
            Some(Anomaly::Started { mean, stddev }) => evs.push(
                base(spec, "performance_anomaly")
                    .severity(Severity::Low)
                    .outcome(Outcome::Failure)
                    .field("state", "raised")
                    .field("latency_ms", (o.latency_ms * 100.0).round() / 100.0)
                    .field("baseline_mean_ms", (mean * 100.0).round() / 100.0)
                    .field("baseline_stddev_ms", (stddev * 100.0).round() / 100.0)
                    .message(format!("latency of {:?} is {:.0} ms (baseline {:.0} ± {:.0} ms)", spec.name, o.latency_ms, mean, stddev)),
            ),
            Some(Anomaly::Ended) => evs.push(
                base(spec, "performance_anomaly")
                    .severity(Severity::Info)
                    .outcome(Outcome::Success)
                    .field("state", "cleared")
                    .field("latency_ms", (o.latency_ms * 100.0).round() / 100.0)
                    .message(format!("latency of {:?} back to normal", spec.name)),
            ),
            None => {}
        }
    }
    if emit_metrics {
        let labels: BTreeMap<String, String> = [("check".to_string(), spec.name.clone())].into();
        let mut ev = Event::new(ID, EventCategory::Metric, "metrics_sample").message(format!("check {}", spec.name));
        ev.metrics.push(MetricSample {
            name: "app.check.up".into(),
            value: if o.ok { 1.0 } else { 0.0 },
            unit: "".into(),
            labels: labels.clone(),
        });
        if spec.kind != CheckType::Process {
            ev.metrics.push(MetricSample {
                name: "app.check.latency_ms".into(),
                value: (o.latency_ms * 100.0).round() / 100.0,
                unit: "ms".into(),
                labels: labels.clone(),
            });
        } else {
            ev.metrics.push(MetricSample {
                name: "app.process.count".into(),
                value: o.processes.len() as f64,
                unit: "count".into(),
                labels,
            });
        }
        evs.push(ev);
    }
    evs
}

/// reqwest is built with `rustls-no-provider` and panics without a process
/// default provider: install ring (never aws-lc, CONTRIBUTING rule 1).
/// rustls 0.23.48 deprecated `ring::default_provider` (no post-quantum key
/// exchange); the workspace policy mandates ring regardless.
#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Err only means another thread won the race.
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

fn build_http(spec: &CheckSpec) -> Result<HttpProbe, CollectorError> {
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in &spec.headers {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| util::config_err(ID, e))?;
        let mut val = reqwest::header::HeaderValue::from_str(v).map_err(|e| util::config_err(ID, e))?;
        val.set_sensitive(true);
        headers.insert(name, val);
    }
    let redirect =
        if spec.follow_redirects.unwrap_or(true) { reqwest::redirect::Policy::limited(5) } else { reqwest::redirect::Policy::none() };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(spec.timeout_ms))
        .connect_timeout(Duration::from_millis(spec.timeout_ms))
        .redirect(redirect)
        .default_headers(headers)
        .user_agent(concat!("ilios-agent-healthcheck/", env!("CARGO_PKG_VERSION")))
        .tls_danger_accept_invalid_certs(!spec.tls_verify.unwrap_or(true))
        .build()
        .map_err(|e| CollectorError::Other(format!("{ID}: cannot build HTTP client: {e}")))?;
    let method = reqwest::Method::from_bytes(spec.method.as_deref().unwrap_or("GET").to_ascii_uppercase().as_bytes())
        .map_err(|e| util::config_err(ID, e))?;
    let body_re = spec.body_regex.as_deref().map(Regex::new).transpose().map_err(|e| util::config_err(ID, e))?;
    Ok(HttpProbe { client, method, body_re })
}

async fn check_loop(spec: CheckSpec, anomaly: AnomalySettings, emit_metrics: bool, ctx: CollectorContext) -> Result<(), CollectorError> {
    let http = if spec.kind == CheckType::Http { Some(build_http(&spec)?) } else { None };
    let mut state = CheckState::default();
    let mut baseline = LatencyBaseline::default();
    let mut prev = None;
    let mut sys = None;
    let interval = Duration::from_secs(spec.interval_secs);
    loop {
        let started = Instant::now();
        let fut = async {
            match spec.kind {
                CheckType::Http => match &http {
                    Some(p) => run_http(&spec, p).await,
                    None => Outcome1::default(),
                },
                CheckType::Tcp => run_tcp(&spec).await,
                CheckType::Process => run_process(&spec, &mut sys).await,
            }
        };
        let o = tokio::select! {
            _ = ctx.cancel.cancelled() => return Ok(()),
            o = fut => o,
        };
        for ev in events_for(&spec, &mut state, &mut baseline, &mut prev, &o, &anomaly, emit_metrics) {
            ctx.sink.emit(ev).await?;
        }
        let wait = interval.saturating_sub(started.elapsed());
        if util::sleep_or_cancel(&ctx.cancel, wait).await {
            return Ok(());
        }
    }
}

/// The `agent.healthcheck` collector.
#[derive(Debug, Default)]
pub struct HealthcheckCollector;

#[async_trait]
impl Collector for HealthcheckCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Application health checks",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "HTTP(S), TCP and process availability checks with state-change events, restart detection, latency \
             metrics and latency anomaly detection.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.capabilities = ["health.http", "health.tcp", "health.process", "health.latency_anomaly"].iter().map(|s| s.to_string()).collect();
        m.permissions = vec!["net:outbound (to the checked endpoints)".into()];
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "emit_metrics": {"type": "boolean", "default": true},
                "latency_anomaly": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "enabled": {"type": "boolean", "default": true},
                        "window": {"type": "integer", "minimum": 2, "default": 30},
                        "min_samples": {"type": "integer", "minimum": 2, "default": 10},
                        "factor": {"type": "number", "minimum": 1, "default": 3.0},
                        "z_score": {"type": "number", "minimum": 0, "default": 4.0},
                        "min_latency_ms": {"type": "number", "minimum": 0, "default": 100}
                    }
                },
                "checks": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name", "type"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "type": {"type": "string", "enum": ["http", "tcp", "process"]},
                            "interval_secs": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 30},
                            "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 120000, "default": 5000},
                            "failure_threshold": {"type": "integer", "minimum": 1, "default": 2},
                            "success_threshold": {"type": "integer", "minimum": 1, "default": 1},
                            "url": {"type": "string", "description": "http: http:// or https:// URL"},
                            "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS"], "default": "GET"},
                            "expected_status": {"type": "array", "items": {"type": "integer", "minimum": 100, "maximum": 599}, "description": "empty = any 2xx/3xx"},
                            "body_regex": {"type": "string"},
                            "tls_verify": {"type": "boolean", "default": true},
                            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                            "api": {"type": "boolean", "default": false, "description": "also emit api_unavailable"},
                            "follow_redirects": {"type": "boolean", "default": true},
                            "host": {"type": "string", "description": "tcp"},
                            "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "tcp"},
                            "process_name": {"type": "string", "description": "process: exact name (.exe optional on Windows)"},
                            "min_count": {"type": "integer", "minimum": 1, "default": 1}
                        }
                    }
                }
            }
        });
        m.default_settings = json!({
            "checks": [],
            "emit_metrics": true,
            "latency_anomaly": {"enabled": true, "window": 30, "min_samples": 10, "factor": 3.0, "z_score": 4.0, "min_latency_ms": 100.0}
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: HealthSettings = match util::parse_settings(ID, &env.settings) {
            Ok(c) => c,
            Err(e) => return vec![Capability::unavailable("health.http", e.to_string())],
        };
        let has = |k: CheckType| cfg.checks.iter().any(|c| c.kind == k);
        let cap = |id: &str, k: CheckType, mech: &str| {
            if has(k) { Capability::supported(id, mech) } else { Capability::unavailable(id, "no check of this type configured") }
        };
        vec![
            cap("health.http", CheckType::Http, "reqwest+rustls"),
            cap("health.tcp", CheckType::Tcp, "tcp-connect"),
            cap("health.process", CheckType::Process, "sysinfo"),
            if cfg.latency_anomaly.enabled {
                Capability::supported("health.latency_anomaly", "rolling-baseline")
            } else {
                Capability::unavailable("health.latency_anomaly", "disabled by settings")
            },
        ]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: HealthSettings = util::parse_settings(ID, &ctx.settings)?;
        cfg.validate()?;
        ensure_crypto_provider();
        if cfg.checks.is_empty() {
            ctx.health.degraded("no checks configured");
            ctx.cancel.cancelled().await;
            return Ok(());
        }
        ctx.health.healthy();
        let mut set = JoinSet::new();
        for spec in cfg.checks.clone() {
            set.spawn(check_loop(spec, cfg.latency_anomaly.clone(), cfg.emit_metrics, ctx.clone()));
        }
        while let Some(r) = set.join_next().await {
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    set.abort_all();
                    return Err(e);
                }
                Err(e) => {
                    set.abort_all();
                    return Err(CollectorError::other(e));
                }
            }
        }
        Ok(())
    }
}

const DOCS: &str = r#"# Application health checks (`agent.healthcheck`)

Each entry in `checks` runs every `interval_secs` with its own `timeout_ms`:

* `http` — `url` (http/https), `method` (GET/HEAD/OPTIONS), `expected_status`
  (default any 2xx/3xx), `body_regex` (first 1 MiB of the body),
  `tls_verify` (default true; rustls with the OS trust store), `headers`
  (values are treated as sensitive and never logged), `follow_redirects`,
  `api = true` to additionally emit `api_unavailable`.
* `tcp` — `host` + `port`: a TCP connect.
* `process` — `process_name` (exact; `.exe` optional on Windows), `min_count`.

There is intentionally **no command-execution check type**.

**Events** (`category = application`): `health_failed` after
`failure_threshold` consecutive failures, `health_ok` on the first success and
after `success_threshold` successes following a failure
(`recovered = true`), `api_unavailable` for failed API checks,
`app_restart` when the (pid, start time) set of a watched process changes
while it keeps running, and `performance_anomaly` when a latency is above
`mean × factor`, above `mean + z_score × stddev` and above `min_latency_ms`
of the check's own rolling baseline (`window` samples, at least
`min_samples`); a `state = cleared` event follows when latency is normal again.
Fields (flat keys, as the built-in detection rules expect): `check` (check
name), `target`, `check_type`, `latency_ms`, `status_code`, `error`,
`consecutive_failures`, `recovered`, `baseline_mean_ms`/`baseline_stddev_ms`
(anomalies), and for `app_restart` `app` (process name), `old_pids`,
`new_pids`.
With `emit_metrics`, every run also emits a `metric` event with
`app.check.up`, `app.check.latency_ms` (or `app.process.count`) labelled
`check`.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: CheckType) -> CheckSpec {
        let mut s: CheckSpec = serde_json::from_value(json!({"name": "c", "type": "tcp", "host": "h", "port": 1})).unwrap();
        s.kind = kind;
        s
    }

    #[test]
    fn up_down_state_machine() {
        let mut st = CheckState::default();
        let seq = [
            (true, Some(Status::Up)),
            (false, None),
            (true, None),
            (false, None),
            (false, Some(Status::Down)),
            (false, None),
            (true, None),
            (true, Some(Status::Up)),
        ];
        for (i, (ok, want)) in seq.iter().enumerate() {
            assert_eq!(st.observe(*ok, 2, 2), *want, "step {i}");
        }
        let mut st = CheckState::default();
        assert_eq!(st.observe(false, 1, 1), Some(Status::Down));
    }

    #[test]
    fn latency_anomaly() {
        let cfg = AnomalySettings { min_samples: 5, window: 10, ..Default::default() };
        let mut b = LatencyBaseline::default();
        for v in [50.0, 52.0, 48.0, 51.0, 49.0] {
            assert_eq!(b.observe(v, &cfg), None);
        }
        assert!(matches!(b.observe(900.0, &cfg), Some(Anomaly::Started { .. })));
        assert_eq!(b.observe(950.0, &cfg), None, "edge triggered");
        assert_eq!(b.observe(55.0, &cfg), Some(Anomaly::Ended));
        // small absolute values never count
        let mut b = LatencyBaseline::default();
        for _ in 0..10 {
            b.observe(1.0, &cfg);
        }
        assert_eq!(b.observe(20.0, &cfg), None);
    }

    #[test]
    fn restart_detection() {
        let s = CheckSpec { process_name: Some("nginx".into()), host: None, port: None, ..spec(CheckType::Process) };
        let (mut st, mut bl, mut prev) = (CheckState::default(), LatencyBaseline::default(), None);
        let a = AnomalySettings::default();
        let o = |pids: &[(u32, u64)]| Outcome1 { ok: !pids.is_empty(), processes: pids.iter().copied().collect(), ..Default::default() };
        let e = events_for(&s, &mut st, &mut bl, &mut prev, &o(&[(10, 100)]), &a, false);
        assert_eq!(e[0].action, "health_ok");
        assert!(events_for(&s, &mut st, &mut bl, &mut prev, &o(&[(10, 100)]), &a, false).is_empty());
        let e = events_for(&s, &mut st, &mut bl, &mut prev, &o(&[(20, 200)]), &a, false);
        assert_eq!(e[0].action, "app_restart");
        assert_eq!(e[0].fields["new_pids"], json!([20]));
        assert_eq!(e[0].fields["app"], "nginx");
        assert_eq!(e[0].fields["check"], "c");
    }

    #[test]
    fn validation() {
        let m = HealthcheckCollector.manifest();
        m.validate().unwrap();
        let d: HealthSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        d.validate().unwrap();
        let bad = [
            json!({"checks": [{"name": "a", "type": "http"}]}),
            json!({"checks": [{"name": "a", "type": "http", "url": "ftp://x"}]}),
            json!({"checks": [{"name": "a", "type": "http", "url": "http://x", "method": "DELETE"}]}),
            json!({"checks": [{"name": "a", "type": "http", "url": "http://x", "port": 80}]}),
            json!({"checks": [{"name": "a", "type": "tcp", "host": "x"}]}),
            json!({"checks": [{"name": "a", "type": "process"}]}),
            json!({"checks": [{"name": "a", "type": "tcp", "host": "x", "port": 1}, {"name": "a", "type": "tcp", "host": "y", "port": 2}]}),
            json!({"checks": [{"name": "a", "type": "http", "url": "http://x", "body_regex": "("}]}),
        ];
        for b in bad {
            let s: HealthSettings = util::parse_settings(ID, &b).unwrap();
            assert!(s.validate().is_err(), "{b}");
        }
        assert!(util::parse_settings::<HealthSettings>(ID, &json!({"checks": [{"name": "a", "type": "command", "cmd": "rm"}]})).is_err());
        assert!(name_matches(if cfg!(windows) { "nginx.exe" } else { "nginx" }, "nginx"));
    }
}
