//! `agent.metrics` — host infrastructure metrics through `sysinfo`.
//!
//! One `category = metric`, `action = metrics_sample` event per interval
//! carrying `metrics[]`, plus edge-triggered `performance_anomaly`
//! application events when CPU / memory / swap / disk stay above a limit.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, MetricSample, ModuleKind, ModuleManifest, OsFamily,
    Outcome, ProbeEnv, Severity,
};
use serde::Deserialize;
use serde_json::json;
use sysinfo::{CpuRefreshKind, DiskRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessesToUpdate, System};

use crate::util::{self, GlobFilter};

/// Module id.
pub const ID: &str = "agent.metrics";

/// Typed settings of `agent.metrics`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsSettings {
    /// Sampling interval in seconds (1..=3600).
    pub interval_secs: u64,
    /// Also report per-core CPU usage.
    pub per_core: bool,
    /// Report per-mount disk usage.
    pub disks: bool,
    /// Report per-mount disk I/O rates where the OS provides them.
    pub disk_io: bool,
    /// Report per-interface network rates and errors.
    pub network: bool,
    /// Report the process count.
    pub processes: bool,
    /// File system types to skip (case-insensitive).
    pub exclude_fs_types: Vec<String>,
    /// Mount point globs to skip.
    pub exclude_mounts: Vec<String>,
    /// Interface name globs to skip.
    pub exclude_interfaces: Vec<String>,
    pub thresholds: Thresholds,
}

/// Optional alert thresholds; `null` disables one.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Thresholds {
    pub cpu_pct: Option<Threshold>,
    pub mem_pct: Option<Threshold>,
    pub swap_pct: Option<Threshold>,
    pub disk_pct: Option<Threshold>,
}

/// "Value above `limit` for `samples` consecutive samples" raises an alert;
/// it clears once the value drops below `clear_below` (default `limit - 5`).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub limit: f64,
    #[serde(default = "one")]
    pub samples: u32,
    #[serde(default)]
    pub clear_below: Option<f64>,
}

fn one() -> u32 {
    1
}

impl Default for MetricsSettings {
    fn default() -> Self {
        MetricsSettings {
            interval_secs: 60,
            per_core: false,
            disks: true,
            disk_io: true,
            network: true,
            processes: true,
            exclude_fs_types: [
                "tmpfs",
                "devtmpfs",
                "squashfs",
                "overlay",
                "proc",
                "sysfs",
                "cgroup",
                "cgroup2",
                "devpts",
                "autofs",
                "tracefs",
                "debugfs",
                "securityfs",
                "pstore",
                "bpf",
                "fusectl",
                "configfs",
                "mqueue",
                "hugetlbfs",
                "nsfs",
                "ramfs",
                "9p",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            exclude_mounts: ["/snap/**", "/proc/**", "/sys/**", "/dev/**", "/run/**", "/var/lib/docker/**"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            exclude_interfaces: ["lo", "lo0", "veth*", "docker*", "br-*", "virbr*", "Loopback*"].iter().map(|s| s.to_string()).collect(),
            thresholds: Thresholds {
                cpu_pct: Some(Threshold { limit: 95.0, samples: 5, clear_below: None }),
                mem_pct: Some(Threshold { limit: 95.0, samples: 3, clear_below: None }),
                swap_pct: None,
                disk_pct: Some(Threshold { limit: 90.0, samples: 1, clear_below: None }),
            },
        }
    }
}

impl MetricsSettings {
    fn validate(&self) -> Result<(), CollectorError> {
        if !(1..=3600).contains(&self.interval_secs) {
            return Err(util::config_err(ID, "interval_secs must be between 1 and 3600"));
        }
        for (name, t) in [
            ("cpu_pct", self.thresholds.cpu_pct),
            ("mem_pct", self.thresholds.mem_pct),
            ("swap_pct", self.thresholds.swap_pct),
            ("disk_pct", self.thresholds.disk_pct),
        ] {
            if let Some(t) = t {
                if !(0.0..=100.0).contains(&t.limit) || t.samples == 0 {
                    return Err(util::config_err(ID, format!("thresholds.{name}: limit must be 0..=100 and samples >= 1")));
                }
                if let Some(c) = t.clear_below
                    && c > t.limit
                {
                    return Err(util::config_err(ID, format!("thresholds.{name}: clear_below must be <= limit")));
                }
            }
        }
        GlobFilter::new(&[], &self.exclude_mounts).map_err(|e| util::config_err(ID, format!("exclude_mounts: {e}")))?;
        GlobFilter::new(&[], &self.exclude_interfaces).map_err(|e| util::config_err(ID, format!("exclude_interfaces: {e}")))?;
        Ok(())
    }
}

/// Edge-triggered threshold tracker (one per metric key).
#[derive(Debug, Default)]
pub struct ThresholdTracker {
    above: HashMap<String, u32>,
    raised: HashMap<String, bool>,
}

/// Result of feeding a sample into the tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Raised,
    Cleared,
}

impl ThresholdTracker {
    pub fn observe(&mut self, key: &str, value: f64, t: &Threshold) -> Option<Transition> {
        let raised = self.raised.get(key).copied().unwrap_or(false);
        let clear = t.clear_below.unwrap_or((t.limit - 5.0).max(0.0));
        if value > t.limit {
            let n = self.above.entry(key.to_string()).or_default();
            *n = n.saturating_add(1);
            if !raised && *n >= t.samples {
                self.raised.insert(key.to_string(), true);
                return Some(Transition::Raised);
            }
        } else {
            self.above.insert(key.to_string(), 0);
            if raised && value < clear {
                self.raised.insert(key.to_string(), false);
                return Some(Transition::Cleared);
            }
        }
        None
    }
}

/// Bytes-per-second rate from a delta counter.
pub fn rate(delta: u64, elapsed: Duration) -> f64 {
    let s = elapsed.as_secs_f64();
    if s <= 0.0 { 0.0 } else { delta as f64 / s }
}

/// Percentage helper guarding against division by zero.
pub fn pct(used: u64, total: u64) -> f64 {
    if total == 0 { 0.0 } else { (used as f64 / total as f64 * 10000.0).round() / 100.0 }
}

fn sample(name: &str, value: f64, unit: &str, labels: &[(&str, &str)]) -> MetricSample {
    MetricSample {
        name: name.to_string(),
        value,
        unit: unit.to_string(),
        labels: labels.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>(),
    }
}

/// Owns the sysinfo handles between samples (lives on a blocking thread).
struct Sampler {
    sys: System,
    disks: Disks,
    nets: Networks,
    last: Instant,
    mount_filter: GlobFilter,
    iface_filter: GlobFilter,
}

impl Sampler {
    fn new(cfg: &MetricsSettings) -> Result<Self, CollectorError> {
        let mut sys = System::new();
        sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_cpu_usage());
        sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        let disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::everything());
        let nets = Networks::new_with_refreshed_list();
        Ok(Sampler {
            sys,
            disks,
            nets,
            last: Instant::now(),
            mount_filter: GlobFilter::new(&[], &cfg.exclude_mounts).map_err(|e| util::config_err(ID, e))?,
            iface_filter: GlobFilter::new(&[], &cfg.exclude_interfaces).map_err(|e| util::config_err(ID, e))?,
        })
    }

    fn mount_included(&self, cfg: &MetricsSettings, mount: &std::path::Path, fs: &str) -> bool {
        !cfg.exclude_fs_types.iter().any(|t| t.eq_ignore_ascii_case(fs)) && !self.mount_filter.excludes(mount)
    }

    fn sample(&mut self, cfg: &MetricsSettings) -> Vec<MetricSample> {
        let elapsed = self.last.elapsed();
        self.last = Instant::now();
        let mut out = Vec::new();

        self.sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_cpu_usage());
        out.push(sample("cpu.usage_pct", round2(self.sys.global_cpu_usage() as f64), "percent", &[]));
        out.push(sample("cpu.count", self.sys.cpus().len() as f64, "count", &[]));
        if cfg.per_core {
            for (i, c) in self.sys.cpus().iter().enumerate() {
                let core = i.to_string();
                out.push(sample("cpu.core.usage_pct", round2(c.cpu_usage() as f64), "percent", &[("core", &core)]));
            }
        }
        if cfg!(not(windows)) {
            let la = System::load_average();
            out.push(sample("cpu.load1", la.one, "", &[]));
            out.push(sample("cpu.load5", la.five, "", &[]));
            out.push(sample("cpu.load15", la.fifteen, "", &[]));
        }

        self.sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        let total = self.sys.total_memory();
        let avail = self.sys.available_memory();
        let used = total.saturating_sub(avail);
        out.push(sample("mem.total_bytes", total as f64, "bytes", &[]));
        out.push(sample("mem.used_bytes", used as f64, "bytes", &[]));
        out.push(sample("mem.available_bytes", avail as f64, "bytes", &[]));
        out.push(sample("mem.used_pct", pct(used, total), "percent", &[]));
        let st = self.sys.total_swap();
        let su = self.sys.used_swap();
        out.push(sample("swap.total_bytes", st as f64, "bytes", &[]));
        out.push(sample("swap.used_bytes", su as f64, "bytes", &[]));
        out.push(sample("swap.used_pct", pct(su, st), "percent", &[]));

        if cfg.disks || cfg.disk_io {
            let kind = DiskRefreshKind::nothing().with_storage().with_io_usage();
            self.disks.refresh_specifics(true, kind);
            let mut seen = std::collections::HashSet::new();
            for d in self.disks.list() {
                let mount = d.mount_point();
                let fs = d.file_system().to_string_lossy();
                if !self.mount_included(cfg, mount, &fs) {
                    continue;
                }
                let m = mount.to_string_lossy().into_owned();
                if !seen.insert(m.clone()) {
                    continue;
                }
                let ro = if d.is_read_only() { "true" } else { "false" };
                let labels = [("mount", m.as_str()), ("fs", fs.as_ref())];
                if cfg.disks {
                    let total = d.total_space();
                    let used = total.saturating_sub(d.available_space());
                    out.push(sample("disk.total_bytes", total as f64, "bytes", &labels));
                    out.push(sample("disk.used_bytes", used as f64, "bytes", &labels));
                    out.push(sample("disk.used_pct", pct(used, total), "percent", &[labels[0], labels[1], ("read_only", ro)]));
                }
                if cfg.disk_io {
                    let u = d.usage();
                    if u.total_read_bytes > 0 || u.total_written_bytes > 0 {
                        out.push(sample("disk.read_bytes_per_sec", round2(rate(u.read_bytes, elapsed)), "bytes/s", &labels));
                        out.push(sample("disk.write_bytes_per_sec", round2(rate(u.written_bytes, elapsed)), "bytes/s", &labels));
                    }
                }
            }
        }

        if cfg.network {
            self.nets.refresh(true);
            let mut names: Vec<_> = self.nets.list().keys().cloned().collect();
            names.sort();
            for name in names {
                if self.iface_filter.excludes(std::path::Path::new(&name)) {
                    continue;
                }
                let Some(n) = self.nets.list().get(&name) else { continue };
                let l = [("iface", name.as_str())];
                out.push(sample("net.rx_bytes_per_sec", round2(rate(n.received(), elapsed)), "bytes/s", &l));
                out.push(sample("net.tx_bytes_per_sec", round2(rate(n.transmitted(), elapsed)), "bytes/s", &l));
                out.push(sample("net.rx_packets_per_sec", round2(rate(n.packets_received(), elapsed)), "packets/s", &l));
                out.push(sample("net.tx_packets_per_sec", round2(rate(n.packets_transmitted(), elapsed)), "packets/s", &l));
                out.push(sample("net.rx_errors", n.errors_on_received() as f64, "count", &l));
                out.push(sample("net.tx_errors", n.errors_on_transmitted() as f64, "count", &l));
            }
        }

        if cfg.processes {
            self.sys.refresh_processes_specifics(ProcessesToUpdate::All, true, sysinfo::ProcessRefreshKind::nothing());
            out.push(sample("process.count", self.sys.processes().len() as f64, "count", &[]));
        }
        out.push(sample("system.uptime_secs", System::uptime() as f64, "seconds", &[]));
        out
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// A disk that is raised already is raised again from here on: only then does
/// it stop programs.
const DISK_FULL: Threshold = Threshold { limit: 99.0, samples: 1, clear_below: Some(97.0) };

/// Compare samples against thresholds and build alert events.
fn threshold_events(tracker: &mut ThresholdTracker, cfg: &MetricsSettings, samples: &[MetricSample]) -> Vec<Event> {
    let mut evs = Vec::new();
    for s in samples {
        let (t, what) = match s.name.as_str() {
            "cpu.usage_pct" => (cfg.thresholds.cpu_pct, "CPU usage".to_string()),
            "mem.used_pct" => (cfg.thresholds.mem_pct, "memory usage".to_string()),
            "swap.used_pct" => (cfg.thresholds.swap_pct, "swap usage".to_string()),
            // a full read-only filesystem (images, squashfs, WSL kernel headers) cannot grow
            "disk.used_pct" if s.labels.get("read_only").is_some_and(|r| r == "true") => continue,
            "disk.used_pct" => (cfg.thresholds.disk_pct, format!("disk usage on {}", s.labels.get("mount").cloned().unwrap_or_default())),
            _ => continue,
        };
        let Some(t) = t else { continue };
        let key = format!("{}{:?}", s.name, s.labels);
        let mut transition = tracker.observe(&key, s.value, &t);
        if s.name == "disk.used_pct"
            && t.limit < DISK_FULL.limit
            && let Some(Transition::Raised) = tracker.observe(&format!("full {key}"), s.value, &DISK_FULL)
        {
            transition = Some(Transition::Raised);
        }
        let Some(tr) = transition else { continue };
        let mut ev = Event::new(ID, EventCategory::Application, "performance_anomaly")
            .field("metric", s.name.clone())
            .field("value", s.value)
            .field("limit", t.limit)
            .field("samples", t.samples)
            .field("labels", json!(s.labels))
            .tag("infrastructure");
        ev = match tr {
            Transition::Raised => ev
                .severity(if s.value >= 99.0 { Severity::High } else { Severity::Medium })
                .outcome(Outcome::Failure)
                .field("state", "raised")
                .message(format!("{what} {:.1}% above {:.1}% for {} sample(s)", s.value, t.limit, t.samples)),
            Transition::Cleared => ev
                .severity(Severity::Info)
                .outcome(Outcome::Success)
                .field("state", "cleared")
                .message(format!("{what} back to {:.1}% (limit {:.1}%)", s.value, t.limit)),
        };
        evs.push(ev);
    }
    evs
}

/// The `agent.metrics` collector.
#[derive(Debug, Default)]
pub struct MetricsCollector;

#[async_trait]
impl Collector for MetricsCollector {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new(
            ID,
            "Host metrics",
            env!("CARGO_PKG_VERSION"),
            ModuleKind::Agent,
            "CPU, load, memory, swap, disk usage and I/O, network rates and errors, process count and uptime, \
             with optional sustained-threshold alerts.",
        );
        m.platforms = vec![OsFamily::Windows, OsFamily::Linux];
        m.enabled_by_default = true;
        m.capabilities = [
            "metrics.cpu",
            "metrics.load",
            "metrics.memory",
            "metrics.disk",
            "metrics.disk_io",
            "metrics.network",
            "metrics.processes",
            "metrics.threshold_alerts",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        m.permissions = vec![];
        let threshold = json!({
            "type": ["object", "null"],
            "additionalProperties": false,
            "required": ["limit"],
            "properties": {
                "limit": {"type": "number", "minimum": 0, "maximum": 100, "description": "Percent"},
                "samples": {"type": "integer", "minimum": 1, "default": 1, "description": "Consecutive samples above the limit before alerting"},
                "clear_below": {"type": ["number", "null"], "minimum": 0, "maximum": 100, "description": "Clear when below (default limit - 5)"}
            }
        });
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "interval_secs": {"type": "integer", "minimum": 1, "maximum": 3600, "default": 60},
                "per_core": {"type": "boolean", "default": false},
                "disks": {"type": "boolean", "default": true},
                "disk_io": {"type": "boolean", "default": true},
                "network": {"type": "boolean", "default": true},
                "processes": {"type": "boolean", "default": true},
                "exclude_fs_types": {"type": "array", "items": {"type": "string"}},
                "exclude_mounts": {"type": "array", "items": {"type": "string"}, "description": "Mount point globs"},
                "exclude_interfaces": {"type": "array", "items": {"type": "string"}, "description": "Interface name globs"},
                "thresholds": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {"cpu_pct": threshold, "mem_pct": threshold, "swap_pct": threshold, "disk_pct": threshold}
                }
            }
        });
        let d = MetricsSettings::default();
        m.default_settings = json!({
            "interval_secs": d.interval_secs,
            "per_core": d.per_core,
            "disks": d.disks,
            "disk_io": d.disk_io,
            "network": d.network,
            "processes": d.processes,
            "exclude_fs_types": d.exclude_fs_types,
            "exclude_mounts": d.exclude_mounts,
            "exclude_interfaces": d.exclude_interfaces,
            "thresholds": {
                "cpu_pct": {"limit": 95.0, "samples": 5},
                "mem_pct": {"limit": 95.0, "samples": 3},
                "swap_pct": null,
                "disk_pct": {"limit": 90.0, "samples": 1}
            }
        });
        m.docs = DOCS.to_string();
        m
    }

    async fn probe(&self, env: &ProbeEnv) -> Vec<Capability> {
        let cfg: MetricsSettings = util::parse_settings(ID, &env.settings).unwrap_or_default();
        let (disk_count, io_seen, iface_count) = tokio::task::spawn_blocking(|| {
            let mut disks = Disks::new_with_refreshed_list_specifics(DiskRefreshKind::everything());
            disks.refresh_specifics(true, DiskRefreshKind::nothing().with_io_usage());
            let io = disks.list().iter().any(|d| d.usage().total_read_bytes > 0 || d.usage().total_written_bytes > 0);
            let nets = Networks::new_with_refreshed_list();
            (disks.list().len(), io, nets.list().len())
        })
        .await
        .unwrap_or((0, false, 0));
        let mech = "sysinfo";
        let mut caps = vec![
            Capability::supported("metrics.cpu", mech),
            if cfg!(windows) {
                Capability::unavailable("metrics.load", "Windows has no load average")
            } else {
                Capability::supported("metrics.load", mech)
            },
            Capability::supported("metrics.memory", mech),
            if disk_count > 0 {
                Capability::supported("metrics.disk", mech)
            } else {
                Capability::limited("metrics.disk", mech, "the OS reported no mounted disks")
            },
            if io_seen {
                Capability::supported("metrics.disk_io", mech)
            } else {
                Capability::limited(
                    "metrics.disk_io",
                    mech,
                    "the OS reported no per-disk I/O counters for the listed disks; disk I/O rates are omitted",
                )
            },
            if iface_count > 0 {
                Capability::supported("metrics.network", mech)
            } else {
                Capability::limited("metrics.network", mech, "no network interfaces reported")
            },
            Capability::supported("metrics.processes", mech),
            Capability::supported("metrics.threshold_alerts", "edge-triggered"),
        ];
        if !cfg.disk_io {
            caps.retain(|c| c.id != "metrics.disk_io");
            caps.push(Capability::unavailable("metrics.disk_io", "disabled by settings (disk_io = false)"));
        }
        caps
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let cfg: MetricsSettings = util::parse_settings(ID, &ctx.settings)?;
        cfg.validate()?;
        let interval = Duration::from_secs(cfg.interval_secs);
        let c2 = cfg.clone();
        let mut sampler = tokio::task::spawn_blocking(move || Sampler::new(&c2)).await.map_err(CollectorError::other)??;
        let mut tracker = ThresholdTracker::default();
        ctx.health.healthy();
        // Short first wait so the first sample has a meaningful CPU delta.
        let mut wait = interval.min(Duration::from_secs(2)).max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        loop {
            if util::sleep_or_cancel(&ctx.cancel, wait).await {
                return Ok(());
            }
            wait = interval;
            let c2 = cfg.clone();
            let (s, samples) = tokio::task::spawn_blocking(move || {
                let v = sampler.sample(&c2);
                (sampler, v)
            })
            .await
            .map_err(CollectorError::other)?;
            sampler = s;
            let alerts = threshold_events(&mut tracker, &cfg, &samples);
            let n = samples.len();
            let mut ev = Event::new(ID, EventCategory::Metric, "metrics_sample").message(format!("{n} metric samples"));
            ev.metrics = samples;
            ctx.sink.emit(ev).await?;
            for a in alerts {
                ctx.sink.emit(a).await?;
            }
        }
    }
}

const DOCS: &str = r#"# Host metrics (`agent.metrics`)

Samples host utilisation every `interval_secs` through the cross-platform
`sysinfo` crate and emits one `category = metric`, `action = metrics_sample`
event with `metrics[]`:

| metric | unit | labels |
|---|---|---|
| `cpu.usage_pct`, `cpu.count`, `cpu.core.usage_pct` (`per_core`) | percent / count | `core` |
| `cpu.load1`, `cpu.load5`, `cpu.load15` (Linux only) | | |
| `mem.total_bytes`, `mem.used_bytes`, `mem.available_bytes`, `mem.used_pct` | bytes / percent | |
| `swap.total_bytes`, `swap.used_bytes`, `swap.used_pct` | bytes / percent | |
| `disk.total_bytes`, `disk.used_bytes`, `disk.used_pct` | bytes / percent | `mount`, `fs` (`disk.used_pct` also `read_only`; read-only mounts never raise disk alerts) |
| `disk.read_bytes_per_sec`, `disk.write_bytes_per_sec` (where the OS reports I/O) | bytes/s | `mount`, `fs` |
| `net.rx_bytes_per_sec`, `net.tx_bytes_per_sec`, `net.rx_packets_per_sec`, `net.tx_packets_per_sec` | per second | `iface` |
| `net.rx_errors`, `net.tx_errors` (since previous sample) | count | `iface` |
| `process.count`, `system.uptime_secs` | | |

`mem.used_bytes` is `total - available` (cache is not counted as used).

## Threshold alerts
`thresholds.cpu_pct|mem_pct|swap_pct|disk_pct = {limit, samples, clear_below}`.
When a value stays above `limit` for `samples` consecutive samples an
`application/performance_anomaly` event with `fields.state = "raised"` is
emitted **once**; when it drops below `clear_below` (default `limit - 5`) a
`fields.state = "cleared"` event follows. A disk raises a second time at 99 %.
The built-in rules `disk-almost-full` and `disk-full` make incidents of it. Set a threshold to `null` to disable.

## Requirements
No privileges. Load average is not available on Windows. Disk I/O rates are
emitted only for disks for which the OS reports I/O counters.
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_raises_again_when_it_is_full() {
        let cfg = MetricsSettings::default();
        let mut tr = ThresholdTracker::default();
        let mut at = |v: f64| -> Vec<String> {
            let s = [sample("disk.used_pct", v, "percent", &[("mount", "/")])];
            threshold_events(&mut tr, &cfg, &s).iter().map(|e| format!("{} {}", e.fields["state"].as_str().unwrap(), e.severity)).collect()
        };
        assert_eq!(at(91.0), ["raised medium"]);
        assert!(at(98.0).is_empty());
        assert_eq!(at(99.5), ["raised high"]);
        assert!(at(98.0).is_empty() && at(99.5).is_empty(), "no flood around the limit");
        assert_eq!(at(50.0), ["cleared info"]);
        assert_eq!(at(100.0), ["raised high"], "once, not twice");
    }

    #[test]
    fn threshold_state_machine() {
        let t = Threshold { limit: 90.0, samples: 2, clear_below: Some(80.0) };
        let mut tr = ThresholdTracker::default();
        let seq = [
            (95.0, None),
            (50.0, None), // reset of the consecutive counter
            (95.0, None),
            (96.0, Some(Transition::Raised)),
            (97.0, None), // no flooding
            (85.0, None), // between clear and limit: still raised
            (79.0, Some(Transition::Cleared)),
            (79.0, None),
        ];
        for (i, (v, want)) in seq.iter().enumerate() {
            assert_eq!(tr.observe("k", *v, &t), *want, "step {i}");
        }
    }

    #[test]
    fn rates_and_pct() {
        assert_eq!(rate(1000, Duration::from_secs(2)), 500.0);
        assert_eq!(rate(1000, Duration::ZERO), 0.0);
        assert_eq!(pct(1, 3), 33.33);
        assert_eq!(pct(1, 0), 0.0);
    }

    #[test]
    fn defaults_parse_strictly() {
        let m = MetricsCollector.manifest();
        m.validate().unwrap();
        let s: MetricsSettings = util::parse_settings(ID, &m.default_settings).unwrap();
        s.validate().unwrap();
        assert_eq!(s.thresholds.disk_pct.unwrap().limit, 90.0);
        assert!(s.thresholds.swap_pct.is_none());
        let bad = util::parse_settings::<MetricsSettings>(ID, &json!({"interval": 5})).unwrap_err();
        assert!(bad.to_string().contains("unknown field `interval`"), "{bad}");
        let s: MetricsSettings = util::parse_settings(ID, &json!({"interval_secs": 0})).unwrap();
        assert!(s.validate().is_err());
    }

    #[test]
    fn alert_events_are_edge_triggered() {
        let mut cfg = MetricsSettings::default();
        cfg.thresholds.disk_pct = Some(Threshold { limit: 50.0, samples: 1, clear_below: None });
        let mut tr = ThresholdTracker::default();
        let s = |v| vec![sample("disk.used_pct", v, "percent", &[("mount", "/")])];
        let e1 = threshold_events(&mut tr, &cfg, &s(60.0));
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].action, "performance_anomaly");
        assert_eq!(e1[0].fields["state"], "raised");
        assert!(threshold_events(&mut tr, &cfg, &s(70.0)).is_empty());
        let e3 = threshold_events(&mut tr, &cfg, &s(10.0));
        assert_eq!(e3[0].fields["state"], "cleared");
    }
}
