//! Own-process CPU and memory measurement for `AgentHealth` and footprint
//! reports.

use std::time::Instant;

/// Samples CPU time between calls.
#[derive(Debug)]
pub struct ProcStats {
    last: Option<(Instant, f64)>,
}

impl Default for ProcStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcStats {
    pub fn new() -> Self {
        let mut s = ProcStats { last: None };
        s.last = cpu_seconds().map(|c| (Instant::now(), c));
        s
    }

    /// (CPU % of one core since the previous call, resident bytes).
    pub fn sample(&mut self) -> (f32, u64) {
        let now = Instant::now();
        let cpu = cpu_seconds();
        let pct = match (self.last, cpu) {
            (Some((t0, c0)), Some(c1)) => {
                let wall = now.duration_since(t0).as_secs_f64();
                if wall > 0.0 { ((c1 - c0) / wall * 100.0).max(0.0) as f32 } else { 0.0 }
            }
            _ => 0.0,
        };
        if let Some(c) = cpu {
            self.last = Some((now, c));
        }
        (pct, rss_bytes())
    }
}

/// Total user+system CPU seconds consumed by this process.
pub fn cpu_seconds() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        // Fields after the parenthesised comm; utime/stime are fields 14/15.
        let rest = &stat[stat.rfind(')')? + 2..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        let utime: f64 = f.get(11)?.parse().ok()?;
        let stime: f64 = f.get(12)?.parse().ok()?;
        // USER_HZ is 100 on every mainstream Linux configuration.
        Some((utime + stime) / 100.0)
    }
    #[cfg(windows)]
    {
        crate::winsec::process_cpu_and_rss().map(|(t, _)| t as f64 / 1e7)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// Resident set size of this process in bytes.
pub fn rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
            .map(|pages| pages * 4096)
            .unwrap_or(0)
    }
    #[cfg(windows)]
    {
        crate::winsec::process_cpu_and_rss().map(|(_, r)| r).unwrap_or(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_something() {
        let mut s = ProcStats::new();
        let mut x = 0u64;
        for i in 0..3_000_000u64 {
            x = x.wrapping_add(i * i);
        }
        std::hint::black_box(x);
        let (cpu, rss) = s.sample();
        assert!(rss > 1024 * 1024, "rss {rss}");
        assert!(cpu >= 0.0);
        assert!(cpu_seconds().is_some());
    }
}
