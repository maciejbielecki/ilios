//! `/proc` parsing: processes, users, cgroups (container ids), socket inodes.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use ilios_core::ProcessInfo;

use crate::util::user_name;

/// Fields of `/proc/<pid>/stat` we use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    /// Start time in clock ticks since boot.
    pub start_ticks: u64,
}

/// Parse `/proc/<pid>/stat`. `comm` may contain spaces and parentheses, so the
/// last `)` delimits it.
pub fn parse_stat(s: &str) -> Option<Stat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let pid = s[..open].trim().parse().ok()?;
    let comm = s[open + 1..close].to_string();
    let rest: Vec<&str> = s[close + 1..].split_whitespace().collect();
    // rest[0] = state (field 3), rest[1] = ppid (4), rest[19] = starttime (22)
    Some(Stat {
        pid,
        comm,
        state: rest.first()?.chars().next()?,
        ppid: rest.get(1)?.parse().ok()?,
        start_ticks: rest.get(19)?.parse().ok()?,
    })
}

/// Real and effective uid from `/proc/<pid>/status`.
pub fn parse_status_uids(s: &str) -> Option<(u32, u32)> {
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    let mut it = line.split_whitespace().skip(1);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Container id (64 hex chars) from `/proc/<pid>/cgroup` content: docker,
/// podman (libpod-), containerd (cri-containerd-), CRI-O (crio-) layouts.
pub fn container_id_from_cgroup(text: &str) -> Option<String> {
    for line in text.lines() {
        let path = line.rsplit(':').next().unwrap_or("");
        for seg in path.split('/').rev() {
            let seg = seg.trim_end_matches(".scope");
            let cand = seg.rsplit(['-', ':']).next().unwrap_or(seg);
            if cand.len() == 64 && cand.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                return Some(cand.to_string());
            }
        }
    }
    None
}

/// Join a NUL-separated `/proc/<pid>/cmdline`.
pub fn parse_cmdline(raw: &[u8]) -> Option<String> {
    let parts: Vec<String> = raw.split(|b| *b == 0).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).to_string()).collect();
    if parts.is_empty() { None } else { Some(parts.join(" ")) }
}

/// Boot time (seconds since the epoch) from `/proc/stat`.
pub fn boot_time() -> Option<i64> {
    fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime ")).and_then(|v| v.trim().parse().ok())
}

/// Clock ticks per second.
pub fn clk_tck() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 { v as u64 } else { 100 }
}

/// A process read from `/proc`, with the raw (not privacy-filtered) command line.
#[derive(Debug, Clone, PartialEq)]
pub struct Proc {
    pub info: ProcessInfo,
    pub start_ticks: u64,
    pub uid: u32,
    pub euid: u32,
}

/// Read one process. `None` when it vanished or is a kernel thread.
pub fn read_process(pid: u32, boot: Option<i64>, tck: u64) -> Option<Proc> {
    let base = Path::new("/proc").join(pid.to_string());
    let stat = parse_stat(&fs::read_to_string(base.join("stat")).ok()?)?;
    let (uid, euid) = parse_status_uids(&fs::read_to_string(base.join("status")).unwrap_or_default()).unwrap_or((u32::MAX, u32::MAX));
    let cmdline = fs::read(base.join("cmdline")).ok().and_then(|c| parse_cmdline(&c));
    let exe = fs::read_link(base.join("exe")).ok().map(|p| p.display().to_string());
    // Kernel threads have neither a command line nor an executable.
    if cmdline.is_none() && exe.is_none() && (stat.ppid == 2 || pid == 2) {
        return None;
    }
    let start_time = boot.and_then(|b| {
        DateTime::<Utc>::from_timestamp(b + (stat.start_ticks / tck) as i64, ((stat.start_ticks % tck) * (1_000_000_000 / tck)) as u32)
    });
    Some(Proc {
        info: ProcessInfo {
            pid: Some(pid),
            ppid: Some(stat.ppid),
            name: Some(stat.comm),
            exe,
            cmdline,
            cwd: fs::read_link(base.join("cwd")).ok().map(|p| p.display().to_string()),
            user: if uid == u32::MAX { None } else { user_name(uid).or_else(|| Some(uid.to_string())) },
            elevated: (euid != u32::MAX).then_some(euid == 0),
            start_time,
            container_id: fs::read_to_string(base.join("cgroup")).ok().and_then(|c| container_id_from_cgroup(&c)),
            ..Default::default()
        },
        start_ticks: stat.start_ticks,
        uid,
        euid,
    })
}

/// All numeric entries of `/proc`.
pub fn pids() -> Vec<u32> {
    fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok())).collect())
        .unwrap_or_default()
}

/// Snapshot of all user-space processes.
pub fn snapshot() -> Vec<Proc> {
    let boot = boot_time();
    let tck = clk_tck();
    pids().into_iter().filter_map(|p| read_process(p, boot, tck)).collect()
}

/// Map socket inode → pid by scanning `/proc/<pid>/fd`.
pub fn socket_inodes() -> HashMap<u64, u32> {
    let mut m = HashMap::new();
    for pid in pids() {
        let Ok(rd) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for e in rd.flatten() {
            if let Ok(t) = fs::read_link(e.path())
                && let Some(ino) =
                    t.to_str().and_then(|s| s.strip_prefix("socket:[")).and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse().ok())
            {
                m.entry(ino).or_insert(pid);
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_odd_comm() {
        let s = "4242 (my (weird) prog) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 100 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
        let st = parse_stat(s).unwrap();
        assert_eq!(st.pid, 4242);
        assert_eq!(st.comm, "my (weird) prog");
        assert_eq!(st.state, 'S');
        assert_eq!(st.ppid, 1);
        assert_eq!(st.start_ticks, 98765);
        assert!(parse_stat("garbage").is_none());
    }

    #[test]
    fn uids_and_cmdline() {
        assert_eq!(parse_status_uids("Name:\tsudo\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n"), Some((1000, 0)));
        assert_eq!(parse_cmdline(b"bash\0-c\0echo hi\0").as_deref(), Some("bash -c echo hi"));
        assert_eq!(parse_cmdline(b""), None);
    }

    #[test]
    fn container_ids() {
        let id = "3f4e8b6c2d1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e";
        assert_eq!(container_id_from_cgroup(&format!("0::/system.slice/docker-{id}.scope\n")).as_deref(), Some(id));
        assert_eq!(container_id_from_cgroup(&format!("12:pids:/docker/{id}\n")).as_deref(), Some(id));
        assert_eq!(container_id_from_cgroup(&format!("0::/machine.slice/libpod-{id}.scope/container\n")).as_deref(), Some(id));
        assert_eq!(
            container_id_from_cgroup(&format!("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-{id}.scope\n")).as_deref(),
            Some(id)
        );
        assert_eq!(container_id_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n"), None);
    }

    #[test]
    fn live_snapshot_contains_self() {
        let me = std::process::id();
        let snap = snapshot();
        let p = snap.iter().find(|p| p.info.pid == Some(me)).expect("own process");
        assert!(p.info.exe.is_some());
        assert!(p.info.start_time.is_some());
        assert!(boot_time().is_some());
    }
}
