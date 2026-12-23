//! Access to the OS platform adapter (behind the `platform` feature) plus
//! small fallbacks so the agent works while a platform crate is a stub.

use std::sync::Arc;

use ilios_core::{Collector, HostInfo, OsFamily, PlatformAdapter, PrivilegeLevel};

/// The platform adapter of the current OS, if compiled in.
pub fn adapter() -> Option<Box<dyn PlatformAdapter>> {
    #[cfg(all(feature = "platform", windows))]
    {
        return Some(ilios_platform_windows::adapter());
    }
    #[cfg(all(feature = "platform", target_os = "linux"))]
    {
        return Some(ilios_platform_linux::adapter());
    }
    #[allow(unreachable_code)]
    None
}

/// Native collectors of the current OS (empty without the `platform` feature).
pub fn adapter_collectors() -> Vec<Arc<dyn Collector>> {
    adapter().map(|a| a.collectors()).unwrap_or_default()
}

/// Host facts from the adapter, with empty basics filled in locally.
pub fn host_info() -> HostInfo {
    let mut h = adapter().map(|a| a.host_info()).unwrap_or_default();
    if h.hostname.is_empty() {
        h.hostname = local_hostname();
    }
    if h.os_family.is_none() {
        h.os_family = Some(OsFamily::current());
    }
    if h.arch.is_empty() {
        h.arch = std::env::consts::ARCH.to_string();
    }
    h
}

/// Privilege level of this process: the adapter's answer when it knows
/// better than "unprivileged", otherwise our own check (root / elevated token).
pub fn privilege() -> PrivilegeLevel {
    let own = if is_elevated() { PrivilegeLevel::Full } else { PrivilegeLevel::Unprivileged };
    match adapter().map(|a| a.privilege()) {
        Some(p) if p != PrivilegeLevel::Unprivileged => p,
        _ => own,
    }
}

/// Whether this process sees the network of the host; `Err` says what is wrong.
#[cfg(target_os = "linux")]
pub fn network_namespace() -> Result<(), String> {
    #[cfg(feature = "platform")]
    ilios_platform_linux::netlink::network_namespace()?;
    Ok(())
}

/// Best-effort hostname without extra dependencies.
pub fn local_hostname() -> String {
    #[cfg(windows)]
    {
        if let Ok(h) = std::env::var("COMPUTERNAME") {
            return h;
        }
    }
    #[cfg(unix)]
    {
        for p in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
            if let Ok(h) = std::fs::read_to_string(p) {
                let h = h.trim();
                if !h.is_empty() {
                    return h.to_string();
                }
            }
        }
    }
    "unknown-host".to_string()
}

/// True when running as root (Linux) or with an elevated token (Windows).
pub fn is_elevated() -> bool {
    #[cfg(target_os = "linux")]
    {
        effective_uid() == Some(0)
    }
    #[cfg(windows)]
    {
        crate::winsec::process_is_elevated()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Effective uid of this process (Linux, from /proc).
#[cfg(target_os = "linux")]
pub fn effective_uid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Look up a user's uid/gid in /etc/passwd (system service accounts live there).
#[cfg(unix)]
pub fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let user = f.next()?;
        if user != name {
            return None;
        }
        let _pw = f.next()?;
        let uid = f.next()?.parse().ok()?;
        let gid = f.next()?.parse().ok()?;
        Some((uid, gid))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_info_has_basics() {
        let h = host_info();
        assert!(!h.hostname.is_empty());
        assert_eq!(h.os_family, Some(OsFamily::current()));
        assert!(!h.arch.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn root_is_in_passwd() {
        assert_eq!(lookup_user("root"), Some((0, 0)));
        assert_eq!(lookup_user("no-such-user-ilios"), None);
    }
}
