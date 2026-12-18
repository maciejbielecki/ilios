//! Host facts (`HostInfo`) and privilege detection.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ilios_core::{HostInfo, OsFamily, PrivilegeLevel};

use crate::util::read_trim;

/// Collect static host facts.
pub fn host_info() -> HostInfo {
    let os =
        parse_os_release(&fs::read_to_string("/etc/os-release").or_else(|_| fs::read_to_string("/usr/lib/os-release")).unwrap_or_default());
    HostInfo {
        hostname: read_trim("/proc/sys/kernel/hostname").unwrap_or_default(),
        os_family: Some(OsFamily::Linux),
        os_name: os.pretty_name.or(os.name).unwrap_or_else(|| "Linux".to_string()),
        os_version: os.version_id.unwrap_or_default(),
        kernel: read_trim("/proc/sys/kernel/osrelease").unwrap_or_default(),
        arch: std::env::consts::ARCH.to_string(),
        ip_addresses: ip_addresses(),
        machine_id: read_trim("/etc/machine-id").or_else(|| read_trim("/var/lib/dbus/machine-id")).filter(|s| !s.is_empty()),
        virtualization: detect_virtualization(),
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct OsRelease {
    pub name: Option<String>,
    pub pretty_name: Option<String>,
    pub version_id: Option<String>,
    pub id: Option<String>,
}

/// Parse `/etc/os-release` (shell-style `KEY="value"` lines).
pub fn parse_os_release(text: &str) -> OsRelease {
    let mut r = OsRelease::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "NAME" => r.name = Some(v),
            "PRETTY_NAME" => r.pretty_name = Some(v),
            "VERSION_ID" => r.version_id = Some(v),
            "ID" => r.id = Some(v),
            _ => {}
        }
    }
    r
}

/// Non-loopback IPv4/IPv6 addresses of all interfaces (via `getifaddrs`).
pub fn ip_addresses() -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a pointer to a linked list we free below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Vec::new();
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node of the list returned by getifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_addr is non-null and points to a sockaddr of the family it declares.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        let addr = if family == libc::AF_INET {
            // SAFETY: family is AF_INET, so the storage is a sockaddr_in.
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if ip.is_loopback() { None } else { Some(ip.to_string()) }
        } else if family == libc::AF_INET6 {
            // SAFETY: family is AF_INET6, so the storage is a sockaddr_in6.
            let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            if ip.is_loopback() { None } else { Some(ip.to_string()) }
        } else {
            None
        };
        if let Some(a) = addr {
            out.insert(a);
        }
    }
    // SAFETY: ifap was allocated by getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(ifap) };
    out.into_iter().collect()
}

/// Detect WSL, containers and hypervisors.
pub fn detect_virtualization() -> Option<String> {
    let osrelease = read_trim("/proc/sys/kernel/osrelease").unwrap_or_default().to_lowercase();
    if osrelease.contains("microsoft") || osrelease.contains("wsl") || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists() {
        return Some("wsl".into());
    }
    if let Some(c) = detect_container() {
        return Some(c);
    }
    let vendor = read_trim("/sys/class/dmi/id/sys_vendor").unwrap_or_default();
    let product = read_trim("/sys/class/dmi/id/product_name").unwrap_or_default();
    let bios = read_trim("/sys/class/dmi/id/bios_vendor").unwrap_or_default();
    classify_dmi(&vendor, &product, &bios).map(str::to_string).or_else(|| {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        cpuinfo.lines().any(|l| l.starts_with("flags") && l.split_whitespace().any(|f| f == "hypervisor")).then(|| "vm".to_string())
    })
}

/// Container runtime the current process runs in, if any.
pub fn detect_container() -> Option<String> {
    if Path::new("/.dockerenv").exists() {
        return Some("docker".into());
    }
    if Path::new("/run/.containerenv").exists() {
        return Some("podman".into());
    }
    if let Ok(env) = fs::read("/proc/1/environ") {
        for kv in env.split(|b| *b == 0) {
            if let Some(v) = kv.strip_prefix(b"container=") {
                return Some(String::from_utf8_lossy(v).to_string());
            }
        }
    }
    let cg = fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    if cg.contains("/docker/") || cg.contains("docker-") {
        return Some("docker".into());
    }
    if cg.contains("/kubepods") {
        return Some("kubernetes".into());
    }
    if cg.contains("/lxc/") || cg.contains("lxc.payload") {
        return Some("lxc".into());
    }
    None
}

/// Map DMI strings to a hypervisor name.
pub fn classify_dmi(vendor: &str, product: &str, bios: &str) -> Option<&'static str> {
    let all = format!("{vendor} {product} {bios}").to_lowercase();
    if all.contains("qemu") || all.contains("kvm") || all.contains("amazon ec2") || all.contains("google compute") {
        Some("kvm")
    } else if all.contains("microsoft") && all.contains("virtual") {
        Some("hyperv")
    } else if all.contains("vmware") {
        Some("vmware")
    } else if all.contains("virtualbox") || all.contains("innotek") {
        Some("virtualbox")
    } else if all.contains("xen") {
        Some("xen")
    } else if all.contains("parallels") {
        Some("parallels")
    } else {
        None
    }
}

/// Linux capability numbers that give partial monitoring rights.
const PARTIAL_CAPS: &[(u32, &str)] = &[
    (2, "CAP_DAC_READ_SEARCH"),
    (12, "CAP_NET_ADMIN"),
    (21, "CAP_SYS_ADMIN"),
    (30, "CAP_AUDIT_CONTROL"),
    (34, "CAP_SYSLOG"),
    (37, "CAP_AUDIT_READ"),
    (38, "CAP_PERFMON"),
    (39, "CAP_BPF"),
];

/// Groups that grant read access to logs.
const PARTIAL_GROUPS: &[&str] = &["adm", "systemd-journal", "wheel", "root"];

/// Effective capability mask of this process.
pub fn effective_caps() -> u64 {
    parse_cap_eff(&fs::read_to_string("/proc/self/status").unwrap_or_default())
}

pub fn parse_cap_eff(status: &str) -> u64 {
    status.lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok()).unwrap_or(0)
}

/// Names of the partial-privilege capabilities present in `mask`.
pub fn cap_names(mask: u64) -> Vec<&'static str> {
    PARTIAL_CAPS.iter().filter(|(bit, _)| mask & (1u64 << bit) != 0).map(|(_, n)| *n).collect()
}

pub fn has_cap(bit: u32) -> bool {
    effective_caps() & (1u64 << bit) != 0
}

/// Supplementary group names of this process.
pub fn group_names() -> Vec<String> {
    // SAFETY: getgroups(0, NULL) only returns the count.
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if n <= 0 {
        return Vec::new();
    }
    let mut gids = vec![0 as libc::gid_t; n as usize];
    // SAFETY: the buffer has room for `n` gids.
    let n = unsafe { libc::getgroups(n, gids.as_mut_ptr()) };
    if n < 0 {
        return Vec::new();
    }
    gids.truncate(n as usize);
    gids.into_iter().filter_map(crate::util::group_name).collect()
}

/// Privilege level of this process.
pub fn privilege() -> PrivilegeLevel {
    classify_privilege(crate::util::euid(), effective_caps(), &group_names())
}

pub fn classify_privilege(euid: u32, caps: u64, groups: &[String]) -> PrivilegeLevel {
    if euid == 0 {
        return PrivilegeLevel::Full;
    }
    if !cap_names(caps).is_empty() || groups.iter().any(|g| PARTIAL_GROUPS.contains(&g.as_str())) {
        return PrivilegeLevel::Partial;
    }
    PrivilegeLevel::Unprivileged
}

/// `uname` machine field (fallback for arch).
pub fn uname_machine() -> Option<String> {
    // SAFETY: utsname is plain data; uname fills it.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointer to an utsname struct.
    if unsafe { libc::uname(&mut u) } != 0 {
        return None;
    }
    // SAFETY: uname NUL-terminates the field.
    let s = unsafe { CStr::from_ptr(u.machine.as_ptr()) };
    Some(s.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release() {
        let r = parse_os_release("PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\n# c\n");
        assert_eq!(r.pretty_name.as_deref(), Some("Ubuntu 26.04.1 LTS"));
        assert_eq!(r.version_id.as_deref(), Some("26.04"));
        assert_eq!(r.id.as_deref(), Some("ubuntu"));
    }

    #[test]
    fn dmi() {
        assert_eq!(classify_dmi("QEMU", "Standard PC (Q35 + ICH9, 2009)", "SeaBIOS"), Some("kvm"));
        assert_eq!(classify_dmi("Microsoft Corporation", "Virtual Machine", "Microsoft Corporation"), Some("hyperv"));
        assert_eq!(classify_dmi("innotek GmbH", "VirtualBox", ""), Some("virtualbox"));
        assert_eq!(classify_dmi("Dell Inc.", "PowerEdge R640", "Dell Inc."), None);
    }

    #[test]
    fn privilege_levels() {
        assert_eq!(classify_privilege(0, 0, &[]), PrivilegeLevel::Full);
        assert_eq!(classify_privilege(1000, 1 << 12, &[]), PrivilegeLevel::Partial);
        assert_eq!(classify_privilege(1000, 0, &["adm".into()]), PrivilegeLevel::Partial);
        assert_eq!(classify_privilege(1000, 0, &["users".into()]), PrivilegeLevel::Unprivileged);
        assert_eq!(parse_cap_eff("Name:\tx\nCapEff:\t000001ffffffffff\n"), 0x1ff_ffff_ffff);
        assert!(cap_names(0x1ff_ffff_ffff).contains(&"CAP_BPF"));
    }

    #[test]
    fn live_host_info_is_sane() {
        let h = host_info();
        assert_eq!(h.os_family, Some(OsFamily::Linux));
        assert!(!h.kernel.is_empty());
        assert!(!h.arch.is_empty());
        assert!(uname_machine().is_some());
    }
}
