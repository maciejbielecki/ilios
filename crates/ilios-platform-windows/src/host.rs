//! Host facts (`HostInfo`), privilege detection and token / SID helpers.

use std::sync::OnceLock;

use ilios_core::{HostInfo, OsFamily, PrivilegeLevel};
use serde::Serialize;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, TOKEN_ELEVATION,
    TOKEN_ELEVATION_TYPE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenElevationType, TokenIntegrityLevel,
    TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinBuiltinEventLogReadersGroup, WinBuiltinPerfLoggingUsersSid,
    WinLocalSystemSid,
};
use windows::Win32::System::SystemInformation::{
    ComputerNameDnsHostname, GetComputerNameExW, GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
    PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

use crate::reg::{self, RegKey, View};
use crate::util::{OwnedHandle, from_pwstr, from_wide};

// ---------------------------------------------------------------------------
// Host info
// ---------------------------------------------------------------------------

/// Collect static host facts.
pub(crate) fn host_info() -> HostInfo {
    let cv = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = reg::read_string(cv, "CurrentBuildNumber").or_else(|| reg::read_string(cv, "CurrentBuild"));
    let build_num: u32 = build.as_deref().and_then(|b| b.parse().ok()).unwrap_or(0);
    let mut product = reg::read_string(cv, "ProductName").unwrap_or_else(|| "Windows".into());
    // Windows 11 still reports "Windows 10 ..." in ProductName.
    if build_num >= 22000 && product.starts_with("Windows 10") {
        product = product.replacen("Windows 10", "Windows 11", 1);
    }
    let display = reg::read_string(cv, "DisplayVersion").or_else(|| reg::read_string(cv, "ReleaseId"));
    let major = reg::read_dword(cv, "CurrentMajorVersionNumber").unwrap_or(10);
    let minor = reg::read_dword(cv, "CurrentMinorVersionNumber").unwrap_or(0);
    let ubr = reg::read_dword(cv, "UBR");
    let os_version = format!("{major}.{minor}.{build_num}");
    let kernel = match ubr {
        Some(u) => format!("{os_version}.{u}"),
        None => os_version.clone(),
    };
    let os_name = match display {
        Some(d) => format!("{product} {d}"),
        None => product,
    };
    HostInfo {
        hostname: hostname(),
        os_family: Some(OsFamily::Windows),
        os_name,
        os_version,
        kernel,
        arch: arch(),
        ip_addresses: ip_addresses(),
        machine_id: reg::read_string(r"HKLM\SOFTWARE\Microsoft\Cryptography", "MachineGuid"),
        virtualization: virtualization(),
    }
}

pub(crate) fn hostname() -> String {
    let mut len = 0u32;
    // SAFETY: size query with null buffer.
    let _ = unsafe { GetComputerNameExW(ComputerNameDnsHostname, None, &mut len) };
    let mut buf = vec![0u16; len as usize + 1];
    let mut len2 = buf.len() as u32;
    // SAFETY: buffer valid for len2 u16s.
    match unsafe { GetComputerNameExW(ComputerNameDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut len2) } {
        Ok(()) => from_wide(&buf),
        Err(_) => std::env::var("COMPUTERNAME").unwrap_or_default(),
    }
}

fn arch() -> String {
    let mut si = SYSTEM_INFO::default();
    // SAFETY: valid out pointer.
    unsafe { GetNativeSystemInfo(&mut si) };
    // SAFETY: the anonymous union is always initialised by GetNativeSystemInfo.
    let a = unsafe { si.Anonymous.Anonymous.wProcessorArchitecture };
    match a {
        PROCESSOR_ARCHITECTURE_AMD64 => "x86_64",
        PROCESSOR_ARCHITECTURE_ARM64 => "aarch64",
        PROCESSOR_ARCHITECTURE_INTEL => "x86",
        _ => "unknown",
    }
    .to_string()
}

/// Unicast addresses of all adapters that are up, excluding loopback.
pub(crate) fn ip_addresses() -> Vec<String> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 16 * 1024u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buf = vec![0u64; size as usize / 8 + 1];
        // SAFETY: buffer is valid for `size` bytes and 8-byte aligned.
        let rc = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH), &mut size)
        };
        if rc == 0 {
            break;
        }
        if rc != 111 {
            // not ERROR_BUFFER_OVERFLOW
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        // SAFETY: p points into `buf`, which the API filled with a linked list.
        let a = unsafe { &*p };
        if a.OperStatus == IfOperStatusUp && a.IfType != 24 {
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                // SAFETY: list nodes live inside `buf`.
                let ua = unsafe { &*u };
                if let Some(ip) = sockaddr_to_ip(ua.Address.lpSockaddr as *const u8)
                    && !ip.is_loopback()
                {
                    out.push(ip.to_string());
                }
                u = ua.Next;
            }
        }
        p = a.Next;
    }
    out.sort();
    out.dedup();
    out
}

fn sockaddr_to_ip(sa: *const u8) -> Option<std::net::IpAddr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: sa points to a SOCKADDR whose family field selects the layout.
    unsafe {
        let family = *(sa as *const u16);
        if family == AF_INET.0 {
            let s = &*(sa as *const SOCKADDR_IN);
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(s.sin_addr.S_un.S_addr))))
        } else if family == AF_INET6.0 {
            let s = &*(sa as *const SOCKADDR_IN6);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(s.sin6_addr.u.Byte)))
        } else {
            None
        }
    }
}

/// Virtualisation hint from the SMBIOS strings Windows caches in the registry.
fn virtualization() -> Option<String> {
    let k = RegKey::open(r"HKLM\HARDWARE\DESCRIPTION\System\BIOS", View::Native64).ok()?;
    let manu = k.string("SystemManufacturer").unwrap_or_default();
    let prod = k.string("SystemProductName").unwrap_or_default();
    classify_virtualization(&manu, &prod)
}

pub(crate) fn classify_virtualization(manufacturer: &str, product: &str) -> Option<String> {
    let s = format!("{manufacturer} {product}").to_ascii_lowercase();
    let v = if s.contains("vmware") {
        "vmware"
    } else if s.contains("virtualbox") || s.contains("innotek") {
        "virtualbox"
    } else if s.contains("qemu") {
        "qemu"
    } else if s.contains("kvm") {
        "kvm"
    } else if s.contains("xen") {
        "xen"
    } else if s.contains("amazon ec2") {
        "aws"
    } else if s.contains("google compute engine") {
        "gce"
    } else if s.contains("parallels") {
        "parallels"
    } else if s.contains("microsoft corporation") && s.contains("virtual machine") {
        "hyperv"
    } else {
        return None;
    };
    Some(v.to_string())
}

// ---------------------------------------------------------------------------
// Privileges
// ---------------------------------------------------------------------------

/// Detailed privilege context of the current process.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PrivilegeInfo {
    /// Token is elevated (UAC full token).
    pub elevated: bool,
    /// Running as `NT AUTHORITY\SYSTEM`.
    pub local_system: bool,
    /// User is an administrator but runs with the filtered (non-elevated) token.
    pub admin_not_elevated: bool,
    /// Member of `BUILTIN\Event Log Readers` (S-1-5-32-573).
    pub event_log_readers: bool,
    /// Member of `BUILTIN\Performance Log Users` (S-1-5-32-559).
    pub performance_log_users: bool,
    /// Account the process runs as.
    pub user: Option<String>,
    pub user_sid: Option<String>,
    pub integrity: Option<String>,
    pub level: PrivilegeLevel,
}

impl PrivilegeInfo {
    /// Can this process read the Security event log (directly or via group)?
    pub fn can_read_security_log(&self) -> bool {
        self.elevated || self.local_system || self.event_log_readers
    }
    /// Can this process create real-time ETW sessions?
    pub fn can_trace(&self) -> bool {
        self.elevated || self.local_system || self.performance_log_users
    }
    pub fn is_full(&self) -> bool {
        self.level == PrivilegeLevel::Full
    }
    /// Short remediation text for privileged data sources.
    pub fn elevation_hint(&self) -> &'static str {
        if self.admin_not_elevated {
            "the account is an administrator but the process is not elevated: run the agent as a service (LocalSystem) or from an elevated shell"
        } else {
            "run the agent as LocalSystem / from an elevated Administrator shell"
        }
    }
}

/// Privilege context of this process (computed once).
pub fn privileges() -> &'static PrivilegeInfo {
    static P: OnceLock<PrivilegeInfo> = OnceLock::new();
    P.get_or_init(compute_privileges)
}

fn compute_privileges() -> PrivilegeInfo {
    let mut p = PrivilegeInfo::default();
    let mut tok = HANDLE::default();
    // SAFETY: pseudo handle of the current process; out pointer valid.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) }.is_err() {
        return p;
    }
    let tok = OwnedHandle::new(tok);
    let t = Token(tok.raw());
    let admin_member = is_member(WinBuiltinAdministratorsSid);
    // The flag alone is also set for a service account that holds a sensitive privilege.
    p.elevated = admin_member && t.elevated().unwrap_or(false);
    // TokenElevationTypeLimited == 3
    p.admin_not_elevated = t.elevation_type() == Some(3);
    if let Some(sid) = t.user_sid() {
        p.local_system = sid == "S-1-5-18";
        p.user = lookup_sid_string(&sid);
        p.user_sid = Some(sid);
    }
    p.integrity = t.integrity();
    p.event_log_readers = is_member(WinBuiltinEventLogReadersGroup);
    p.performance_log_users = is_member(WinBuiltinPerfLoggingUsersSid);
    p.level = if p.elevated || p.local_system || (admin_member && p.integrity.as_deref() == Some("high")) {
        PrivilegeLevel::Full
    } else if p.event_log_readers || p.performance_log_users || is_member(WinLocalSystemSid) {
        PrivilegeLevel::Partial
    } else {
        PrivilegeLevel::Unprivileged
    };
    p
}

fn is_member(kind: WELL_KNOWN_SID_TYPE) -> bool {
    let mut sid = [0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut len = sid.len() as u32;
    // SAFETY: `sid` buffer is large enough for any SID.
    if unsafe { CreateWellKnownSid(kind, None, Some(PSID(sid.as_mut_ptr() as _)), &mut len) }.is_err() {
        return false;
    }
    let mut member = windows::core::BOOL(0);
    // SAFETY: None = impersonation token of the calling thread / primary token.
    unsafe { CheckTokenMembership(None, PSID(sid.as_mut_ptr() as _), &mut member) }.is_ok() && member.as_bool()
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Borrowed access token handle with typed queries.
pub(crate) struct Token(pub HANDLE);

impl Token {
    fn info(&self, class: windows::Win32::Security::TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: size query.
        let _ = unsafe { GetTokenInformation(self.0, class, None, 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: buffer valid (and aligned) for len bytes.
        unsafe { GetTokenInformation(self.0, class, Some(buf.as_mut_ptr() as _), len, &mut len) }.ok()?;
        Some(buf)
    }

    pub(crate) fn elevated(&self) -> Option<bool> {
        let b = self.info(TokenElevation)?;
        // SAFETY: buffer holds a TOKEN_ELEVATION.
        Some(unsafe { (*(b.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated } != 0)
    }

    pub(crate) fn elevation_type(&self) -> Option<i32> {
        let b = self.info(TokenElevationType)?;
        // SAFETY: buffer holds a TOKEN_ELEVATION_TYPE.
        Some(unsafe { *(b.as_ptr() as *const TOKEN_ELEVATION_TYPE) }.0)
    }

    pub(crate) fn user_sid(&self) -> Option<String> {
        let b = self.info(TokenUser)?;
        // SAFETY: buffer holds a TOKEN_USER whose SID points into the buffer.
        let sid = unsafe { (*(b.as_ptr() as *const TOKEN_USER)).User.Sid };
        sid_to_string(sid)
    }

    pub(crate) fn integrity(&self) -> Option<String> {
        let b = self.info(TokenIntegrityLevel)?;
        // SAFETY: buffer holds a TOKEN_MANDATORY_LABEL whose SID points into the buffer.
        let sid = unsafe { (*(b.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid };
        sid_to_string(sid).map(|s| integrity_from_sid(&s).to_string())
    }
}

/// `S-1-16-12288` → `high`, etc.
pub(crate) fn integrity_from_sid(sid: &str) -> &'static str {
    match sid.rsplit('-').next().and_then(|r| r.parse::<u32>().ok()) {
        Some(0) => "untrusted",
        Some(r) if r < 0x2000 => "low",
        Some(r) if r < 0x3000 => "medium",
        Some(r) if r < 0x4000 => "high",
        Some(r) if r < 0x5000 => "system",
        Some(_) => "protected",
        None => "unknown",
    }
}

/// Binary SID → `S-1-...` string.
pub(crate) fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.0.is_null() {
        return None;
    }
    let mut out = PWSTR::null();
    // SAFETY: sid is valid; the API allocates `out` with LocalAlloc.
    unsafe { ConvertSidToStringSidW(sid, &mut out) }.ok()?;
    // SAFETY: out is a valid NUL-terminated string allocated by the API.
    let s = unsafe { from_pwstr(out) };
    // SAFETY: freeing the LocalAlloc'd buffer exactly once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(out.0 as _)));
    }
    Some(s)
}

/// Resolve a binary SID to `DOMAIN\name`.
pub(crate) fn lookup_sid(sid: PSID) -> Option<String> {
    let mut nlen = 256u32;
    let mut dlen = 256u32;
    let mut name = vec![0u16; nlen as usize];
    let mut dom = vec![0u16; dlen as usize];
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: buffers valid for their lengths; sid valid.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut nlen,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut dlen,
            &mut use_,
        )
    }
    .ok()?;
    let n = from_wide(&name);
    let d = from_wide(&dom);
    Some(if d.is_empty() { n } else { format!("{d}\\{n}") })
}

/// Resolve an `S-1-...` string SID to `DOMAIN\name`.
pub(crate) fn lookup_sid_string(sid: &str) -> Option<String> {
    let w = crate::util::wide(sid);
    let mut psid = PSID::default();
    // SAFETY: `w` is NUL-terminated; API allocates psid with LocalAlloc.
    unsafe { windows::Win32::Security::Authorization::ConvertStringSidToSidW(PCWSTR(w.as_ptr()), &mut psid) }.ok()?;
    let r = lookup_sid(psid);
    // SAFETY: free the LocalAlloc'd SID once.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(psid.0)));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integrity_levels() {
        assert_eq!(integrity_from_sid("S-1-16-8192"), "medium");
        assert_eq!(integrity_from_sid("S-1-16-12288"), "high");
        assert_eq!(integrity_from_sid("S-1-16-16384"), "system");
        assert_eq!(integrity_from_sid("S-1-16-4096"), "low");
    }

    #[test]
    fn virtualization_hints() {
        assert_eq!(classify_virtualization("Microsoft Corporation", "Virtual Machine").as_deref(), Some("hyperv"));
        assert_eq!(classify_virtualization("QEMU", "Standard PC (Q35 + ICH9, 2009)").as_deref(), Some("qemu"));
        assert_eq!(classify_virtualization("Dell Inc.", "XPS 15"), None);
    }

    #[test]
    fn live_host_info() {
        let h = host_info();
        assert!(!h.hostname.is_empty());
        assert!(h.os_name.starts_with("Windows"));
        assert!(h.machine_id.is_some());
        assert!(h.os_version.starts_with("10.0."));
        let p = privileges();
        assert!(p.user_sid.as_deref().is_some_and(|s| s.starts_with("S-1-")));
        assert_eq!(lookup_sid_string("S-1-5-18").map(|s| s.contains('\\')), Some(true));
    }
}
