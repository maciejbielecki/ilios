//! Thin, safe wrappers around the Win32 security APIs the agent needs:
//! token elevation, process user SIDs, account-name → SID lookup and
//! SDDL security descriptors for the helper's named pipe.
//!
//! Every `unsafe` block is an FFI call with its invariants documented.
#![cfg(windows)]

use std::ffi::c_void;
use std::ptr;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetFileSecurityW, GetSecurityDescriptorDacl, GetTokenInformation, LookupAccountNameW,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SID_NAME_USE, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// SID of LocalSystem.
pub const SYSTEM_SID: &str = "S-1-5-18";
/// SID of BUILTIN\Administrators: the owner of what LocalSystem and elevated
/// administrators create.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Owned kernel handle, closed on drop.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle was returned by a successful Open* call and is closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn token_of(process: HANDLE) -> Option<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a valid process handle; `token` is a valid out pointer.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 { None } else { Some(OwnedHandle(token)) }
}

/// True when this process has administrator rights (or is LocalSystem). Not for
/// the agent's own service account, whose token Windows reports as elevated.
pub fn process_is_elevated() -> bool {
    ilios_pki::secure_fs::runs_as_administrator()
}

fn sid_to_string(sid: *mut c_void) -> Option<String> {
    let mut s: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points to a valid SID owned by the caller; the API allocates `s` with LocalAlloc.
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 || s.is_null() {
        return None;
    }
    // SAFETY: `s` is a NUL-terminated UTF-16 string allocated by the API.
    let out = unsafe {
        let mut n = 0usize;
        while *s.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
    };
    // SAFETY: `s` was allocated with LocalAlloc by ConvertSidToStringSidW and is freed once.
    unsafe { LocalFree(s as *mut c_void) };
    Some(out)
}

fn token_user_sid(token: &OwnedHandle) -> Option<String> {
    let mut len = 0u32;
    // SAFETY: size query with a null buffer is the documented pattern.
    unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` is at least `len` bytes and 8-byte aligned (enough for TOKEN_USER).
    let ok = unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr() as *mut c_void, len, &mut len) };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into `buf`.
    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_to_string(tu.User.Sid)
}

/// SID string of the user the current process runs as.
pub fn current_user_sid() -> Option<String> {
    // SAFETY: pseudo handle, no closing required.
    let token = token_of(unsafe { GetCurrentProcess() })?;
    token_user_sid(&token)
}

/// SID string of the user a process (by pid) runs as.
pub fn process_user_sid(pid: u32) -> Option<String> {
    // SAFETY: plain FFI call; a null return is handled.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let h = OwnedHandle(h);
    let token = token_of(h.0)?;
    token_user_sid(&token)
}

/// SID of the owner of a kernel object such as a named pipe. The handle needs
/// `READ_CONTROL`, which `GENERIC_READ` includes.
///
/// Windows lets a process make only its own user, or a group its token holds
/// as an owner (Administrators, when elevated), the owner of an object.
pub fn object_owner_sid(object: &impl std::os::windows::io::AsRawHandle) -> Result<String> {
    let mut owner: *mut c_void = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is borrowed from a live object; `owner` and `sd` are valid out pointers.
    let rc = unsafe {
        GetSecurityInfo(
            object.as_raw_handle() as HANDLE,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        bail!("cannot read the owner: {}", std::io::Error::from_raw_os_error(rc as i32));
    }
    let sid = if owner.is_null() { None } else { sid_to_string(owner) };
    // SAFETY: `sd` was allocated by GetSecurityInfo with LocalAlloc; `owner` points into it and is not used again.
    unsafe { LocalFree(sd) };
    sid.ok_or_else(|| anyhow::anyhow!("the object has no owner"))
}

/// Resolve an account name (e.g. `NT SERVICE\ilios-agent`) to a SID string.
pub fn lookup_account_sid(name: &str) -> Result<String> {
    let wname = wide(name);
    let mut sid_len = 0u32;
    let mut dom_len = 0u32;
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: size query; all out pointers are valid.
    unsafe { LookupAccountNameW(ptr::null(), wname.as_ptr(), ptr::null_mut(), &mut sid_len, ptr::null_mut(), &mut dom_len, &mut use_) };
    if sid_len == 0 {
        bail!("account {name:?} not found");
    }
    let mut sid = vec![0u64; (sid_len as usize).div_ceil(8)];
    let mut dom = vec![0u16; dom_len as usize + 1];
    // SAFETY: buffers have the sizes reported by the size query.
    let ok = unsafe {
        LookupAccountNameW(
            ptr::null(),
            wname.as_ptr(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        )
    };
    if ok == 0 {
        bail!("account {name:?} cannot be resolved: {}", std::io::Error::last_os_error());
    }
    sid_to_string(sid.as_mut_ptr() as *mut c_void).ok_or_else(|| anyhow::anyhow!("cannot format SID of {name:?}"))
}

/// A security descriptor built from SDDL, plus SECURITY_ATTRIBUTES pointing
/// at it. Freed on drop.
pub struct SecurityAttributes {
    sd: PSECURITY_DESCRIPTOR,
    attrs: Box<SECURITY_ATTRIBUTES>,
}

// SAFETY: the descriptor is immutable after creation and only read by the kernel.
unsafe impl Send for SecurityAttributes {}
// SAFETY: as above, no interior mutation.
unsafe impl Sync for SecurityAttributes {}

impl SecurityAttributes {
    /// Build from an SDDL string such as `D:P(A;;GA;;;SY)`.
    pub fn from_sddl(sddl: &str) -> Result<SecurityAttributes> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `w` is NUL-terminated; `sd` receives a LocalAlloc'ed descriptor.
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, ptr::null_mut()) };
        if ok == 0 || sd.is_null() {
            bail!("invalid security descriptor {sddl:?}: {}", std::io::Error::last_os_error());
        }
        let attrs = Box::new(SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        });
        Ok(SecurityAttributes { sd, attrs })
    }

    /// Raw pointer for `CreateNamedPipeW` (valid while `self` lives).
    pub fn as_ptr(&self) -> *mut c_void {
        &*self.attrs as *const SECURITY_ATTRIBUTES as *mut c_void
    }
}

impl Drop for SecurityAttributes {
    fn drop(&mut self) {
        // SAFETY: `sd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.sd) };
    }
}

/// The DACL of a file or directory in SDDL form (`D:…`).
pub fn dacl_sddl(path: &std::path::Path) -> Result<String> {
    use std::os::windows::ffi::OsStrExt as _;
    let wpath: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut needed = 0u32;
    // SAFETY: size query with a null buffer of length 0; `needed` is a valid out pointer.
    unsafe { GetFileSecurityW(wpath.as_ptr(), DACL_SECURITY_INFORMATION, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        bail!("cannot read the ACL of {}: {}", path.display(), std::io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: `buf` has at least `needed` writable bytes, 8-byte aligned.
    if unsafe { GetFileSecurityW(wpath.as_ptr(), DACL_SECURITY_INFORMATION, buf.as_mut_ptr() as *mut c_void, needed, &mut needed) } == 0 {
        bail!("cannot read the ACL of {}: {}", path.display(), std::io::Error::last_os_error());
    }
    let mut s: *mut u16 = ptr::null_mut();
    // SAFETY: `buf` holds a valid self-relative security descriptor; `s` receives a LocalAlloc'ed string.
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buf.as_mut_ptr() as *mut c_void,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            ptr::null_mut(),
        )
    };
    if ok == 0 || s.is_null() {
        bail!("cannot format the ACL of {}: {}", path.display(), std::io::Error::last_os_error());
    }
    // SAFETY: `s` is a NUL-terminated UTF-16 string allocated by the API.
    let out = unsafe {
        let mut n = 0usize;
        while *s.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
    };
    // SAFETY: allocated with LocalAlloc by the API above; freed once.
    unsafe { LocalFree(s as *mut c_void) };
    Ok(out)
}

/// Replace the DACL of `path` with the (protected) DACL of `sddl`
/// (`D:P(...)`). Inheritable ACEs of a directory propagate to children that
/// inherit; children with a protected DACL keep theirs.
pub fn set_dacl(path: &std::path::Path, sddl: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    let sa = SecurityAttributes::from_sddl(sddl)?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sa.sd` is a valid security descriptor; out pointers are valid.
    if unsafe { GetSecurityDescriptorDacl(sa.sd, &mut present, &mut dacl, &mut defaulted) } == 0 || present == 0 || dacl.is_null() {
        bail!("security descriptor {sddl:?} has no DACL");
    }
    let protected = if sddl.starts_with("D:P") { PROTECTED_DACL_SECURITY_INFORMATION } else { 0 };
    let wpath: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    // SAFETY: `wpath` is NUL-terminated; `dacl` points into `sa.sd`, alive for the call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wpath.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | protected,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if rc != 0 {
        bail!("cannot set the ACL of {}: {}", path.display(), std::io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// SID of the account a Windows service is configured to run as, or `None`
/// when the service is not installed. Needs no elevation (SCM connect +
/// `SERVICE_QUERY_CONFIG` are granted to authenticated users).
pub fn service_account_sid(service: &str) -> Result<Option<String>> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| anyhow::anyhow!("cannot open the Service Control Manager: {e}"))?;
    let svc = match mgr.open_service(service, ServiceAccess::QUERY_CONFIG) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(None),
        Err(e) => bail!("cannot open service {service}: {e}"),
    };
    let cfg = svc.query_config().map_err(|e| anyhow::anyhow!("cannot query service {service}: {e}"))?;
    let account = cfg.account_name.map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    if account.is_empty() || account.eq_ignore_ascii_case("LocalSystem") || account.eq_ignore_ascii_case(".\\LocalSystem") {
        return Ok(Some(SYSTEM_SID.to_string()));
    }
    lookup_account_sid(&account).map(Some)
}

fn ft(f: FILETIME) -> u64 {
    ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
}

/// (user+kernel CPU time in 100 ns units, working set bytes) of this process.
pub fn process_cpu_and_rss() -> Option<(u64, u64)> {
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (zero, zero, zero, zero);
    // SAFETY: pseudo handle + valid out pointers.
    let ok = unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
    if ok == 0 {
        return None;
    }
    // SAFETY: PROCESS_MEMORY_COUNTERS is plain data; zeroed is a valid initial value.
    let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    // SAFETY: pseudo handle, `pmc` has the size passed in `cb`.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
    let rss = if ok == 0 { 0 } else { pmc.WorkingSetSize as u64 };
    Some((ft(k) + ft(u), rss))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sids_and_descriptor() {
        let me = current_user_sid().unwrap();
        assert!(me.starts_with("S-1-5-"), "{me}");
        assert_eq!(process_user_sid(std::process::id()).as_deref(), Some(me.as_str()));
        assert_eq!(lookup_account_sid("NT AUTHORITY\\SYSTEM").unwrap(), SYSTEM_SID);
        let sa = SecurityAttributes::from_sddl(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{me})")).unwrap();
        assert!(!sa.as_ptr().is_null());
        assert!(SecurityAttributes::from_sddl("garbage(").is_err());
        let (cpu, rss) = process_cpu_and_rss().unwrap();
        assert!(rss > 0);
        let _ = cpu;
    }

    #[test]
    fn service_accounts_resolve_unelevated() {
        // The Windows Event Log service runs as NT AUTHORITY\LocalService (S-1-5-19).
        assert_eq!(service_account_sid("EventLog").unwrap().as_deref(), Some("S-1-5-19"));
        assert_eq!(service_account_sid("ilios-agent-test-no-such-service").unwrap(), None);
        // Virtual service accounts resolve to their service SID (S-1-5-80-…).
        assert!(lookup_account_sid("NT SERVICE\\TrustedInstaller").unwrap().starts_with("S-1-5-80-"));
    }

    #[test]
    fn dacl_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let me = current_user_sid().unwrap();
        let f = dir.path().join("f.txt");
        std::fs::write(&f, b"x").unwrap();
        set_dacl(&f, &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})")).unwrap();
        let s = dacl_sddl(&f).unwrap();
        // The built-in Administrator account (hosted CI runners) is written as the alias LA.
        let names_me = s.contains(&me) || (me.ends_with("-500") && s.contains(";;;LA)"));
        assert!(s.starts_with("D:P") && names_me && s.contains(";;;SY)"), "{s}");
        assert!(set_dacl(&f, "garbage(").is_err());
    }
}
