//! Owner-only files and directories for key material.
//!
//! * Unix: files `0600` (set at creation), directories `0700`.
//! * Windows: a protected DACL (inherited ACEs removed) granting full
//!   control only to the current user, `SYSTEM` and `BUILTIN\Administrators`.
//!   Directories get the same ACEs as inheritable (`OI CI`), so files created
//!   inside later inherit owner-only access.
//!
//! [`write_private_file`] writes to a temporary file in the same directory,
//! restricts it **before** any content is written, flushes it to disk and
//! atomically renames it over the target.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Creates or atomically replaces `path` with `bytes`, readable only by its
/// owner (see module docs). The parent directory must exist.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_restricted(path, bytes, create_new_private)
}

/// [`write_private_file`] for what a privileged process trusts. Written by an
/// administrator it does not get an entry for that user, whose programs that
/// are not elevated could change it (Windows; the same elsewhere).
pub fn write_admin_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_restricted(path, bytes, |p| {
        let f = fs::OpenOptions::new().write(true).create_new(true).open(p)?;
        restrict_to_admins(p)?;
        Ok(f)
    })
}

/// Give `path`, a file or a directory, the permissions of [`write_admin_file`].
/// The current user keeps access when it is not an administrator (tests, an
/// agent started by hand).
pub fn restrict_to_admins(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let user = if imp::is_admin() { None } else { Some(imp::current_user_sid()?) };
        imp::set_acl(path, path.is_dir(), user.as_deref())?;
        imp::own_by_admins(path);
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(if path.is_dir() { 0o700 } else { 0o600 }))
    }
}

fn write_restricted(path: &Path, bytes: &[u8], create_new: impl Fn(&Path) -> io::Result<fs::File>) -> io::Result<()> {
    let file_name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(file_name);
    tmp_name.push(format!(".tmp-{}", hex::encode(crate::util::random_array::<8>())));
    let tmp = dir.join(tmp_name);

    let result = (|| {
        let mut f = create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(&dir);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Creates `path` (and missing parents) and restricts `path` itself to its
/// owner (see module docs). If it already exists, its permissions are
/// tightened. Parents created on the way keep default permissions.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    restrict_dir(path)
}

/// Best-effort check whether `path` is accessible only by its owner
/// (Unix: no group/other permission bits; Windows: every allow-ACE that
/// applies to the object names the current user, `SYSTEM`, or
/// Administrators). Intended for warnings, not as a security boundary.
pub fn is_private(path: &Path) -> io::Result<bool> {
    imp::is_private(path)
}

/// How strictly [`admin_controlled`] looks at an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Nobody but administrators may change the object in any way.
    Exclusive,
    /// Ancestor directory: others may add entries (as `%ProgramData%` allows)
    /// but must not be able to rename, delete or re-permission what is there.
    Ancestor,
}

/// Checks that `path` is controlled by administrators, for files that a
/// privileged process is about to trust. `Ok(Err(reason))` when it is not:
/// a link, owned by an ordinary user, or writable by one.
///
/// * Unix: owned by root (or the current user) and, for
///   [`Control::Exclusive`], not group/other-writable.
/// * Windows: owned by SYSTEM, Administrators, TrustedInstaller or the
///   current user, with no allow-ACE giving anybody else write access. The
///   **owner matters even when the ACL looks right**: an owner can always
///   rewrite the ACL.
pub fn admin_controlled(path: &Path, control: Control) -> io::Result<Result<(), String>> {
    imp::admin_controlled(path, control)
}

/// [`admin_controlled`] without counting the current user as an administrator:
/// for files that will run with more rights than that user's own programs
/// have (a service executable; the user's programs are not elevated).
#[cfg(windows)]
pub fn admins_only(path: &Path, control: Control) -> io::Result<Result<(), String>> {
    imp::controlled_by(path, control, imp::NOBODY)
}

/// Whether this process acts with the rights of the Administrators group
/// (LocalSystem does). A service account does not, although Windows can report
/// its token as elevated.
#[cfg(windows)]
pub fn runs_as_administrator() -> bool {
    imp::is_admin()
}

/// Refuses a configuration file that ordinary users could have written, for
/// a privileged process (Windows; does nothing elsewhere, where only root can
/// write to `/etc/ilios`).
///
/// `%ProgramData%` lets every user create folders, so `ILIOS\…` can exist,
/// with a configuration in it, before ILIOS is installed. Checked for
/// LocalSystem, and for elevated administrators at the default location. Not
/// for the agent's own service account: it has no administrator rights to lose.
pub fn check_privileged_config(path: &Path, default_location: bool) -> io::Result<()> {
    #[cfg(windows)]
    if path.exists() && (imp::is_system() || (default_location && imp::is_admin())) {
        let dir = path.parent().unwrap_or(path);
        let mut checks = vec![(path, Control::Exclusive), (dir, Control::Exclusive)];
        if let (true, Some(up)) = (default_location, dir.parent()) {
            checks.push((up, Control::Ancestor));
        }
        for (p, control) in checks {
            if let Err(why) = admin_controlled(p, control)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing the configuration {}: {why}. An ordinary user may have prepared it. Move the folder {} away and \
                         install again; or, after checking its content, take it over as Administrator: \
                         icacls \"{}\" /setowner *S-1-5-32-544 /T",
                        path.display(),
                        dir.display(),
                        dir.display()
                    ),
                ));
            }
        }
    }
    let _ = (path, default_location);
    Ok(())
}

/// Creates `path` (and missing parents) for the exclusive use of the current,
/// privileged account and verifies with [`admin_controlled`] that nobody
/// prepared it beforehand.
pub fn create_admin_dir(path: &Path) -> io::Result<()> {
    admin_dir(path, restrict_dir)
}

/// [`create_admin_dir`] without access for the user behind an elevated
/// administrator (see [`write_admin_file`]).
pub fn create_admins_only_dir(path: &Path) -> io::Result<()> {
    admin_dir(path, restrict_to_admins)
}

fn admin_dir(path: &Path, restrict: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    fs::create_dir_all(path)?;
    // Before touching permissions: they must not be applied through a link.
    if let Err(why) = imp::admin_owned(path)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
    }
    restrict(path)?;
    imp::own_by_admins(path);
    match imp::admin_controlled(path, Control::Exclusive)? {
        Ok(()) => Ok(()),
        Err(why) => Err(io::Error::new(io::ErrorKind::PermissionDenied, why)),
    }
}

#[cfg(unix)]
fn create_new_private(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    // The umask can only remove bits; make the mode exact regardless.
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

#[cfg(windows)]
fn create_new_private(path: &Path) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    imp::set_private_acl(path, false)?;
    Ok(f)
}

#[cfg(unix)]
fn restrict_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(windows)]
fn restrict_dir(path: &Path) -> io::Result<()> {
    imp::set_private_acl(path, true)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    pub(super) fn is_private(path: &Path) -> io::Result<bool> {
        let mode = std::fs::metadata(path)?.permissions().mode();
        Ok(mode & 0o077 == 0)
    }

    /// Effective user id: `/proc/self` belongs to it (no libc dependency here).
    fn euid() -> io::Result<u32> {
        use std::os::unix::fs::MetadataExt as _;
        Ok(std::fs::metadata("/proc/self")?.uid())
    }

    pub(super) fn admin_owned(path: &Path) -> io::Result<Result<(), String>> {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::symlink_metadata(path)?;
        if m.file_type().is_symlink() {
            return Ok(Err(format!("{} is a symbolic link", path.display())));
        }
        if m.uid() != 0 && m.uid() != euid()? {
            return Ok(Err(format!("{} is owned by uid {}, not by root", path.display(), m.uid())));
        }
        Ok(Ok(()))
    }

    pub(super) fn own_by_admins(_path: &Path) {}

    pub(super) fn admin_controlled(path: &Path, control: super::Control) -> io::Result<Result<(), String>> {
        if let Err(why) = admin_owned(path)? {
            return Ok(Err(why));
        }
        let mode = std::fs::symlink_metadata(path)?.permissions().mode();
        // A sticky directory (/tmp) protects the entries of others.
        let writable = mode & 0o022 != 0 && !(control == super::Control::Ancestor && mode & 0o1000 != 0);
        Ok(if writable { Err(format!("{} is writable by other users (mode {:o})", path.display(), mode & 0o7777)) } else { Ok(()) })
    }
}

#[cfg(windows)]
mod imp {
    //! Thin FFI wrappers around the Win32 security API.

    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, CheckTokenMembership, DACL_SECURITY_INFORMATION, GetFileSecurityW, GetSecurityDescriptorDacl, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Memory allocated by the system with `LocalAlloc`.
    struct LocalMem(*mut core::ffi::c_void);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the pointer was returned by an API documented to
                // allocate with LocalAlloc and is freed exactly once.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by OpenProcessToken and is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Reads a NUL-terminated UTF-16 string.
    ///
    /// # Safety
    /// `p` must point to a valid NUL-terminated UTF-16 string.
    unsafe fn from_wide(p: *const u16) -> String {
        let mut n = 0usize;
        // SAFETY: guaranteed NUL-terminated by the caller.
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: `n` elements were just read successfully.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    /// String SID (`S-1-5-21-…`) of the user the current process runs as.
    pub(super) fn current_user_sid() -> io::Result<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let mut len = 0u32;
        // SAFETY: size query with a null buffer of length 0; `len` is a valid out pointer.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        // u64 storage keeps the buffer suitably aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `buf` has at least `len` writable bytes.
        if unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so `buf` starts with an initialized TOKEN_USER.
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut s: *mut u16 = null_mut();
        // SAFETY: the SID points into `buf`, which is alive; `s` is a valid out pointer.
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut s) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mem = LocalMem(s.cast());
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated string.
        Ok(unsafe { from_wide(mem.0 as *const u16) })
    }

    /// Replaces the DACL of `path` with a protected owner-only DACL.
    pub(super) fn set_private_acl(path: &Path, dir: bool) -> io::Result<()> {
        set_acl(path, dir, Some(&current_user_sid()?))
    }

    /// Full control for SYSTEM, Administrators and `user`, nothing for others.
    pub(super) fn set_acl(path: &Path, dir: bool, user: Option<&str>) -> io::Result<()> {
        let inh = if dir { "OICI" } else { "" };
        let user = user.map(|sid| format!("(A;{inh};FA;;;{sid})")).unwrap_or_default();
        let sddl = wide_str(&format!("D:P(A;{inh};FA;;;SY)(A;{inh};FA;;;BA){user}"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` is a valid out pointer.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let sd = LocalMem(sd);
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = null_mut();
        // SAFETY: `sd` is a valid security descriptor; out pointers are valid.
        if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other("constructed security descriptor has no DACL"));
        }
        let wpath = wide_path(path);
        // SAFETY: `wpath` is NUL-terminated; `dacl` points into `sd`, which is alive.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wpath.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }

    /// The DACL of `path` in SDDL form (`D:…`).
    pub(super) fn dacl_sddl(path: &Path) -> io::Result<String> {
        security_sddl(path, DACL_SECURITY_INFORMATION)
    }

    /// The requested parts of the security descriptor of `path` as SDDL.
    fn security_sddl(path: &Path, info: u32) -> io::Result<String> {
        let wpath = wide_path(path);
        let mut needed = 0u32;
        // SAFETY: size query with a null buffer of length 0.
        unsafe { GetFileSecurityW(wpath.as_ptr(), info, null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buf` has at least `needed` writable bytes.
        if unsafe { GetFileSecurityW(wpath.as_ptr(), info, buf.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut s: *mut u16 = null_mut();
        // SAFETY: `buf` holds a valid self-relative security descriptor.
        if unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(buf.as_mut_ptr().cast(), SDDL_REVISION_1, info, &mut s, null_mut())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mem = LocalMem(s.cast());
        // SAFETY: the API returns a NUL-terminated string.
        Ok(unsafe { from_wide(mem.0 as *const u16) })
    }

    pub(super) fn is_system() -> bool {
        current_user_sid().is_ok_and(|s| s == "S-1-5-18")
    }

    /// Whether this process acts with the rights of the Administrators group.
    /// Not `TokenElevation`: Windows can call a service account elevated for a
    /// privilege it holds, and such an account cannot even read the permissions
    /// of an administrators-only folder. In the filtered token of an
    /// administrator the group is deny-only, which does not count either.
    pub(super) fn is_admin() -> bool {
        let sddl_sid = wide_str("S-1-5-32-544");
        let mut sid = null_mut();
        // SAFETY: `sddl_sid` is NUL-terminated; `sid` is a valid out pointer.
        if unsafe { ConvertStringSidToSidW(sddl_sid.as_ptr(), &mut sid) } == 0 {
            return false;
        }
        let sid = LocalMem(sid);
        let mut member = 0;
        // SAFETY: a null token means the caller's own; `sid` is a valid SID and `member` a valid out pointer.
        let ok = unsafe { CheckTokenMembership(null_mut(), sid.0, &mut member) };
        ok != 0 && member != 0
    }

    const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    /// SYSTEM, Administrators, TrustedInstaller or the current user.
    fn trusted_sid(sid: &str, me: &str) -> bool {
        matches!(sid, "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544")
            || sid.eq_ignore_ascii_case(TRUSTED_INSTALLER)
            || sid.eq_ignore_ascii_case(me)
            || (sid == "LA" && me.ends_with("-500"))
    }

    /// In place of the current user's SID. The suffix makes [`trusted_sid`]
    /// accept the built-in Administrator, whose programs are always elevated.
    pub(super) const NOBODY: &str = "-500";

    pub(super) fn admin_owned(path: &Path) -> io::Result<Result<(), String>> {
        owned_by(path, &current_user_sid()?)
    }

    fn owned_by(path: &Path, me: &str) -> io::Result<Result<(), String>> {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if std::fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(Err(format!("{} is a link or junction", path.display())));
        }
        let sddl = security_sddl(path, OWNER_SECURITY_INFORMATION)?;
        let owner = sddl.strip_prefix("O:").unwrap_or_default();
        Ok(if trusted_sid(owner, me) {
            Ok(())
        } else {
            Err(format!("{} is owned by {owner}, not by SYSTEM or Administrators", path.display()))
        })
    }

    pub(super) fn admin_controlled(path: &Path, control: super::Control) -> io::Result<Result<(), String>> {
        controlled_by(path, control, &current_user_sid()?)
    }

    pub(super) fn controlled_by(path: &Path, control: super::Control, me: &str) -> io::Result<Result<(), String>> {
        if let Err(why) = owned_by(path, me)? {
            return Ok(Err(why));
        }
        let sddl = dacl_sddl(path)?;
        Ok(match foreign_writer(&sddl, me, control) {
            None => Ok(()),
            Some(who) => Err(format!("{} can be changed by {who}", path.display())),
        })
    }

    /// Access mask of the rights field of an SDDL ACE. Unknown codes count as
    /// everything, so a right this list misses is never treated as harmless.
    fn rights_mask(rights: &str) -> u32 {
        if let Some(hex) = rights.strip_prefix("0x") {
            return u32::from_str_radix(hex, 16).unwrap_or(u32::MAX);
        }
        let mut mask = 0;
        for pair in rights.as_bytes().chunks(2) {
            mask |= match pair {
                b"FR" | b"GR" => 0x0012_0089,
                b"FX" | b"GX" => 0x0012_00A0,
                b"CC" => 0x1,
                b"DC" => 0x2,
                b"LC" => 0x4,
                b"SW" => 0x8,
                b"RP" => 0x10,
                b"WP" => 0x20,
                b"DT" => 0x40,
                b"LO" => 0x80,
                b"CR" => 0x100,
                b"SD" => 0x1_0000,
                b"RC" => 0x2_0000,
                b"WD" => 0x4_0000,
                b"WO" => 0x8_0000,
                _ => u32::MAX,
            };
        }
        mask
    }

    /// The first principal other than administrators that an allow-ACE lets
    /// change the object (in the sense of `control`).
    pub(super) fn foreign_writer(sddl: &str, me: &str, control: super::Control) -> Option<String> {
        /// DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
        const TAKE_OVER: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
        /// Write data, append, extended attributes, attributes.
        const WRITE: u32 = 0x2 | 0x4 | 0x10 | 0x100;
        let bad = if control == super::Control::Exclusive { TAKE_OVER | WRITE } else { TAKE_OVER };
        let Some(d) = sddl.strip_prefix("D:") else { return Some("everyone (no ACL)".into()) };
        if d.starts_with("NO_ACCESS_CONTROL") {
            return Some("everyone (no ACL)".into());
        }
        for ace in d[d.find('(').unwrap_or(d.len())..].split(')') {
            let ace = ace.trim_start_matches('(');
            if ace.is_empty() {
                continue;
            }
            let parts: Vec<&str> = ace.split(';').collect();
            if parts.len() < 6 {
                return Some("an unreadable ACL entry".into());
            }
            if parts[1].contains("IO") || !matches!(parts[0], "A" | "OA" | "XA" | "ZA") || trusted_sid(parts[5], me) {
                continue;
            }
            if rights_mask(parts[2]) & bad != 0 {
                return Some(parts[5].to_string());
            }
        }
        None
    }

    /// Best effort: make Administrators the owner (needs an elevated token),
    /// so that a later SYSTEM process recognizes the object.
    pub(super) fn own_by_admins(path: &Path) {
        let mut sid = null_mut();
        // SAFETY: the string is NUL-terminated; `sid` is a valid out pointer.
        if unsafe { ConvertStringSidToSidW(wide_str("S-1-5-32-544").as_ptr(), &mut sid) } == 0 {
            return;
        }
        let sid = LocalMem(sid);
        // SAFETY: the path is NUL-terminated; `sid` is alive for the call.
        unsafe {
            SetNamedSecurityInfoW(
                wide_path(path).as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                sid.0,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
    }

    pub(super) fn is_private(path: &Path) -> io::Result<bool> {
        Ok(sddl_is_private(&dacl_sddl(path)?, &current_user_sid()?))
    }

    /// Every allow-ACE that applies to the object itself must name SYSTEM,
    /// Administrators or `user_sid`. A missing (NULL) DACL is not private.
    pub(super) fn sddl_is_private(sddl: &str, user_sid: &str) -> bool {
        let Some(d) = sddl.strip_prefix("D:") else { return false };
        if d.starts_with("NO_ACCESS_CONTROL") {
            return false;
        }
        let aces = &d[d.find('(').unwrap_or(d.len())..];
        let builtin_admin_account = user_sid.ends_with("-500");
        for ace in aces.split(')') {
            let ace = ace.trim_start_matches('(');
            if ace.is_empty() {
                continue;
            }
            let parts: Vec<&str> = ace.split(';').collect();
            if parts.len() < 6 {
                return false;
            }
            let (ty, flags, sid) = (parts[0], parts[1], parts[5]);
            if flags.contains("IO") {
                continue; // inherit-only: does not apply to this object
            }
            if !matches!(ty, "A" | "OA" | "XA" | "ZA") {
                continue; // deny / audit / other ACE types do not grant access
            }
            let ok = sid == "SY" || sid == "BA" || sid.eq_ignore_ascii_case(user_sid) || (sid == "LA" && builtin_admin_account);
            if !ok {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn what_administrators_write_is_not_for_their_other_programs() {
        let dir = tempfile::tempdir().unwrap();
        let writer = |p: &Path| imp::foreign_writer(&imp::dacl_sddl(p).unwrap(), imp::NOBODY, Control::Exclusive);
        let (sub, file) = (dir.path().join("d"), dir.path().join("f"));
        create_admins_only_dir(&sub).unwrap();
        write_admin_file(&file, b"x").unwrap();
        for p in [&sub, &file] {
            assert_eq!(writer(p).is_none(), runs_as_administrator(), "{}", p.display());
            // As an elevated administrator writes it.
            imp::set_acl(p, p.is_dir(), None).unwrap();
            assert_eq!(writer(p), None);
        }
        // The state of the agent and of the server stays open to its account.
        write_private_file(&file, b"y").unwrap();
        let me = imp::current_user_sid().unwrap();
        assert!(imp::dacl_sddl(&file).unwrap().contains(&me) || me.ends_with("-500"));
        assert!(is_private(&file).unwrap());
    }

    #[test]
    fn write_replace_and_check() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agent.key");
        write_private_file(&p, b"first").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"first");
        assert!(is_private(&p).unwrap());
        write_private_file(&p, b"second").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"second");
        assert!(is_private(&p).unwrap());
        // No temp files left behind.
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // A file written normally is not private.
        let q = dir.path().join("public.txt");
        fs::write(&q, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&q, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            // %TEMP% already inherits an owner-only ACL; add Everyone:(R).
            let st = std::process::Command::new("icacls").arg(&q).args(["/grant", "*S-1-1-0:(R)"]).output().unwrap();
            assert!(st.status.success());
        }
        assert!(!is_private(&q).unwrap());
        // Re-writing it privately removes the extra access.
        write_private_file(&q, b"y").unwrap();
        assert!(is_private(&q).unwrap());
        // Errors.
        assert!(write_private_file(&dir.path().join("missing/x"), b"x").is_err());
        assert!(is_private(&dir.path().join("nope")).is_err());
    }

    #[test]
    fn private_dir() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("state").join("pki");
        create_private_dir(&d).unwrap();
        assert!(d.is_dir());
        assert!(is_private(&d).unwrap());
        create_private_dir(&d).unwrap(); // idempotent
        write_private_file(&d.join("agent.key"), b"k").unwrap();
        assert!(is_private(&d.join("agent.key")).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn unix_modes() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        fs::write(&p, b"old").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).unwrap();
        write_private_file(&p, b"new").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let d = dir.path().join("d");
        create_private_dir(&d).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_private(&d).unwrap());
        create_private_dir(&d).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_verified_with_icacls() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agent.key");
        write_private_file(&p, b"secret").unwrap();
        let sid = imp::current_user_sid().unwrap();
        let sddl = imp::dacl_sddl(&p).unwrap();
        assert!(sddl.starts_with("D:P"), "{sddl}");
        // The built-in Administrator account (hosted CI runners) is written as the alias LA.
        let names_me = sddl.contains(&sid) || (sid.ends_with("-500") && sddl.contains(";;;LA)"));
        assert!(names_me, "{sddl}");
        // icacls output (names are localized; flags are not):
        // exactly three full-control entries, none inherited.
        let out = std::process::Command::new("icacls").arg(&p).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{text}");
        assert_eq!(text.matches(":(F)").count(), 3, "{text}");
        assert!(!text.contains("(I)"), "{text}");

        // Directory: inheritable entries, and children inherit owner-only access.
        let d = dir.path().join("state");
        create_private_dir(&d).unwrap();
        let out = std::process::Command::new("icacls").arg(&d).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.matches(":(OI)(CI)(F)").count(), 3, "{text}");
        let child = d.join("plain.txt");
        fs::write(&child, b"x").unwrap();
        assert!(is_private(&child).unwrap());
    }

    /// `whoami /groups` lists Administrators as "used for deny only" in an
    /// unelevated administrator's token: that does not count as administrator.
    #[cfg(windows)]
    #[test]
    fn administrator_means_an_enabled_group() {
        let out = std::process::Command::new("whoami").args(["/groups", "/fo", "csv", "/nh"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        // the integrity level is the language-independent sign of an elevated token
        let high = text.contains("S-1-16-12288") || text.contains("S-1-16-16384");
        assert_eq!(imp::is_admin(), high && text.contains("S-1-5-32-544"), "{text}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_sddl_parser() {
        let me = "S-1-5-21-1-2-3-1001";
        assert!(imp::sddl_is_private(&format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})"), me));
        assert!(imp::sddl_is_private(&format!("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;{me})"), me));
        assert!(imp::sddl_is_private("D:P", me));
        assert!(imp::sddl_is_private("D:P(D;;FA;;;WD)(A;OICIIO;FA;;;BU)(A;;FA;;;SY)", me));
        assert!(!imp::sddl_is_private("D:P(A;;FA;;;SY)(A;;FR;;;BU)", me));
        assert!(!imp::sddl_is_private("D:(A;;FA;;;WD)", me));
        assert!(!imp::sddl_is_private("D:(A;;0x1200a9;;;AU)", me));
        assert!(!imp::sddl_is_private("D:NO_ACCESS_CONTROL", me));
        assert!(!imp::sddl_is_private("", me));
        assert!(!imp::sddl_is_private("D:P(A;;FA;;;S-1-5-21-9-9-9-1002)", me));
    }

    #[test]
    fn admin_control_of_directories() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("a").join("trust");
        create_admin_dir(&d).unwrap();
        create_admin_dir(&d).unwrap();
        assert_eq!(admin_controlled(&d, Control::Exclusive).unwrap(), Ok(()));
        let f = d.join("f");
        write_private_file(&f, b"x").unwrap();
        assert_eq!(admin_controlled(&f, Control::Exclusive).unwrap(), Ok(()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&d, &link).unwrap();
            assert!(create_admin_dir(&link).is_err(), "a planted link is refused");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(admin_controlled(&f, Control::Exclusive).unwrap().is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn foreign_writers_are_found() {
        use imp::foreign_writer as fw;
        let me = "S-1-5-21-1-2-3-1001";
        let (ex, an) = (Control::Exclusive, Control::Ancestor);
        // agent.toml as installed: the service account may read.
        assert_eq!(fw("D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-80-1)", me, ex), None);
        assert_eq!(fw("D:AI(A;ID;0x1200a9;;;BU)(A;ID;FA;;;SY)", me, ex), None);
        assert_eq!(fw("D:P(A;;FA;;;SY)(A;;0x1301bf;;;S-1-5-80-1)", me, ex).as_deref(), Some("S-1-5-80-1"));
        assert_eq!(fw("D:P(A;;FA;;;S-1-5-21-1-2-3-1002)", me, ex).as_deref(), Some("S-1-5-21-1-2-3-1002"));
        // What %ProgramData% passes on: users may add entries, nothing more.
        let pd = "D:AI(A;OICIID;FA;;;SY)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)";
        assert_eq!(fw(pd, me, an), None);
        assert_eq!(fw(pd, me, ex).as_deref(), Some("BU"));
        for all in ["D:NO_ACCESS_CONTROL", "", "D:P(A;;GA;;;WD)", "D:P(A;;??;;;WD)"] {
            assert!(fw(all, me, an).is_some(), "{all}");
        }
    }
}
