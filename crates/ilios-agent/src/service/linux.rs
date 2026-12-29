//! systemd integration without libsystemd.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

use super::{HELPER_SERVICE, HELPER_UNIT, MAIN_SERVICE, MAIN_UNIT};

/// Send one `sd_notify` message. Silently does nothing outside systemd.
pub fn sd_notify(msg: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    if let Err(e) = send(&path.to_string_lossy(), msg) {
        tracing::debug!(error = %e, "sd_notify failed");
    }
}

fn send(path: &str, msg: &str) -> std::io::Result<()> {
    let sock = UnixDatagram::unbound()?;
    if let Some(name) = path.strip_prefix('@') {
        // Abstract namespace socket.
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        sock.send_to_addr(msg.as_bytes(), &addr)?;
    } else {
        sock.send_to(msg.as_bytes(), path)?;
    }
    Ok(())
}

/// Where this program puts the units, and where the packages do.
const UNIT_DIR: &str = "/etc/systemd/system";
const PACKAGE_UNIT_DIRS: [&str; 2] = ["/usr/lib/systemd/system", "/lib/systemd/system"];
const BIN_PATH: &str = "/usr/bin/ilios-agent";

fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().with_context(|| format!("cannot run {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {} failed ({}): {}", args.join(" "), out.status, String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn require_root() -> Result<()> {
    if crate::platform::effective_uid() != Some(0) {
        bail!("this command must be run as root (try: sudo ilios-agent service ...)");
    }
    Ok(())
}

/// The folder of the units in use. Those of a package are replaced where they
/// are: in /etc they would hide the ones that a later package brings.
fn unit_dir<'a>(own: &'a Path, package: &[&'a Path]) -> &'a Path {
    let has = |d: &&Path| [MAIN_SERVICE, HELPER_SERVICE].iter().any(|s| d.join(format!("{s}.service")).exists());
    std::iter::once(own).chain(package.iter().copied()).find(has).unwrap_or(own)
}

/// Install the binary to /usr/bin, create the `ilios-agent` system user and
/// directories, write both units and enable them. Services that run are
/// restarted. This is also how units of an earlier version are renewed, which
/// an update of the executable alone does not do.
pub fn install(agent_user: &str, state_dir: &Path) -> Result<Vec<String>> {
    require_root()?;
    let mut done = Vec::new();
    // 1. binary
    let me = std::env::current_exe().context("cannot locate own executable")?;
    let target = PathBuf::from(BIN_PATH);
    if std::fs::canonicalize(&me).ok() != std::fs::canonicalize(&target).ok() {
        let tmp = target.with_extension("install-tmp");
        std::fs::copy(&me, &tmp).with_context(|| format!("cannot copy {} to {}", me.display(), tmp.display()))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, &target)?;
        done.push(format!("installed binary {BIN_PATH}"));
    }
    // 2. service account
    if crate::platform::lookup_user(agent_user).is_none() {
        let nologin = if Path::new("/usr/sbin/nologin").exists() { "/usr/sbin/nologin" } else { "/sbin/nologin" };
        run("useradd", &["--system", "--no-create-home", "--home-dir", "/nonexistent", "--shell", nologin, agent_user])?;
        done.push(format!("created system user {agent_user}"));
    }
    let (uid, gid) = crate::platform::lookup_user(agent_user).context("service account missing after useradd")?;
    // 3. directories
    std::fs::create_dir_all("/etc/ilios")?;
    let cfg = Path::new("/etc/ilios/agent.toml");
    if !cfg.exists() {
        std::fs::write(cfg, crate::config::AgentConfig::example_toml())?;
        done.push("wrote /etc/ilios/agent.toml".into());
    }
    std::fs::create_dir_all(state_dir)?;
    std::os::unix::fs::chown(state_dir, Some(uid), Some(gid))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    chown_recursive(state_dir, uid, gid).with_context(|| format!("cannot change the owner of {}", state_dir.display()))?;
    done.push(format!("state directory {} owned by {agent_user}", state_dir.display()));
    // 4. units
    let main =
        MAIN_UNIT.replace("User=ilios-agent", &format!("User={agent_user}")).replace("Group=ilios-agent", &format!("Group={agent_user}"));
    let dir = unit_dir(Path::new(UNIT_DIR), &PACKAGE_UNIT_DIRS.map(Path::new));
    let units = [format!("{HELPER_SERVICE}.service"), format!("{MAIN_SERVICE}.service")];
    for (unit, text) in units.iter().zip([HELPER_UNIT, &main]) {
        crate::fsutil::write_atomic(&dir.join(unit), text.as_bytes())?;
    }
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", &units[0], &units[1]])?;
    done.push(format!("installed and enabled {MAIN_SERVICE}.service and {HELPER_SERVICE}.service in {}", dir.display()));
    // 5. what runs has the old units
    if run("systemctl", &["is-active", &units[0], &units[1]]).is_ok() {
        run("systemctl", &["try-restart", &units[0], &units[1]]).context("the units were written, but the services did not restart")?;
        done.push("restarted the running services".into());
    }
    Ok(done)
}

/// Give everything below `dir` to the agent. The agent may be running and can
/// rename what is in there at any moment, so no name is looked up twice:
/// every entry is opened once, without following links, and what is looked at
/// is what is changed.
fn chown_recursive(dir: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let open = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(dir)?;
    chown_entries(&open, uid, gid, 0)
}

fn chown_entries(dir: &std::fs::File, uid: u32, gid: u32, depth: u32) -> std::io::Result<()> {
    use std::io::Error;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    if depth > 32 {
        return Err(Error::other("folders are nested too deeply"));
    }
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let name = entry?.file_name();
        // The helper's private module state stays root-owned.
        if name == "helper-modules" {
            continue;
        }
        let name = std::ffi::CString::new(name.as_bytes())?;
        // SAFETY: `name` is a C string and `dir` an open folder.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                continue; // a file the running agent has just finished with
            }
            return Err(e);
        }
        // SAFETY: the descriptor is new and belongs to the File.
        let entry = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: `entry` is open; `st` is only read after fstat filled it.
        let (st, r) = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            let r = libc::fstat(entry.as_raw_fd(), &mut st);
            (st, r)
        };
        if r != 0 {
            return Err(Error::last_os_error());
        }
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if !is_dir && st.st_nlink > 1 && st.st_uid != uid {
            tracing::warn!("{name:?} has a second name elsewhere and keeps its owner");
            continue;
        }
        // SAFETY: `entry` is open, and the empty name stands for itself.
        let r = unsafe { libc::fchownat(entry.as_raw_fd(), c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) };
        if r != 0 {
            return Err(Error::last_os_error());
        }
        if is_dir {
            // SAFETY: as above; the descriptor is new and belongs to the File.
            let sub = unsafe {
                let fd = libc::openat(entry.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(Error::last_os_error());
                }
                std::fs::File::from_raw_fd(fd)
            };
            chown_entries(&sub, uid, gid, depth + 1)?;
        }
    }
    Ok(())
}

/// Stop, disable and remove both units (binary, user and state are kept).
pub fn uninstall() -> Result<Vec<String>> {
    require_root()?;
    let mut done = Vec::new();
    let units = [format!("{MAIN_SERVICE}.service"), format!("{HELPER_SERVICE}.service")];
    let _ = run("systemctl", &["disable", "--now", &units[0], &units[1]]);
    for u in &units {
        let p = Path::new(UNIT_DIR).join(u);
        if p.exists() {
            std::fs::remove_file(&p)?;
            done.push(format!("removed {}", p.display()));
        }
    }
    run("systemctl", &["daemon-reload"])?;
    done.push("state directory, configuration, binary and service account were kept".into());
    Ok(done)
}

pub fn start() -> Result<()> {
    run("systemctl", &["start", &format!("{HELPER_SERVICE}.service"), &format!("{MAIN_SERVICE}.service")])?;
    Ok(())
}

/// Restart the main unit if it runs.
pub fn restart_main() -> Result<()> {
    run("systemctl", &["try-restart", "--no-block", &format!("{MAIN_SERVICE}.service")])?;
    Ok(())
}

pub fn stop() -> Result<()> {
    run("systemctl", &["stop", &format!("{MAIN_SERVICE}.service"), &format!("{HELPER_SERVICE}.service")])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As the owner of the files this changes nothing, but the walk is the same.
    #[test]
    fn owner_change_follows_no_links() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let (state, outside) = (d.path().join("state"), d.path().join("outside"));
        std::fs::create_dir_all(state.join("a/b")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("f"), "x").unwrap();
        std::fs::write(state.join("a/b/f"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, state.join("link")).unwrap();
        let me = std::fs::metadata(&state).unwrap();
        let root = crate::platform::effective_uid() == Some(0);
        let (uid, gid) = if root { (12345, 12345) } else { (me.uid(), me.gid()) };
        chown_recursive(&state, uid, gid).unwrap();
        let owner = |p: &Path| std::fs::symlink_metadata(p).unwrap().uid();
        assert_eq!((owner(&state.join("a/b/f")), owner(&state.join("link"))), (uid, uid));
        assert_eq!((owner(&outside), owner(&outside.join("f"))), (me.uid(), me.uid()), "nothing behind a link changes");
        assert!(chown_recursive(&state.join("link"), uid, gid).is_err());
    }

    #[test]
    fn notify_reaches_socket() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("notify.sock");
        let rx = UnixDatagram::bind(&p).unwrap();
        send(p.to_str().unwrap(), "READY=1").unwrap();
        let mut buf = [0u8; 64];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        // abstract socket
        use std::os::linux::net::SocketAddrExt;
        let name = format!("ilios-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let rx = UnixDatagram::bind_addr(&addr).unwrap();
        send(&format!("@{name}"), "WATCHDOG=1").unwrap();
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"WATCHDOG=1");
    }

    #[test]
    fn units_are_renewed_where_they_are() {
        let d = tempfile::tempdir().unwrap();
        let [etc, usr, lib] = ["etc", "usr", "lib"].map(|n| d.path().join(n));
        for p in [&etc, &usr, &lib] {
            std::fs::create_dir(p).unwrap();
        }
        let dir = || unit_dir(&etc, &[&usr, &lib]);
        assert_eq!(dir(), etc);
        std::fs::write(usr.join("ilios-agent-helper.service"), "old").unwrap();
        assert_eq!(dir(), usr);
        std::fs::write(etc.join("ilios-agent.service"), "wins over the package").unwrap();
        assert_eq!(dir(), etc);
    }

    #[test]
    fn units_are_hardened() {
        for k in ["NoNewPrivileges=yes", "ProtectSystem=strict", "User=ilios-agent", "Type=notify", "CapabilityBoundingSet="] {
            assert!(MAIN_UNIT.contains(k), "{k}");
        }
        for k in ["RestrictAddressFamilies=AF_UNIX AF_NETLINK\n", "IPAddressDeny=any", "User=root", "helper --service"] {
            assert!(HELPER_UNIT.contains(k), "{k}");
        }
        // These hide from the modules what they are there to watch.
        for k in ["PrivateNetwork=", "PrivateTmp=", "ProtectClock=", "ProtectProc=", "PrivateDevices=", "ProtectKernelLogs="] {
            assert!(!HELPER_UNIT.lines().any(|l| l.starts_with(k)), "{k}");
        }
    }
}
