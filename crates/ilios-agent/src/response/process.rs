//! `stop_process`: end exactly the process that an event has described.

use chrono::{DateTime, Duration, Utc};

use super::*;

/// The process as recorded in the event.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub pid: u32,
    pub start_time: DateTime<Utc>,
    pub exe: String,
}

/// What an opened process is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    pub start_time: Option<DateTime<Utc>>,
    pub exe: Option<String>,
    /// Marked as critical by the operating system.
    pub critical: bool,
}

/// A process that is held open: its pid cannot become another one's.
pub trait Opened {
    fn facts(&self) -> Result<Facts>;
    /// End it and wait a moment until it is gone.
    fn end(&self) -> Result<()>;
}

pub trait Processes: Send + Sync {
    /// `None`: there is no such process.
    fn open(&self, pid: u32) -> Result<Option<Box<dyn Opened>>>;
}

/// Difference allowed between the recorded start time and the one read now. On
/// Linux both are computed from the time of the last start of the computer,
/// which the kernel gives in seconds.
const START_TOLERANCE_MS: i64 = if cfg!(windows) { 1 } else { 2000 };

pub enum StopError {
    /// Nothing was done.
    Refused(String),
    Failed(anyhow::Error),
}

/// Stop `target`, if the process with its pid is the same and may be stopped.
pub fn stop(processes: &dyn Processes, target: &Target) -> Result<String, StopError> {
    if matches!(target.pid, 0 | 1 | 4) {
        return Err(StopError::Refused(format!("process {} belongs to the operating system", target.pid)));
    }
    if target.pid == std::process::id() {
        return Err(StopError::Refused("this is the ILIOS agent".into()));
    }
    let gone = || StopError::Refused(format!("process {} does not exist any more", target.pid));
    let p = processes.open(target.pid).map_err(StopError::Failed)?.ok_or_else(gone)?;
    let facts = p.facts().map_err(StopError::Failed)?;
    let own = std::env::current_exe().unwrap_or_default();
    judge(target, &facts, &own.to_string_lossy()).map_err(StopError::Refused)?;
    p.end().map_err(StopError::Failed)?;
    Ok(format!("process {} ({}) was ended", target.pid, target.exe))
}

/// Whether the opened process is the target and may be stopped.
fn judge(t: &Target, f: &Facts, own: &str) -> Result<(), String> {
    let (Some(start), Some(exe)) = (f.start_time, f.exe.as_deref()) else {
        return Err(format!("process {} cannot be identified (no executable or start time)", t.pid));
    };
    if (start - t.start_time).abs() > Duration::milliseconds(START_TOLERANCE_MS) {
        return Err(format!("process {} is another one than in the event: it started at {start}", t.pid));
    }
    let (exe, wanted) = (normal(exe), normal(&t.exe));
    if exe != wanted {
        return Err(format!("process {} is another one than in the event: it runs {exe}", t.pid));
    }
    if f.critical {
        return Err("the operating system marks this process as critical".into());
    }
    if let Some(why) = protected(&exe, &normal(own)) {
        return Err(why.into());
    }
    Ok(())
}

/// Windows does not distinguish upper and lower case; Linux marks an
/// executable that was deleted after the start.
fn normal(exe: &str) -> String {
    if cfg!(windows) { exe.replace('/', "\\").to_lowercase() } else { exe.strip_suffix(" (deleted)").unwrap_or(exe).to_string() }
}

/// Why a process of this executable is never stopped. By path, not by name
/// alone: a program that calls itself `sshd` in `/tmp` can be stopped.
fn protected(exe: &str, own: &str) -> Option<&'static str> {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let split = |p: &str| p.rsplit_once(sep).map(|(d, n)| (d.to_string(), n.to_string())).unwrap_or_default();
    let ((dir, name), (own_dir, _)) = (split(exe), split(own));
    if exe == own || (dir == own_dir && name.starts_with("ilios-")) {
        return Some("this process belongs to ILIOS");
    }
    const SYSTEM: &str = "this process belongs to the start, session or logon of the operating system";
    if cfg!(windows) {
        const NAMES: [&str; 13] = [
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "lsaiso.exe",
            "lsm.exe",
            "logonui.exe",
            "userinit.exe",
            "sihost.exe",
            "dwm.exe",
            "fontdrvhost.exe",
        ];
        // The drive and folder of Windows are not always C:\Windows.
        return (NAMES.contains(&name.as_str()) && dir.ends_with("\\system32")).then_some(SYSTEM);
    }
    let of_system = ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/"]
        .iter()
        .any(|d| exe.starts_with(d));
    const NAMES: [&str; 17] = [
        "init",
        "login",
        "agetty",
        "getty",
        "sshd",
        "sshd-session",
        "sshd-auth",
        "dbus-daemon",
        "dbus-broker",
        "dbus-broker-launch",
        "gdm",
        "gdm3",
        "gdm-session-worker",
        "lightdm",
        "sddm",
        "sddm-helper",
        "polkitd",
    ];
    // systemd itself, also as the manager of a user, logind, journald, udevd …
    (of_system && (NAMES.contains(&name.as_str()) || name.starts_with("systemd"))).then_some(SYSTEM)
}

pub fn system() -> Arc<dyn Processes> {
    Arc::new(imp::System)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    use super::*;

    pub struct System;

    struct Process {
        pid: u32,
        fd: OwnedFd,
    }

    impl Processes for System {
        fn open(&self, pid: u32) -> Result<Option<Box<dyn Opened>>> {
            let p = libc::pid_t::try_from(pid).context("not a process id")?;
            // SAFETY: plain system call without pointers.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p, 0) };
            if fd < 0 {
                let e = std::io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::ESRCH) => Ok(None),
                    Some(libc::ENOSYS) => bail!("this kernel cannot address a process safely (Linux 5.3 or later is needed)"),
                    _ => Err(e).context("the process cannot be opened"),
                };
            }
            // SAFETY: a new descriptor that nobody else owns.
            let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            Ok(Some(Box::new(Process { pid, fd })))
        }
    }

    impl Process {
        /// Whether the process ends within `ms`.
        fn ended(&self, ms: i32) -> bool {
            let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, ms) == 1 }
        }
    }

    impl Opened for Process {
        fn facts(&self) -> Result<Facts> {
            let base = PathBuf::from("/proc").join(self.pid.to_string());
            let facts = Facts { start_time: start_time(&base), exe: link(&base.join("exe")), critical: false };
            // If it still runs now, /proc has shown this process and not a later one with its pid.
            if self.ended(0) {
                return Ok(Facts::default());
            }
            Ok(facts)
        }

        fn end(&self) -> Result<()> {
            let none = std::ptr::null::<libc::siginfo_t>();
            // SAFETY: a valid pidfd; a null siginfo is allowed.
            if unsafe { libc::syscall(libc::SYS_pidfd_send_signal, self.fd.as_raw_fd(), libc::SIGKILL, none, 0) } != 0 {
                return Err(std::io::Error::last_os_error()).context("the process cannot be ended");
            }
            if !self.ended(5000) {
                bail!("the process was told to end but is still there after 5 seconds");
            }
            Ok(())
        }
    }

    fn link(p: &Path) -> Option<String> {
        std::fs::read_link(p).ok().map(|p| p.display().to_string())
    }

    /// As in the events of `linux.process`.
    fn start_time(base: &Path) -> Option<DateTime<Utc>> {
        let stat = std::fs::read_to_string(base.join("stat")).ok()?;
        // The name in brackets may contain spaces and brackets; the start time is field 22.
        let ticks: u64 = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()?;
        let boot: i64 = std::fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
        // SAFETY: no pointers.
        let tck = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok().filter(|t| *t > 0)?;
        DateTime::from_timestamp(boot + (ticks / tck) as i64, ((ticks % tck) * (1_000_000_000 / tck)) as u32)
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, IsProcessCritical, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    };

    use super::*;

    pub struct System;

    struct Process(HANDLE);

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: opened in `open`, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Processes for System {
        fn open(&self, pid: u32) -> Result<Option<Box<dyn Opened>>> {
            let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
            // SAFETY: no pointers.
            let h = unsafe { OpenProcess(access, 0, pid) };
            if h.is_null() {
                // SAFETY: no arguments.
                if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
                    return Ok(None);
                }
                return Err(std::io::Error::last_os_error()).context("the process cannot be opened (it may be protected)");
            }
            Ok(Some(Box::new(Process(h))))
        }
    }

    impl Opened for Process {
        fn facts(&self) -> Result<Facts> {
            // An open handle also keeps a process that has ended.
            // SAFETY: valid handle.
            if unsafe { WaitForSingleObject(self.0, 0) } == WAIT_OBJECT_0 {
                return Ok(Facts::default());
            }
            let mut critical = 0;
            // SAFETY: valid handle and out pointer.
            if unsafe { IsProcessCritical(self.0, &mut critical) } == 0 {
                return Err(std::io::Error::last_os_error()).context("cannot find out whether the process is critical");
            }
            let mut t = [FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 }; 4];
            let [c, e, k, u] = &mut t;
            // SAFETY: valid handle and out pointers.
            let start_time = (unsafe { GetProcessTimes(self.0, c, e, k, u) } != 0)
                .then(|| ((u64::from(t[0].dwHighDateTime)) << 32) | u64::from(t[0].dwLowDateTime))
                .and_then(from_filetime);
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            // SAFETY: the buffer holds `len` characters.
            let exe = (unsafe { QueryFullProcessImageNameW(self.0, 0, buf.as_mut_ptr(), &mut len) } != 0)
                .then(|| String::from_utf16_lossy(&buf[..len as usize]));
            Ok(Facts { start_time, exe, critical: critical != 0 })
        }

        fn end(&self) -> Result<()> {
            // SAFETY: valid handle.
            if unsafe { TerminateProcess(self.0, 1) } == 0 {
                return Err(std::io::Error::last_os_error()).context("the process cannot be ended");
            }
            // SAFETY: valid handle.
            if unsafe { WaitForSingleObject(self.0, 5000) } != WAIT_OBJECT_0 {
                bail!("the process was told to end but is still there after 5 seconds");
            }
            Ok(())
        }
    }

    /// 100 ns since 1601.
    fn from_filetime(t: u64) -> Option<DateTime<Utc>> {
        let since_1970 = i64::try_from(t).ok()? - 116_444_736_000_000_000;
        DateTime::from_timestamp(since_1970.div_euclid(10_000_000), (since_1970.rem_euclid(10_000_000) * 100) as u32)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::*;

    pub struct System;

    impl Processes for System {
        fn open(&self, _pid: u32) -> Result<Option<Box<dyn Opened>>> {
            bail!("not supported on this operating system")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(exe: &str, start: DateTime<Utc>) -> Facts {
        Facts { start_time: Some(start), exe: Some(exe.into()), critical: false }
    }

    #[test]
    fn only_the_recorded_process_is_stopped() {
        let start = Utc::now();
        let (bad, own) = if cfg!(windows) {
            (r"C:\Users\Public\Evil.exe", r"C:\Program Files\ILIOS\ilios-agent.exe")
        } else {
            ("/tmp/evil", "/usr/bin/ilios-agent")
        };
        let t = Target { pid: 4711, start_time: start, exe: bad.into() };
        let judge = |f: &Facts| judge(&t, f, own);
        assert_eq!(judge(&facts(bad, start)), Ok(()));
        assert!(judge(&facts(bad, start + Duration::seconds(3))).unwrap_err().contains("another one"), "the pid was used again");
        assert!(judge(&facts(own, start)).unwrap_err().contains("another one"));
        assert!(judge(&Facts { critical: true, ..facts(bad, start) }).unwrap_err().contains("critical"));
        assert!(judge(&Facts::default()).is_err() && judge(&Facts { exe: None, ..facts(bad, start) }).is_err());
        #[cfg(windows)]
        assert_eq!(judge(&facts(r"c:\users\public\EVIL.EXE", start)), Ok(()));
        #[cfg(not(windows))]
        assert_eq!(judge(&facts("/tmp/evil (deleted)", start)), Ok(()), "it deleted its file");
    }

    #[test]
    fn processes_of_ilios_and_the_system_are_protected() {
        #[cfg(windows)]
        let (own, never, may) = (
            r"C:\Program Files\ILIOS\ilios-agent.exe",
            vec![
                r"C:\Program Files\ILIOS\ilios-agent.exe",
                r"C:\Program Files\ILIOS\ilios-server.exe",
                r"C:\Windows\System32\winlogon.exe",
                r"D:\WINNT\system32\LSASS.exe",
            ],
            vec![r"C:\Users\Public\lsass.exe", r"C:\Temp\ilios-agent.exe", r"C:\Windows\System32\notepad.exe"],
        );
        #[cfg(not(windows))]
        let (own, never, may) = (
            "/usr/bin/ilios-agent",
            vec!["/usr/bin/ilios-agent", "/usr/bin/ilios-server", "/usr/lib/systemd/systemd-logind", "/usr/sbin/sshd", "/sbin/init"],
            vec!["/tmp/sshd", "/usr/local/bin/ilios-agent", "/usr/bin/python3.13", "/home/a/systemd"],
        );
        for p in never {
            assert!(protected(&normal(p), &normal(own)).is_some(), "{p}");
        }
        for p in may {
            assert_eq!(protected(&normal(p), &normal(own)), None, "{p}");
        }
    }

    struct Nothing;
    impl Processes for Nothing {
        fn open(&self, pid: u32) -> Result<Option<Box<dyn Opened>>> {
            assert!(!matches!(pid, 0 | 1 | 4), "not even opened");
            Ok(None)
        }
    }

    #[test]
    fn system_pids_are_refused_before_anything_is_opened() {
        for pid in [0, 1, 4, std::process::id(), 99] {
            let t = Target { pid, start_time: Utc::now(), exe: "/x".into() };
            assert!(matches!(stop(&Nothing, &t), Err(StopError::Refused(_))), "{pid}");
        }
    }

    /// With a child process of this test.
    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn a_real_process_is_ended_only_when_it_matches() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap()
        } else {
            std::process::Command::new("sleep").arg("60").spawn().unwrap()
        };
        // Until the new program is loaded (Linux).
        std::thread::sleep(std::time::Duration::from_millis(300));
        let sys = system();
        let f = sys.open(child.id()).unwrap().expect("it runs").facts().unwrap();
        let t = Target { pid: child.id(), start_time: f.start_time.unwrap(), exe: f.exe.unwrap() };
        assert!((Utc::now() - t.start_time).num_seconds().abs() < 10, "{t:?}");
        let other_time = Target { start_time: t.start_time - Duration::minutes(1), ..t.clone() };
        let other_exe = Target { exe: format!("{}x", t.exe), ..t.clone() };
        for wrong in [other_time, other_exe] {
            assert!(matches!(stop(&*sys, &wrong), Err(StopError::Refused(_))));
        }
        assert!(child.try_wait().unwrap().is_none(), "still running");
        assert!(stop(&*sys, &t).is_ok());
        assert!(!child.wait().unwrap().success());
        assert!(matches!(stop(&*sys, &t), Err(StopError::Refused(_))), "gone");
    }
}
