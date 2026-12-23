//! One process per state directory.
//!
//! Two agents on one directory would report every event twice, move each
//! other's read positions and compete for the buffer. The main process holds
//! the lock on the state directory for its whole life, the helper the one on
//! its own directory: its collectors keep read positions there too, and on
//! Linux a second helper would take over the socket of the first.
//!
//! The operating system releases the lock when the process ends, however it
//! ends; nothing is left behind that could refuse the next start. On Linux it
//! is a `flock` on the directory itself, on Windows the file `agent.lock`,
//! opened without sharing.
//!
//! Not locked: `enroll`, which is meant to work while the agent runs (it
//! replaces the identity files, which the agent reads again when it connects;
//! it touches neither buffer nor read positions), `pin-update-key` (one file,
//! replaced atomically), and the commands that leave the state alone (`status`,
//! `modules`, `version`, and `collect`, which works in a temporary directory).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

/// How long a starting process waits for its predecessor (restart of the
/// service, update, rollback) to end.
pub const HANDOVER_WAIT: Duration = Duration::from_secs(10);

/// Another process holds the lock.
#[derive(Debug, thiserror::Error)]
#[error(
    "another ilios-agent process is already using {}; probably the installed service is running (see `ilios-agent status`)",
    .0.display()
)]
pub struct InUse(PathBuf);

/// The lock; held until dropped or until the process ends.
#[derive(Debug)]
pub struct StateLock(#[allow(dead_code)] Option<File>);

impl StateLock {
    /// Lock the existing directory `dir`, waiting up to `wait` for another
    /// process. Then the error is an [`InUse`].
    pub fn acquire(dir: &Path, wait: Duration) -> Result<StateLock> {
        let until = Instant::now() + wait;
        loop {
            match imp::try_lock(dir) {
                Ok(Some(f)) => return Ok(StateLock(Some(f))),
                Ok(None) if Instant::now() >= until => return Err(InUse(dir.to_path_buf()).into()),
                Ok(None) => std::thread::sleep(Duration::from_millis(100).min(wait)),
                Err(e) if imp::unsupported(&e) => {
                    // Some network file systems. Not a reason to stop monitoring.
                    tracing::warn!(dir = %dir.display(), error = %e, "the file system cannot lock the state directory; a second agent on it would not be noticed");
                    return Ok(StateLock(None));
                }
                Err(e) => return Err(e).with_context(|| format!("cannot lock the state directory {}", dir.display())),
            }
        }
    }

    /// Whether a running process has locked `dir`.
    pub fn is_held(dir: &Path) -> bool {
        Self::acquire(dir, Duration::ZERO).is_err_and(|e| e.is::<InUse>())
    }

    /// For the start of a process, before it does or counts anything: only a
    /// lock held by another process is an error. A directory that does not
    /// exist or cannot be opened is left to the actual start to report.
    pub fn at_start(dir: &Path) -> Result<Option<StateLock>> {
        if !dir.is_dir() {
            return Ok(None);
        }
        match Self::acquire(dir, HANDOVER_WAIT) {
            // Without support for locks: tried again, and reported, once there is a log.
            Ok(l) => Ok(l.0.is_some().then_some(l)),
            Err(e) if e.is::<InUse>() => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// The lock taken [`at_start`](Self::at_start), or a new one.
    pub async fn or_acquire(have: Option<StateLock>, dir: &Path) -> Result<StateLock> {
        if let Some(l) = have {
            return Ok(l);
        }
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || Self::acquire(&dir, HANDOVER_WAIT)).await.context("locking the state directory failed")?
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    /// `None`: held by another process. The directory itself, not a file in it:
    /// a file created by root in a console could shut out the service account.
    pub fn try_lock(dir: &Path) -> io::Result<Option<File>> {
        let f = File::open(dir)?;
        // SAFETY: a valid descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(f));
        }
        match io::Error::last_os_error() {
            e if matches!(e.raw_os_error(), Some(libc::EWOULDBLOCK | libc::EINTR)) => Ok(None),
            e => Err(e),
        }
    }

    pub fn unsupported(e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(libc::ENOLCK | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL | libc::EBADF))
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    /// `None`: held by another process.
    pub fn try_lock(dir: &Path) -> io::Result<Option<File>> {
        match File::options().write(true).create(true).truncate(false).share_mode(0).open(dir.join("agent.lock")) {
            Ok(f) => Ok(Some(f)),
            Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn unsupported(_: &io::Error) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_is_refused_and_waits_for_a_handover() {
        let dir = tempfile::tempdir().unwrap();
        let first = StateLock::acquire(dir.path(), Duration::ZERO).unwrap();
        let e = StateLock::acquire(dir.path(), Duration::from_millis(300)).unwrap_err();
        assert!(e.is::<InUse>());
        let text = format!("{e:#}");
        assert!(text.contains(&dir.path().display().to_string()) && text.contains("ilios-agent status"), "{text}");

        let ending = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(first);
        });
        let t = Instant::now();
        let second = StateLock::acquire(dir.path(), Duration::from_secs(20)).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(400));
        ending.join().unwrap();
        drop(second);
        assert!(StateLock::at_start(dir.path()).unwrap().is_some());
        assert!(StateLock::at_start(&dir.path().join("missing")).unwrap().is_none());
    }
}
