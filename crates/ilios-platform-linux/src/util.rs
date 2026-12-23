//! Small shared helpers: manifests, persisted state, backoff, user lookup,
//! hashing and file helpers.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use ilios_core::{CollectorError, Event, ModuleKind, ModuleManifest, OsFamily, PrivacyPolicy};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

/// Version of every module in this crate.
pub const MODULE_VERSION: &str = "0.1.0";

/// Manifest skeleton for a Linux module.
pub fn manifest(id: &str, name: &str, description: &str) -> ModuleManifest {
    let mut m = ModuleManifest::new(id, name, MODULE_VERSION, ModuleKind::Linux, description);
    m.platforms = vec![OsFamily::Linux];
    m
}

/// Sleep for `d`, returning `false` early when `cancel` fires.
pub async fn sleep_or_cancel(cancel: &CancellationToken, d: Duration) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(d) => true,
    }
}

/// Parse module settings; `null` means defaults.
pub fn parse_settings<T: DeserializeOwned + Default>(v: &serde_json::Value) -> Result<T, CollectorError> {
    if v.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(v.clone()).map_err(|e| CollectorError::Config(e.to_string()))
}

/// A JSON state file inside the module state directory, written atomically
/// with owner-only permissions.
#[derive(Debug, Clone)]
pub struct StateFile {
    path: PathBuf,
}

impl StateFile {
    pub fn new(dir: &Path, name: &str) -> Self {
        StateFile { path: dir.join(name) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the state; `None` when missing or unreadable (a corrupt file is
    /// treated like a missing one and logged).
    pub fn load<T: DeserializeOwned>(&self) -> Option<T> {
        let data = fs::read(&self.path).ok()?;
        match serde_json::from_slice(&data) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(path = %self.path.display(), error = %e, "ignoring corrupt state file");
                None
            }
        }
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn save<T: Serialize>(&self, v: &T) -> std::io::Result<()> {
        let data = serde_json::to_vec(v).map_err(std::io::Error::other)?;
        write_atomic(&self.path, &data)
    }
}

/// Write a file atomically (temp file + rename), mode 0600.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        // Never write through something that is already there (a planted link).
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Exponential backoff.
#[derive(Debug, Clone)]
pub struct Backoff {
    cur: Duration,
    min: Duration,
    max: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Backoff { cur: min, min, max }
    }
    pub fn next_delay(&mut self) -> Duration {
        let d = self.cur;
        self.cur = (self.cur * 2).min(self.max);
        d
    }
    pub fn reset(&mut self) {
        self.cur = self.min;
    }
}

/// Locate an executable in `PATH` and the usual system directories.
pub fn which(bin: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    for d in ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"] {
        dirs.push(PathBuf::from(d));
    }
    dirs.into_iter().map(|d| d.join(bin)).find(|p| fs::metadata(p).map(|m| m.is_file() && m.mode() & 0o111 != 0).unwrap_or(false))
}

/// Effective uid of this process.
pub fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// True when the file can be opened for reading by this process.
pub fn readable(path: &Path) -> bool {
    fs::File::open(path).is_ok()
}

/// Open a regular file for reading, for paths other users can write to. The
/// helper runs as root: a FIFO put there would block it, and merely opening
/// some devices has an effect (`/dev/watchdog` starts a countdown). The path
/// is therefore resolved without opening the object (`O_PATH`), and what is
/// read is exactly the object that was looked at. Links are followed.
pub fn open_regular(path: &Path) -> std::io::Result<fs::File> {
    let at = fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(path)?;
    if !at.metadata()?.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(format!("/proc/self/fd/{}", at.as_raw_fd()))
}

/// The text of a file other users can write to: at most the first 4 MiB.
pub fn read_user_text(path: &Path) -> std::io::Result<String> {
    let mut data = Vec::new();
    open_regular(path)?.take(4 * 1024 * 1024).read_to_end(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Read a small text file, trimmed; `None` on error.
pub fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// 64-bit FNV-1a hash, used for cheap change detection (not security).
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(data);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Attach the raw record when the privacy policy allows it.
pub fn attach_raw(ev: &mut Event, privacy: &PrivacyPolicy, raw: Option<&str>) {
    if privacy.collect_raw
        && let Some(r) = raw
    {
        ev.raw = Some(ilios_core::agent::truncate_chars(r.to_string(), privacy.max_field_len));
    }
}

/// Modification time of a path as seconds since the epoch.
pub fn mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified().ok().and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Format a Unix mode's permission bits as `0644`.
pub fn mode_str(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

// ---------------------------------------------------------------------------
// User / group database
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct UserCache {
    passwd_mtime: i64,
    group_mtime: i64,
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

static USERS: Mutex<Option<UserCache>> = Mutex::new(None);

fn refresh(cache: &mut UserCache) {
    let pm = fs::metadata("/etc/passwd").map(|m| mtime_secs(&m)).unwrap_or(0);
    if pm != cache.passwd_mtime || cache.users.is_empty() {
        cache.passwd_mtime = pm;
        cache.users = fs::read_to_string("/etc/passwd").map(|s| parse_id_names(&s)).unwrap_or_default();
    }
    let gm = fs::metadata("/etc/group").map(|m| mtime_secs(&m)).unwrap_or(0);
    if gm != cache.group_mtime || cache.groups.is_empty() {
        cache.group_mtime = gm;
        cache.groups = fs::read_to_string("/etc/group").map(|s| parse_id_names(&s)).unwrap_or_default();
    }
}

/// Parse `name:x:id:...` lines into id → name.
pub fn parse_id_names(text: &str) -> HashMap<u32, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let mut it = line.split(':');
        let (Some(name), Some(_), Some(id)) = (it.next(), it.next(), it.next()) else { continue };
        if let Ok(id) = id.parse::<u32>() {
            m.entry(id).or_insert_with(|| name.to_string());
        }
    }
    m
}

/// Resolve a uid to a user name via `/etc/passwd` (cached, refreshed on change).
pub fn user_name(uid: u32) -> Option<String> {
    let mut g = USERS.lock().unwrap_or_else(|e| e.into_inner());
    let cache = g.get_or_insert_with(UserCache::default);
    refresh(cache);
    cache.users.get(&uid).cloned()
}

/// Resolve a gid to a group name via `/etc/group`.
pub fn group_name(gid: u32) -> Option<String> {
    let mut g = USERS.lock().unwrap_or_else(|e| e.into_inner());
    let cache = g.get_or_insert_with(UserCache::default);
    refresh(cache);
    cache.groups.get(&gid).cloned()
}

/// Home directories of all accounts in `/etc/passwd` (user, home).
pub fn user_homes() -> Vec<(String, PathBuf)> {
    let Ok(text) = fs::read_to_string("/etc/passwd") else { return Vec::new() };
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[5].starts_with('/') && f[5] != "/" {
            out.push((f[0].to_string(), PathBuf::from(f[5])));
        }
    }
    out.sort();
    out.dedup_by(|a, b| a.1 == b.1);
    out
}

/// True when a process with the given `comm` is running.
pub fn process_running(comm: &str) -> bool {
    let Ok(rd) = fs::read_dir("/proc") else { return false };
    rd.flatten().any(|e| {
        e.file_name().to_str().is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
            && read_trim(e.path().join("comm")).is_some_and(|c| c == comm)
    })
}

/// List the entries of a directory (sorted), ignoring errors.
pub fn list_dir(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        let d: Vec<u64> = (0..5).map(|_| b.next_delay().as_secs()).collect();
        assert_eq!(d, vec![1, 2, 4, 5, 5]);
        b.reset();
        assert_eq!(b.next_delay().as_secs(), 1);
    }

    #[test]
    fn id_names() {
        let m = parse_id_names("root:x:0:0:root:/root:/bin/bash\nbad\nalice:x:1000:1000::/home/alice:/bin/sh\n");
        assert_eq!(m.get(&0).map(String::as_str), Some("root"));
        assert_eq!(m.get(&1000).map(String::as_str), Some("alice"));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn state_file_roundtrip() {
        let dir = std::env::temp_dir().join(format!("ilios-util-test-{}", std::process::id()));
        let sf = StateFile::new(&dir, "x.json");
        sf.save(&vec![1, 2, 3]).unwrap();
        let v: Vec<i32> = sf.load().unwrap();
        assert_eq!(v, vec![1, 2, 3]);
        let mode = fs::metadata(sf.path()).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_files_cannot_block_the_reader() {
        let dir = std::env::temp_dir().join(format!("ilios-open-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink(&fifo, dir.join("link")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", dir.join("zero")).unwrap();
        fs::write(dir.join("keys"), b"a\xffb").unwrap();
        std::os::unix::fs::symlink(dir.join("keys"), dir.join("good")).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let d = dir.clone();
        std::thread::spawn(move || {
            let refused = ["fifo", "link", "zero", "."].iter().all(|n| read_user_text(&d.join(n)).is_err());
            let _ = tx.send((refused, read_user_text(&d.join("good"))));
        });
        let (refused, good) = rx.recv_timeout(Duration::from_secs(10)).expect("the reader is blocked");
        assert!(refused);
        assert_eq!(good.unwrap(), "a\u{fffd}b");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hashes() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(mode_str(0o100644), "0644");
    }
}
