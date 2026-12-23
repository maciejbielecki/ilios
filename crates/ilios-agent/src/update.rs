//! Signed agent updates (architecture §5, `CheckUpdate` / `DownloadUpdate`).
//!
//! Download is resumable into `<state>/updates/<artifact>.part`; the file is
//! only promoted after the full size arrived. Before anything is applied the
//! artifact's SHA-256 must equal the announced digest **and** the Ed25519
//! signature (context `ILIOS-UPDATE-V2`, which also covers version, platform
//! and package type) must verify against the update key pinned at enrollment,
//! and the version must be newer than the running one. A failing artifact is deleted and the failure
//! reported; nothing unverified is ever executed.
//!
//! A download that could not be used is not repeated at the next heartbeat but
//! after a growing delay ([`RetryLog`]).
//!
//! Before an executable is replaced the new one has to start and print the
//! announced version ([`check_binary`]), and the old one is kept until the new
//! version is confirmed ([`crate::rollback`]).
//!
//! Apply paths:
//! * `binary` — atomic executable replacement, then exit with
//!   [`crate::service::EXIT_RESTART`] so the service manager restarts the
//!   agent (Linux: rename over the target; Windows: move the running exe
//!   aside, place the new one). When the agent may not write its executable
//!   (service account) the privileged helper does it.
//! * `deb` / `rpm` / `msi` — only with `allow_package_updates = true`, via
//!   the privileged helper (which re-verifies, and has the installer run
//!   outside its own service, see [`crate::installer`]); otherwise health
//!   reports "update available — manual installation required".

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use ilios_pki::signing;
use ilios_proto::AgentLinkClient;
use ilios_proto::v1::{UpdateCheckRequest, UpdateCheckResponse, UpdateDownloadRequest};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tonic::transport::Channel;

/// Largest artifact accepted (512 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

/// Verify an artifact file: SHA-256 == `sha256_hex`, the signature verifies
/// against `public_key_b64` for exactly this version and package on this
/// platform, and the version is newer than the running agent.
pub async fn verify_artifact(
    path: &Path,
    version: &str,
    package: &str,
    sha256_hex: &str,
    signature_b64: &str,
    public_key_b64: &str,
) -> Result<()> {
    if signature_b64.is_empty() {
        bail!("the server sent no signature that covers the version (upgrade the ILIOS server first)");
    }
    if ilios_core::version::compare_versions(version, crate::VERSION) != std::cmp::Ordering::Greater {
        bail!("version {version} is not newer than the running {}; downgrades are refused", crate::VERSION);
    }
    let p = path.to_path_buf();
    let digest = tokio::task::spawn_blocking(move || -> Result<[u8; 32]> {
        let f = std::fs::File::open(&p).with_context(|| format!("cannot open {}", p.display()))?;
        Ok(signing::sha256_reader(std::io::BufReader::new(f))?)
    })
    .await
    .context("hash task failed")??;
    let expected = sha256_hex.trim().to_ascii_lowercase();
    if !ilios_pki::constant_time_eq(hex::encode(digest).as_bytes(), expected.as_bytes()) {
        bail!("SHA-256 mismatch: artifact is {}, announced {expected}", hex::encode(digest));
    }
    let info = signing::UpdateInfo { version, os: ilios_core::OsFamily::current().as_str(), arch: std::env::consts::ARCH, package };
    signing::verify_update(public_key_b64, &info, &digest, signature_b64)
        .map_err(|e| anyhow!("Ed25519 signature check against the pinned update key failed: {e}"))?;
    Ok(())
}

/// Package flavour + platform strings for `CheckUpdate`.
pub fn check_request(package: &str) -> UpdateCheckRequest {
    UpdateCheckRequest {
        current_version: crate::VERSION.to_string(),
        os: ilios_core::OsFamily::current().as_str().to_string(),
        arch: std::env::consts::ARCH.to_string(),
        package: package.to_string(),
    }
}

fn safe_name(s: &str) -> String {
    let n: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect();
    n.trim_start_matches('.').chars().take(100).collect()
}

/// Download (resuming a previous partial download) into `dir`. Returns the
/// path of the complete, *unverified* artifact.
pub async fn download(client: &mut AgentLinkClient<Channel>, info: &UpdateCheckResponse, dir: &Path) -> Result<PathBuf> {
    if info.size_bytes > MAX_ARTIFACT_BYTES {
        bail!("update artifact of {} bytes exceeds the {} byte limit", info.size_bytes, MAX_ARTIFACT_BYTES);
    }
    tokio::fs::create_dir_all(dir).await.with_context(|| format!("cannot create {}", dir.display()))?;
    let base = safe_name(if info.artifact_id.is_empty() { &info.version } else { &info.artifact_id });
    let part = dir.join(format!("{base}.part"));
    let done = dir.join(format!("{base}.artifact"));
    let mut offset = match tokio::fs::metadata(&part).await {
        Ok(m) if m.len() <= info.size_bytes => m.len(),
        Ok(_) => {
            tokio::fs::remove_file(&part).await.ok();
            0
        }
        Err(_) => 0,
    };
    if offset < info.size_bytes || info.size_bytes == 0 {
        tracing::info!(artifact = %info.artifact_id, offset, size = info.size_bytes, "downloading update");
        let mut stream = client
            .download_update(UpdateDownloadRequest { artifact_id: info.artifact_id.clone(), offset })
            .await
            .map_err(|s| anyhow!("DownloadUpdate: {}", crate::transport::conn::explain_status(&s)))?
            .into_inner();
        let mut f = tokio::fs::OpenOptions::new().create(true).append(true).open(&part).await?;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|s| anyhow!("download interrupted at {offset}: {}", crate::transport::conn::explain_status(&s)))?;
            if chunk.offset != offset {
                bail!("download chunk at offset {} but expected {offset}", chunk.offset);
            }
            if offset + chunk.data.len() as u64 > info.size_bytes {
                drop(f);
                tokio::fs::remove_file(&part).await.ok();
                bail!("server sent more data than the announced {} bytes; partial download discarded", info.size_bytes);
            }
            f.write_all(&chunk.data).await?;
            offset += chunk.data.len() as u64;
        }
        f.flush().await?;
        f.sync_all().await?;
    }
    if offset != info.size_bytes {
        bail!("download incomplete: {offset} of {} bytes (will resume)", info.size_bytes);
    }
    tokio::fs::rename(&part, &done).await?;
    Ok(done)
}

/// Checks an executable before it replaces the installed one; gets its path
/// and the announced version. Replaceable for tests.
pub type BinaryCheck = Arc<dyn Fn(&Path, &str) -> Result<()> + Send + Sync>;

/// Run `<exe> version` and compare. An executable that this system cannot run
/// at all could not undo itself later.
pub fn check_binary(exe: &Path, version: &str) -> Result<()> {
    const LIMIT: Duration = Duration::from_secs(30);
    let start = Instant::now();
    let mut child = loop {
        match Command::new(exe).arg("version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
            Ok(c) => break c,
            // "Text file busy": another thread of ours forked while the file was still open for writing.
            Err(e) if cfg!(unix) && e.raw_os_error() == Some(26) && start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e).context("the new executable does not start"),
        }
    };
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            bail!("the new executable did not print its version within {} s", LIMIT.as_secs());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    if let Some(s) = child.stdout.take() {
        use std::io::Read as _;
        let _ = s.take(4096).read_to_string(&mut out);
    }
    if !status.success() {
        bail!("the new executable failed to print its version ({status})");
    }
    let found = out.strip_prefix("ilios-agent ").and_then(|r| r.split_whitespace().next()).unwrap_or_default();
    if found.is_empty() || ilios_core::version::compare_versions(found, version) != std::cmp::Ordering::Equal {
        bail!("the new executable reports version {found:?}, announced was {version:?}");
    }
    Ok(())
}

/// Replace `target` by the verified `new_file`: check that it runs, keep the
/// old one, mark the update as pending in `store`.
pub fn apply_binary(
    new_file: &Path,
    target: &Path,
    version: &str,
    sha256: &str,
    store: &crate::rollback::Store,
    check: &BinaryCheck,
) -> Result<()> {
    // Next to the target: the state directory may be on a file system without execute permission.
    let staged = stage_executable(new_file, target)?;
    let r = check(&staged, version).and_then(|()| store.begin(target, version, sha256));
    if let Err(e) = r {
        let _ = std::fs::remove_file(&staged);
        return Err(e);
    }
    place_executable(&staged, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&staged);
        store.confirm();
    })
}

/// Atomically replace the executable at `target` with `new_file`.
pub fn replace_executable(new_file: &Path, target: &Path) -> Result<()> {
    place_executable(&stage_executable(new_file, target)?, target)
}

fn stage_executable(new_file: &Path, target: &Path) -> Result<PathBuf> {
    let dir = target.parent().ok_or_else(|| anyhow!("{} has no parent directory", target.display()))?;
    let staged = dir.join(format!(".{}.new", target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    let _ = std::fs::remove_file(&staged); // left by an interrupted update
    std::fs::copy(new_file, &staged).with_context(|| format!("cannot stage the new executable in {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        std::fs::File::open(&staged)?.sync_all()?;
    }
    Ok(staged)
}

fn place_executable(staged: &Path, target: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::rename(staged, target).with_context(|| format!("cannot replace {}", target.display()))?;
    #[cfg(windows)]
    {
        // A running executable cannot be overwritten but can be renamed.
        let old = target.with_extension("exe.old");
        let _ = std::fs::remove_file(&old); // may still be locked from the previous update; then keep it
        let aside = if old.exists() { target.with_extension(format!("exe.old.{}", std::process::id())) } else { old };
        let had_target = target.exists();
        if had_target {
            std::fs::rename(target, &aside).with_context(|| format!("cannot move {} aside", target.display()))?;
        }
        if let Err(e) = std::fs::rename(staged, target) {
            if had_target {
                let _ = std::fs::rename(&aside, target); // roll back
            }
            return Err(e).with_context(|| format!("cannot place the new executable at {}", target.display()));
        }
    }
    Ok(())
}

/// Failed attempts per update, kept in the state directory so that a restart
/// does not start over. Without it every heartbeat would download the same
/// file again.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RetryLog {
    attempts: BTreeMap<String, Attempt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Attempt {
    failures: u32,
    next: DateTime<Utc>,
}

/// How soon a failed step may be repeated: first delay and upper limit.
#[derive(Debug, Clone, Copy)]
pub struct Backoff(i64, i64);

impl Backoff {
    /// The download resumes where it stopped.
    pub const DOWNLOAD: Backoff = Backoff(60, 600);
    pub const APPLY: Backoff = Backoff(300, 86_400);
    /// Wrong hash or signature: only another file or key helps.
    pub const REJECTED: Backoff = Backoff(86_400, 86_400);
    /// Handed to a package installer. The version changes when it succeeds.
    pub const INSTALLING: Backoff = Backoff(3600, 86_400);
}

const RETRY_FILE: &str = "update-retry.json";

impl RetryLog {
    pub fn load(state_dir: &Path) -> RetryLog {
        std::fs::read(state_dir.join(RETRY_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// When the update may be tried again, if that is later than `now`.
    pub fn wait_until(&self, key: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let next = self.attempts.get(key)?.next;
        // More than the largest delay ahead: the clock was set back.
        (next > now && next - now <= chrono::Duration::seconds(Backoff::APPLY.1)).then_some(next)
    }

    /// Failed attempts so far.
    pub fn failures(&self, key: &str) -> u32 {
        self.attempts.get(key).map_or(0, |a| a.failures)
    }

    /// Note a failure (or the start of an installer) and return the time of
    /// the next attempt.
    pub fn failed(&mut self, key: &str, b: Backoff, now: DateTime<Utc>, state_dir: &Path) -> DateTime<Utc> {
        let failures = self.attempts.get(key).map_or(0, |a| a.failures);
        let secs = b.0.saturating_mul(1i64 << failures.min(20)).min(b.1);
        let next = now + chrono::Duration::seconds(secs);
        // Only this update: the others are not offered any more.
        self.attempts = [(key.to_string(), Attempt { failures: failures + 1, next })].into();
        let r = serde_json::to_vec(self).map_err(Into::into).and_then(|j| crate::fsutil::write_atomic(&state_dir.join(RETRY_FILE), &j));
        if let Err(e) = r {
            tracing::warn!(error = %format!("{e:#}"), "cannot store the time of the next update attempt");
        }
        next
    }
}

/// Whether this process can replace `target` itself.
pub fn can_write(target: &Path) -> bool {
    let Some(dir) = target.parent() else { return false };
    let probe = dir.join(format!(".ilios-write-probe-{}", std::process::id()));
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verification_rejects_tampering_wrong_keys_and_downgrades() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"new agent build").unwrap();
        let digest = signing::sha256_reader(&b"new agent build"[..]).unwrap();
        let hexd = hex::encode(digest);
        let (sk, pk) = signing::generate_keypair();
        let os = ilios_core::OsFamily::current().as_str();
        let sign = |version: &str, package: &str| {
            signing::sign_update(&sk, &signing::UpdateInfo { version, os, arch: std::env::consts::ARCH, package }, &digest).unwrap()
        };
        let sig = sign("99.0.0", "binary");
        verify_artifact(&f, "99.0.0", "binary", &hexd, &sig, &pk).await.unwrap();
        // tampered content
        std::fs::write(&f, b"new agent buil!").unwrap();
        assert!(verify_artifact(&f, "99.0.0", "binary", &hexd, &sig, &pk).await.unwrap_err().to_string().contains("SHA-256"));
        std::fs::write(&f, b"new agent build").unwrap();
        // wrong key, or a signature that does not cover the version
        let (_, pk2) = signing::generate_keypair();
        assert!(verify_artifact(&f, "99.0.0", "binary", &hexd, &sig, &pk2).await.unwrap_err().to_string().contains("signature"));
        let v1 = signing::sign_digest(&sk, signing::Context::AgentUpdate, &digest).unwrap();
        assert!(verify_artifact(&f, "99.0.0", "binary", &hexd, &v1, &pk).await.is_err());
        assert!(verify_artifact(&f, "99.0.0", "binary", &hexd, "", &pk).await.unwrap_err().to_string().contains("no signature"));
        // an old signed build: neither under its own version nor under a new one, nor as another package
        let old = sign("0.0.1", "binary");
        assert!(verify_artifact(&f, "0.0.1", "binary", &hexd, &old, &pk).await.unwrap_err().to_string().contains("downgrades"));
        assert!(verify_artifact(&f, "99.0.0", "binary", &hexd, &old, &pk).await.unwrap_err().to_string().contains("signature"));
        assert!(verify_artifact(&f, crate::VERSION, "binary", &hexd, &sign(crate::VERSION, "binary"), &pk).await.is_err());
        assert!(verify_artifact(&f, "99.0.0", "deb", &hexd, &sig, &pk).await.unwrap_err().to_string().contains("signature"));
    }

    #[test]
    fn failed_updates_are_retried_with_growing_delays_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let mut waits = Vec::new();
        for _ in 0..12 {
            let mut log = RetryLog::load(dir.path()); // as after a restart
            let next = log.failed("9.0.0:ab", Backoff::APPLY, now, dir.path());
            assert_eq!(RetryLog::load(dir.path()).wait_until("9.0.0:ab", now), Some(next));
            waits.push((next - now).num_seconds());
        }
        assert_eq!(waits[..4], [300, 600, 1200, 2400]);
        assert_eq!(waits.last(), Some(&86_400));
        let log = RetryLog::load(dir.path());
        assert_eq!(log.wait_until("9.0.0:cd", now), None, "another file is another update");
        assert_eq!(log.wait_until("9.0.0:ab", now + chrono::Duration::days(1)), None);
        assert_eq!(log.wait_until("9.0.0:ab", now - chrono::Duration::days(30)), None, "the clock was set back");
    }

    #[test]
    fn unusable_executable_replaces_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(if cfg!(windows) { "agent.exe" } else { "agent" });
        std::fs::write(&target, b"old").unwrap();
        let new = dir.path().join("new.bin");
        std::fs::write(&new, b"not a program").unwrap();
        let store = crate::rollback::Store::new(&dir.path().join("helper"));
        let check: BinaryCheck = Arc::new(check_binary);
        assert!(apply_binary(&new, &target, "9.0.0", "ab", &store, &check).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(!store.is_pending());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "no staged file is left");
        // A program that runs but is something else (this test binary).
        let e = apply_binary(&std::env::current_exe().unwrap(), &target, "9.0.0", "ab", &store, &check).unwrap_err().to_string();
        assert!(e.contains("version"), "{e}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        let fine: BinaryCheck = Arc::new(|_, _| Ok(()));
        apply_binary(&new, &target, "9.0.0", "ab", &store, &fine).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"not a program");
        assert!(store.is_pending());
        store.roll_back(&target, "test").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
    }

    #[test]
    fn replaces_executable_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(if cfg!(windows) { "agent.exe" } else { "agent" });
        std::fs::write(&target, b"old").unwrap();
        let new = dir.path().join("new.bin");
        std::fs::write(&new, b"new").unwrap();
        assert!(can_write(&target));
        replace_executable(&new, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        // the running executable can be replaced as well (it is renamed aside on Windows)
        let me = std::env::current_exe().unwrap();
        let copy = dir.path().join(if cfg!(windows) { "running.exe" } else { "running" });
        std::fs::copy(&me, &copy).unwrap();
        let mut child = std::process::Command::new(&copy).arg("--list").stdout(std::process::Stdio::null()).spawn().unwrap();
        replace_executable(&new, &copy).unwrap();
        let _ = child.wait();
        assert_eq!(std::fs::read(&copy).unwrap(), b"new");
    }
}
