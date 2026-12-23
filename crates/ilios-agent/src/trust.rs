//! What the privileged helper trusts, kept where the unprivileged agent
//! cannot write.
//!
//! The state directory belongs to the agent account, so nothing in it may
//! decide what root / LocalSystem executes. The helper has its own directory
//! ([`crate::config::AgentConfig::helper_dir`], administrators only):
//!
//! ```text
//! <helper dir>/update.pub   update public key, pinned
//! <helper dir>/server.json  id of this agent and address of its server, pinned
//!                           with the key (for orders, [`crate::response`])
//! <helper dir>/logs/        log and start-up error of the helper (Windows)
//! <helper dir>/modules/     state of the modules running in the helper
//! <helper dir>/staging/     the helper's own copy of a package while it is
//!                           verified
//! <helper dir>/installing/  package being installed (see [`crate::installer`])
//! <helper dir>/rollback/    previous executable (see [`crate::rollback`])
//! ```
//!
//! The key is pinned by an enrollment that runs with administrator rights
//! (Windows), or by the helper when it starts for the first time after the
//! enrollment, before it accepts connections (Linux enrolls as the agent
//! account; also the upgrade path from versions without this file). From then
//! on `identity.json` cannot change it: after enrolling with another server
//! an administrator confirms the new key with `ilios-agent pin-update-key`.

use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use ilios_pki::secure_fs;
use serde::{Deserialize, Serialize};

use crate::identity::Identity;

const KEY_FILE: &str = "update.pub";
const SERVER_FILE: &str = "server.json";

/// Whose orders the helper carries out, and what stays reachable in an isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedServer {
    pub agent_id: uuid::Uuid,
    pub server_url: String,
    /// For a helper that cannot look names up itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<FoundAddresses>,
}

/// What an administrator's command found for the name of the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundAddresses {
    pub host: String,
    pub addresses: Vec<IpAddr>,
    pub at: DateTime<Utc>,
}

/// Create the helper's directory; refuses one prepared by somebody else.
pub fn prepare(helper_dir: &Path) -> Result<()> {
    secure_fs::create_admins_only_dir(helper_dir)
        .with_context(|| format!("the helper directory {} cannot be trusted", helper_dir.display()))
}

/// The pinned update key, if any.
pub fn pinned_key(helper_dir: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(helper_dir.join(KEY_FILE)) {
        Ok(k) => Ok(Some(k.trim().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("cannot read the pinned update key"),
    }
}

/// Pin `key` (replacing a previous one). Administrators only.
pub fn pin_key(helper_dir: &Path, key: &str) -> Result<String> {
    let id = ilios_pki::signing::key_id(key).map_err(|e| anyhow!("invalid update public key: {e}"))?;
    prepare(helper_dir)?;
    secure_fs::write_admin_file(&helper_dir.join(KEY_FILE), key.trim().as_bytes()).context("cannot store the update key")?;
    Ok(id)
}

pub fn pinned_server(helper_dir: &Path) -> Result<Option<PinnedServer>> {
    match std::fs::read(helper_dir.join(SERVER_FILE)) {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).context("the pinned server is damaged")?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("cannot read the pinned server"),
    }
}

/// Pin the key, the agent id and the server of an enrollment (replacing
/// previous ones). Administrators only.
pub fn pin(helper_dir: &Path, ident: &Identity) -> Result<String> {
    let id = pin_key(helper_dir, &ident.update_public_key)?;
    let s = PinnedServer { agent_id: ident.agent_id, server_url: ident.server_url.clone(), found: None };
    write_server(helper_dir, &s)?;
    Ok(id)
}

fn write_server(helper_dir: &Path, s: &PinnedServer) -> Result<()> {
    secure_fs::write_admin_file(&helper_dir.join(SERVER_FILE), &serde_json::to_vec(s)?).context("cannot store the pinned server")
}

/// Store `found` with the pinned server. Administrators only, and never with
/// addresses that the main process named: they stay reachable in an isolation.
pub fn remember_addresses(helper_dir: &Path, found: FoundAddresses) -> Result<()> {
    let s = pinned_server(helper_dir)?.ok_or_else(|| anyhow!("no server is pinned; run `ilios-agent pin-update-key` as administrator"))?;
    write_server(helper_dir, &PinnedServer { found: Some(found), ..s })
}

/// Helper start: adopt the enrolled key when none is pinned yet; report a
/// key that differs from the pinned one.
pub fn adopt_key_once(helper_dir: &Path, state_dir: &Path) -> Result<()> {
    // Up to 0.1.3 the administrator who enrolled kept access also without elevation.
    for f in [KEY_FILE, SERVER_FILE].map(|f| helper_dir.join(f)).iter().filter(|f| f.exists()) {
        secure_fs::restrict_to_admins(f).with_context(|| format!("cannot protect {}", f.display()))?;
    }
    match (pinned_key(helper_dir)?, Identity::load(state_dir).ok()) {
        (None, Some(i)) => {
            let id = pin(helper_dir, &i)?;
            tracing::info!(key_id = %id, "update key pinned for the privileged helper");
        }
        // Pinned by a version that did not know the rest yet.
        (Some(p), Some(i)) if p == i.update_public_key.trim() => {
            if pinned_server(helper_dir).is_ok_and(|s| s.is_none()) {
                pin(helper_dir, &i)?;
            }
        }
        (Some(_), Some(_)) => tracing::warn!(
            "identity.json names another update key than the one pinned for the helper; updates are refused until an \
             administrator runs `ilios-agent pin-update-key`"
        ),
        _ => {}
    }
    Ok(())
}

/// Take over the module state that earlier versions kept inside the agent's
/// state directory, so that baselines survive the upgrade.
pub fn migrate_module_state(old: &Path, new: &Path) {
    if new.exists() || std::fs::symlink_metadata(old).is_err() {
        return;
    }
    if let Err(e) = migrate(old, new) {
        tracing::warn!(error = %e, "previous helper module state was not taken over; modules start with a new baseline");
        let _ = std::fs::remove_dir_all(new);
    }
}

#[cfg(unix)]
fn migrate(old: &Path, new: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    // Move first, then look: once it is here the agent account cannot swap it.
    std::fs::rename(old, new)?;
    let m = std::fs::symlink_metadata(new)?;
    if !m.is_dir() || m.uid() != std::fs::metadata("/proc/self")?.uid() {
        // remove_dir_all below does not follow links, but fails on one.
        let _ = std::fs::remove_file(new);
        return Err(std::io::Error::other("it does not belong to the helper"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn migrate(old: &Path, new: &Path) -> std::io::Result<()> {
    // Moving would keep the agent account's rights on the files: copy them.
    std::fs::create_dir_all(new)?;
    for e in std::fs::read_dir(old)? {
        let e = e?;
        let t = e.file_type()?;
        if t.is_dir() {
            migrate(&e.path(), &new.join(e.file_name()))?;
        } else if t.is_file() {
            std::fs::copy(e.path(), new.join(e.file_name()))?;
        }
    }
    Ok(())
}

/// The helper's private copy of a package, deleted on drop. Verification and
/// installation both use it, so the file cannot change in between.
pub struct Staged(PathBuf);

impl Staged {
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Move the file to `to` (also in the helper's directory) and keep it.
    pub fn move_to(self, to: &Path) -> Result<()> {
        std::fs::rename(&self.0, to).context("cannot take over the staged package")
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The path of a package as the helper opens it; refuses everything but an
/// absolute path on a local drive. On Windows a UNC path would make LocalSystem
/// log on to a host of the caller's choice, a device path (`\\.\pipe\…`) or a
/// device name (`C:\x\CON`) would open something that is not a file.
fn local_path(src: &Path) -> Result<PathBuf> {
    use std::path::Component;
    if !src.is_absolute() || src.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("the package path must be absolute");
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let Some(Component::Prefix(p)) = src.components().next() else { bail!("the package path must be absolute") };
        let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = p.kind() else {
            bail!("the package must be on a local drive");
        };
        // In the verbatim form Windows does not look for device names.
        let mut out = PathBuf::from(format!(r"\\?\{}:\", drive as char));
        out.extend(src.components().filter(|c| matches!(c, Component::Normal(_))));
        Ok(out)
    }
    #[cfg(not(windows))]
    Ok(src.to_path_buf())
}

/// Copy the package at `src` (an untrusted path) into the helper's directory.
pub fn stage(helper_dir: &Path, src: &Path, extension: &str) -> Result<Staged> {
    let dir = helper_dir.join("staging");
    // Leftovers of an interrupted installation.
    let _ = std::fs::remove_dir_all(&dir);
    prepare(&dir)?;
    let src = local_path(src)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Opens a link itself, which is not a regular file.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK so that a FIFO cannot block the helper.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let from = opts.open(src).map_err(|_| anyhow!("cannot open the package"))?;
    if !from.metadata().is_ok_and(|m| m.is_file()) {
        bail!("the package is not a regular file");
    }
    let staged = Staged(dir.join(format!("package.{extension}")));
    let mut to = std::fs::OpenOptions::new().write(true).create_new(true).open(&staged.0).context("cannot stage the package")?;
    let n = std::io::copy(&mut from.take(crate::update::MAX_ARTIFACT_BYTES + 1), &mut to).context("cannot stage the package")?;
    if n > crate::update::MAX_ARTIFACT_BYTES {
        bail!("the package is too large");
    }
    to.flush()?;
    to.sync_all()?;
    Ok(staged)
}

/// See [`secure_fs::check_privileged_config`].
pub fn check_config(path: &Path, default_location: bool) -> Result<()> {
    secure_fs::check_privileged_config(path, default_location).map_err(|e| anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_pinned_once() {
        let d = tempfile::tempdir().unwrap();
        let (state, helper) = (d.path().join("state"), d.path().join("state-helper"));
        std::fs::create_dir_all(&state).unwrap();
        prepare(&helper).unwrap();
        adopt_key_once(&helper, &state).unwrap();
        assert_eq!(pinned_key(&helper).unwrap(), None, "not enrolled yet");
        let (_, k1) = ilios_pki::signing::generate_keypair();
        let (_, k2) = ilios_pki::signing::generate_keypair();
        let write = |k: &str| {
            let now = chrono::Utc::now();
            let i = Identity {
                agent_id: uuid::Uuid::new_v4(),
                system_id: uuid::Uuid::new_v4(),
                server_url: "https://h:1".into(),
                update_public_key: k.into(),
                ca_fingerprint: "00".into(),
                enrolled_at: now,
                cert_not_before: now,
                cert_not_after: now,
                agent_name: None,
            };
            std::fs::write(state.join("identity.json"), serde_json::to_vec(&i).unwrap()).unwrap();
        };
        write(&k1);
        adopt_key_once(&helper, &state).unwrap();
        write(&k2);
        adopt_key_once(&helper, &state).unwrap();
        assert_eq!(pinned_key(&helper).unwrap(), Some(k1.clone()), "identity.json cannot replace the pinned key");
        let first = pinned_server(&helper).unwrap().unwrap();
        assert_eq!(first.server_url, "https://h:1");
        write(&k1);
        adopt_key_once(&helper, &state).unwrap();
        assert_eq!(pinned_server(&helper).unwrap(), Some(first.clone()), "nor the agent id and the server");
        // The state of an earlier version: only the key.
        std::fs::remove_file(helper.join(SERVER_FILE)).unwrap();
        write(&k2);
        adopt_key_once(&helper, &state).unwrap();
        assert_eq!(pinned_server(&helper).unwrap(), None, "not from an identity with another key");
        write(&k1);
        adopt_key_once(&helper, &state).unwrap();
        assert!(pinned_server(&helper).unwrap().is_some_and(|s| s != first));
        pin_key(&helper, &k2).unwrap();
        assert_eq!(pinned_key(&helper).unwrap(), Some(k2));
        assert!(pin_key(&helper, "junk").is_err());
    }

    #[test]
    fn addresses_are_kept_with_the_pinned_server() {
        let d = tempfile::tempdir().unwrap();
        let found = FoundAddresses { host: "h".into(), addresses: vec!["192.0.2.1".parse().unwrap()], at: Utc::now() };
        assert!(remember_addresses(d.path(), found.clone()).is_err(), "nothing is pinned");
        // As an earlier version wrote it.
        let id = uuid::Uuid::new_v4();
        std::fs::write(d.path().join(SERVER_FILE), format!(r#"{{"agent_id":"{id}","server_url":"https://h:1"}}"#)).unwrap();
        let old = pinned_server(d.path()).unwrap().unwrap();
        assert_eq!((old.agent_id, &old.found), (id, &None));
        remember_addresses(d.path(), found.clone()).unwrap();
        assert_eq!(pinned_server(d.path()).unwrap(), Some(PinnedServer { found: Some(found), ..old }));
    }

    #[test]
    fn staged_copy_is_independent_and_removed() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("p.deb");
        std::fs::write(&src, b"one").unwrap();
        let s = stage(d.path(), &src, "deb").unwrap();
        std::fs::write(&src, b"two").unwrap();
        assert_eq!(std::fs::read(s.path()).unwrap(), b"one");
        let p = s.path().to_path_buf();
        drop(s);
        assert!(!p.exists());
        assert!(stage(d.path(), d.path(), "deb").is_err(), "a directory");
        #[cfg(unix)]
        {
            let link = d.path().join("l.deb");
            std::os::unix::fs::symlink(&src, &link).unwrap();
            assert!(stage(d.path(), &link, "deb").is_err(), "a link");
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_local_drives_are_read() {
        for bad in [
            r"\\host\share\p.msi",
            r"\\?\UNC\host\share\p.msi",
            r"\\.\pipe\x",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\x",
            r"//host/share/p.msi",
            r"C:p.msi",
            r"\p.msi",
            r"p.msi",
            r"C:\a\..\p.msi",
        ] {
            assert!(local_path(Path::new(bad)).is_err(), "{bad}");
        }
        for ok in [r"C:\a\p.msi", r"C:/a/p.msi", r"\\?\C:\a\p.msi"] {
            assert_eq!(local_path(Path::new(ok)).unwrap(), Path::new(r"\\?\C:\a\p.msi"), "{ok}");
        }
    }

    #[test]
    fn module_state_is_taken_over() {
        let d = tempfile::tempdir().unwrap();
        let (old, new) = (d.path().join("old"), d.path().join("new"));
        std::fs::create_dir_all(old.join("agent.fim")).unwrap();
        std::fs::write(old.join("agent.fim/s.json"), b"1").unwrap();
        migrate_module_state(&old, &new);
        assert_eq!(std::fs::read(new.join("agent.fim/s.json")).unwrap(), b"1");
        #[cfg(unix)]
        {
            let (planted, target, dst) = (d.path().join("planted"), d.path().join("elsewhere"), d.path().join("dst"));
            std::fs::create_dir(&target).unwrap();
            std::fs::write(target.join("keep"), b"k").unwrap();
            std::os::unix::fs::symlink(&target, &planted).unwrap();
            migrate_module_state(&planted, &dst);
            assert!(std::fs::symlink_metadata(&dst).is_err() && target.join("keep").exists(), "a planted link is dropped");
        }
    }
}
