//! Small file-system helpers: owner-only files, atomic replacement.
//!
//! Owner-only permissions for secrets (the agent key) come from
//! `ilios_pki::secure_fs`; this module covers non-secret state files
//! (status snapshot, cached config, privacy salt) and atomic writes.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

/// Write `data` to `path` atomically (temp file in the same directory,
/// flush + fsync, rename over the target).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    let tmp = dir.join(format!(".{file_name}.tmp-{}", uuid::Uuid::new_v4()));
    {
        // create_new: never write through a file or link that is already there.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("cannot create {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(())
}

/// Read a small text file from a folder that a less privileged process can
/// write to. Only a regular file counts: a link could lead anywhere, and a
/// pipe would keep the reader waiting for ever.
pub fn read_small(path: &Path) -> std::io::Result<String> {
    use std::io::{Error, Read as _};
    const MAX: u64 = 1024 * 1024;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(Error::other("not a regular file"));
    }
    let mut text = String::new();
    if f.take(MAX + 1).read_to_string(&mut text)? as u64 > MAX {
        return Err(Error::other("the file is too large"));
    }
    Ok(text)
}

/// Write a file readable only by the owner (0600 on Unix; on Windows the
/// file inherits the ACL of the state directory, which the installer
/// restricts to the agent account, SYSTEM and Administrators).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict permissions of {}", path.display()))?;
    }
    Ok(())
}

/// Create a directory (and parents); on Unix restrict it to the owner (0700).
pub fn create_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict permissions of {}", path.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_small_regular_files_are_read() {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n);
        std::fs::write(p("a"), "x").unwrap();
        std::fs::write(p("big"), vec![b'x'; 1024 * 1024 + 1]).unwrap();
        assert_eq!(read_small(&p("a")).unwrap(), "x");
        assert!(read_small(&p("big")).is_err() && read_small(d.path()).is_err() && read_small(&p("none")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(p("a"), p("link")).unwrap();
            assert!(std::process::Command::new("mkfifo").arg(p("pipe")).status().unwrap().success());
            assert!(read_small(&p("link")).is_err() && read_small(&p("pipe")).is_err());
        }
    }

    #[test]
    fn atomic_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("f.json");
        write_atomic(&p, b"one").unwrap();
        write_private(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // no temp files left behind
        assert_eq!(std::fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
    }
}
