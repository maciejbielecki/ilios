//! Owner-only files and directories for key material.

use std::io;
use std::path::Path;

/// Create `dir` (and parents) restricted to the current user.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    ilios_pki::secure_fs::create_private_dir(dir).map_err(|e| io::Error::other(e.to_string()))
}

/// Write `data` to `path` readable/writable only by the current user.
pub fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    ilios_pki::secure_fs::write_private_file(path, data).map_err(|e| io::Error::other(e.to_string()))
}
