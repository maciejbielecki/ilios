//! The `.ilpkg` plugin package format.
//!
//! An `.ilpkg` is a gzip-compressed ustar archive with a flat layout:
//!
//! | entry | required | content |
//! |-------|----------|---------|
//! | `manifest.json` | yes | [`PluginManifest`] |
//! | `<plugin.entry>` (e.g. `plugin.wasm`) | yes | WebAssembly module |
//! | `README.md` | no | UTF-8 Markdown |
//! | `signature.json` | no (unsigned without it) | [`SignatureFile`] |
//!
//! Parsing happens entirely in memory with hard limits ([`PackageLimits`]):
//! compressed size, number of entries, total decompressed size (including tar
//! headers, so gzip bombs stop early), per-entry sizes. Only regular-file
//! entries with exact, known names are accepted — no directories, links,
//! symlinks, device files, PAX/GNU extension headers, paths with separators,
//! duplicates or unknown files.

use std::cell::Cell;
use std::io::{self, Read};
use std::rc::Rc;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tar::{EntryType, Header};

use crate::manifest::{MAX_MANIFEST_BYTES, ManifestError, PluginManifest};
use crate::signature::{self, MAX_SIGNATURE_FILE_BYTES, SignatureFile, SignatureStatus, TrustedSigner};

/// Name of the manifest entry.
pub const MANIFEST_ENTRY: &str = "manifest.json";
/// Name of the signature entry.
pub const SIGNATURE_ENTRY: &str = "signature.json";
/// Name of the optional README entry.
pub const README_ENTRY: &str = "README.md";
/// Conventional file extension.
pub const FILE_EXTENSION: &str = "ilpkg";

/// Hard limits applied while parsing a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageLimits {
    /// Maximum size of the compressed `.ilpkg` (default 32 MiB).
    pub max_package_bytes: usize,
    /// Maximum number of archive entries (default 4: the four known files).
    pub max_entries: usize,
    /// Maximum decompressed tar stream size, headers included (default 40 MiB).
    pub max_uncompressed_bytes: u64,
    /// Maximum WebAssembly module size (default 16 MiB).
    pub max_wasm_bytes: u64,
    /// Maximum README size (default 256 KiB).
    pub max_readme_bytes: u64,
}

impl Default for PackageLimits {
    fn default() -> Self {
        PackageLimits {
            max_package_bytes: 32 * 1024 * 1024,
            max_entries: 4,
            max_uncompressed_bytes: 40 * 1024 * 1024,
            max_wasm_bytes: 16 * 1024 * 1024,
            max_readme_bytes: 256 * 1024,
        }
    }
}

/// Why a package was rejected.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    /// The compressed package exceeds [`PackageLimits::max_package_bytes`].
    #[error("package is {size} bytes, limit is {limit}")]
    TooLarge {
        /// Actual size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// The decompressed stream exceeds [`PackageLimits::max_uncompressed_bytes`].
    #[error("package decompresses to more than {0} bytes")]
    UncompressedTooLarge(u64),
    /// Not a gzip/tar stream, or corrupted.
    #[error("malformed package archive: {0}")]
    Malformed(String),
    /// More entries than allowed.
    #[error("package has more than {0} entries")]
    TooManyEntries(usize),
    /// Directory, link, symlink, device, extension header, ...
    #[error("entry {name:?} has unsupported type {kind}; only regular files are allowed")]
    UnsupportedEntryType {
        /// Entry name (lossy).
        name: String,
        /// Entry type description.
        kind: String,
    },
    /// Path separators, traversal, non-UTF-8, hidden or otherwise unsafe name.
    #[error("entry name {0:?} is not allowed")]
    InvalidEntryName(String),
    /// The same name appears twice.
    #[error("duplicate entry {0:?}")]
    DuplicateEntry(String),
    /// A well-formed name that is not part of the format.
    #[error("unknown entry {0:?}")]
    UnknownEntry(String),
    /// An entry exceeds its size limit.
    #[error("entry {name:?} exceeds its size limit of {limit} bytes")]
    EntryTooLarge {
        /// Entry name.
        name: String,
        /// Limit.
        limit: u64,
    },
    /// `manifest.json` is missing.
    #[error("package has no manifest.json")]
    MissingManifest,
    /// The wasm file named in the manifest is missing.
    #[error("package has no entry {0:?} (manifest plugin.entry)")]
    MissingWasm(String),
    /// The wasm entry does not start with the WebAssembly magic/version.
    #[error("entry {0:?} is not a WebAssembly 1.0 binary module")]
    NotWasm(String),
    /// README.md is not UTF-8.
    #[error("README.md is not valid UTF-8")]
    ReadmeNotUtf8,
    /// `manifest.json` is invalid.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// Writing the archive failed.
    #[error("failed to write package: {0}")]
    Write(String),
}

/// A parsed, structurally valid plugin package. Holding a `Package` says
/// nothing about trust: call [`Package::verify`].
#[derive(Debug, Clone)]
pub struct Package {
    manifest_bytes: Vec<u8>,
    manifest: PluginManifest,
    wasm: Vec<u8>,
    readme: Option<String>,
    signature_json: Option<Vec<u8>>,
    sha256: String,
}

/// Reader wrapper that fails once more than `remaining` bytes were read.
struct Limited<R> {
    inner: R,
    remaining: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            // Probe for one more byte to distinguish EOF from overflow.
            let mut one = [0u8; 1];
            let n = self.inner.read(&mut one)?;
            if n == 0 {
                return Ok(0);
            }
            self.exceeded.set(true);
            return Err(io::Error::other("uncompressed size limit exceeded"));
        }
        let cap = buf.len().min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..cap])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn entry_type_name(t: EntryType) -> String {
    match t {
        EntryType::Directory => "directory".into(),
        EntryType::Symlink => "symlink".into(),
        EntryType::Link => "hard link".into(),
        EntryType::Char => "character device".into(),
        EntryType::Block => "block device".into(),
        EntryType::Fifo => "fifo".into(),
        EntryType::XHeader | EntryType::XGlobalHeader => "PAX extension header".into(),
        EntryType::GNULongName | EntryType::GNULongLink => "GNU long-name header".into(),
        EntryType::GNUSparse => "sparse file".into(),
        other => format!("type byte {:?}", other.as_byte() as char),
    }
}

/// Plain file name check shared by all entries.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Package {
    /// Parse a package with the default limits.
    pub fn parse(bytes: &[u8]) -> Result<Package, PackageError> {
        Self::parse_with_limits(bytes, &PackageLimits::default())
    }

    /// Parse a package with explicit limits.
    pub fn parse_with_limits(bytes: &[u8], limits: &PackageLimits) -> Result<Package, PackageError> {
        if bytes.len() > limits.max_package_bytes {
            return Err(PackageError::TooLarge { size: bytes.len(), limit: limits.max_package_bytes });
        }
        let exceeded = Rc::new(Cell::new(false));
        let reader = Limited { inner: GzDecoder::new(bytes), remaining: limits.max_uncompressed_bytes, exceeded: exceeded.clone() };
        let io_err = |e: io::Error| {
            if exceeded.get() {
                PackageError::UncompressedTooLarge(limits.max_uncompressed_bytes)
            } else {
                PackageError::Malformed(e.to_string())
            }
        };
        let mut archive = tar::Archive::new(reader);
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in archive.entries().map_err(io_err)?.raw(true) {
            let mut entry = entry.map_err(io_err)?;
            if files.len() >= limits.max_entries {
                return Err(PackageError::TooManyEntries(limits.max_entries));
            }
            let raw_name = entry.path_bytes().into_owned();
            let lossy = String::from_utf8_lossy(&raw_name).into_owned();
            let et = entry.header().entry_type();
            if !et.is_file() {
                return Err(PackageError::UnsupportedEntryType { name: lossy, kind: entry_type_name(et) });
            }
            let name = String::from_utf8(raw_name).map_err(|_| PackageError::InvalidEntryName(lossy.clone()))?;
            if !is_plain_name(&name) {
                return Err(PackageError::InvalidEntryName(name));
            }
            if files.iter().any(|(n, _)| *n == name) {
                return Err(PackageError::DuplicateEntry(name));
            }
            let limit = match name.as_str() {
                MANIFEST_ENTRY => MAX_MANIFEST_BYTES as u64,
                SIGNATURE_ENTRY => MAX_SIGNATURE_FILE_BYTES as u64,
                README_ENTRY => limits.max_readme_bytes,
                n if n.ends_with(".wasm") => limits.max_wasm_bytes,
                _ => return Err(PackageError::UnknownEntry(name)),
            };
            let declared = entry.header().size().map_err(io_err)?;
            if declared > limit {
                return Err(PackageError::EntryTooLarge { name, limit });
            }
            let mut data = Vec::with_capacity(usize::try_from(declared).unwrap_or(0));
            (&mut entry).take(limit + 1).read_to_end(&mut data).map_err(io_err)?;
            if data.len() as u64 != declared {
                return Err(PackageError::Malformed(format!("entry {name:?} is truncated")));
            }
            files.push((name, data));
        }

        let mut take = |n: &str| files.iter().position(|(x, _)| x == n).map(|i| files.swap_remove(i).1);
        let manifest_bytes = take(MANIFEST_ENTRY).ok_or(PackageError::MissingManifest)?;
        let manifest = PluginManifest::parse(&manifest_bytes)?;
        let entry_name = manifest.plugin.entry.clone();
        let wasm = take(&entry_name).ok_or_else(|| PackageError::MissingWasm(entry_name.clone()))?;
        let readme = take(README_ENTRY).map(|b| String::from_utf8(b).map_err(|_| PackageError::ReadmeNotUtf8)).transpose()?;
        let signature_json = take(SIGNATURE_ENTRY);
        if let Some((n, _)) = files.first() {
            return Err(PackageError::UnknownEntry(n.clone()));
        }
        if !wasm.starts_with(b"\0asm\x01\0\0\0") {
            return Err(PackageError::NotWasm(entry_name));
        }
        Ok(Package { manifest_bytes, manifest, wasm, readme, signature_json, sha256: hex::encode(Sha256::digest(bytes)) })
    }

    /// Assemble a package from its parts (validates the manifest and the wasm header).
    pub fn from_parts(
        manifest_bytes: Vec<u8>,
        wasm: Vec<u8>,
        readme: Option<String>,
        signature: Option<&SignatureFile>,
    ) -> Result<Package, PackageError> {
        let manifest = PluginManifest::parse(&manifest_bytes)?;
        if !wasm.starts_with(b"\0asm\x01\0\0\0") {
            return Err(PackageError::NotWasm(manifest.plugin.entry.clone()));
        }
        let limits = PackageLimits::default();
        if wasm.len() as u64 > limits.max_wasm_bytes {
            return Err(PackageError::EntryTooLarge { name: manifest.plugin.entry.clone(), limit: limits.max_wasm_bytes });
        }
        if readme.as_ref().is_some_and(|r| r.len() as u64 > limits.max_readme_bytes) {
            return Err(PackageError::EntryTooLarge { name: README_ENTRY.into(), limit: limits.max_readme_bytes });
        }
        let signature_json = signature.map(|s| serde_json::to_vec_pretty(s).map_err(|e| PackageError::Write(e.to_string()))).transpose()?;
        let mut p = Package { manifest_bytes, manifest, wasm, readme, signature_json, sha256: String::new() };
        p.sha256 = hex::encode(Sha256::digest(p.to_bytes()?));
        Ok(p)
    }

    /// Serialize to a deterministic `.ilpkg` (ustar, mtime 0, mode 0644, gzip).
    pub fn to_bytes(&self) -> Result<Vec<u8>, PackageError> {
        let w = |e: io::Error| PackageError::Write(e.to_string());
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::best()));
        let mut add = |name: &str, data: &[u8]| -> Result<(), PackageError> {
            let mut h = Header::new_ustar();
            h.set_path(name).map_err(w)?;
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(0);
            h.set_uid(0);
            h.set_gid(0);
            h.set_entry_type(EntryType::Regular);
            h.set_cksum();
            builder.append(&h, data).map_err(w)
        };
        add(MANIFEST_ENTRY, &self.manifest_bytes)?;
        add(&self.manifest.plugin.entry, &self.wasm)?;
        if let Some(r) = &self.readme {
            add(README_ENTRY, r.as_bytes())?;
        }
        if let Some(s) = &self.signature_json {
            add(SIGNATURE_ENTRY, s)?;
        }
        let gz = builder.into_inner().map_err(w)?;
        gz.finish().map_err(w)
    }

    /// Sign (or re-sign) the package with `key`, replacing any existing signature.
    pub fn sign(&mut self, key: &ed25519_dalek::SigningKey) -> Result<(), PackageError> {
        let sig = SignatureFile::sign(key, &self.manifest_bytes, &self.wasm);
        self.signature_json = Some(serde_json::to_vec_pretty(&sig).map_err(|e| PackageError::Write(e.to_string()))?);
        self.sha256 = hex::encode(Sha256::digest(self.to_bytes()?));
        Ok(())
    }

    /// Verify the signature against the trusted signers. See [`verify`].
    pub fn verify(&self, trusted: &[TrustedSigner]) -> SignatureStatus {
        signature::verify_parts(&self.manifest_bytes, &self.wasm, self.signature_json.as_deref(), trusted)
    }

    /// The validated manifest.
    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    /// Exact `manifest.json` bytes (covered by the signature).
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }
    /// WebAssembly module bytes (covered by the signature).
    pub fn wasm(&self) -> &[u8] {
        &self.wasm
    }
    /// README.md, if present.
    pub fn readme(&self) -> Option<&str> {
        self.readme.as_deref()
    }
    /// Raw `signature.json`, if present.
    pub fn signature_json(&self) -> Option<&[u8]> {
        self.signature_json.as_deref()
    }
    /// Claimed signer key id, if `signature.json` is present and parsable.
    pub fn claimed_key_id(&self) -> Option<String> {
        let f: SignatureFile = serde_json::from_slice(self.signature_json.as_deref()?).ok()?;
        Some(f.key_id)
    }
    /// Lowercase hex sha256 of the package bytes (for `modules.sha256`).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Verify a package against the trusted signers (revoked signers are untrusted).
pub fn verify(package: &Package, trusted: &[TrustedSigner]) -> SignatureStatus {
    package.verify(trusted)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// Smallest valid wasm module.
    pub(crate) const EMPTY_WASM: &[u8] = b"\0asm\x01\0\0\0";

    pub(crate) fn manifest_bytes() -> Vec<u8> {
        serde_json::to_vec_pretty(&json!({
            "id": "acme.sample",
            "name": "Sample",
            "version": "1.0.0",
            "description": "sample plugin",
            "kind": "detection",
            "plugin": {"abi_version": 1, "entry": "plugin.wasm", "plugin_kind": "detection"}
        }))
        .unwrap()
    }

    /// Build a raw tar.gz from (name, type, data) triples, bypassing all checks.
    pub(crate) fn raw_targz(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (name, et, data) in entries {
            let mut h = Header::new_gnu();
            // Write the name bytes directly so traversal names are not sanitized.
            let field = &mut h.as_old_mut().name;
            field.fill(0);
            field[..name.len()].copy_from_slice(name.as_bytes());
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(*et);
            if *et == EntryType::Symlink {
                h.set_link_name("/etc/passwd").unwrap();
            }
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn roundtrip_unsigned() {
        let p = Package::from_parts(manifest_bytes(), EMPTY_WASM.to_vec(), Some("# hi".into()), None).unwrap();
        let bytes = p.to_bytes().unwrap();
        assert_eq!(bytes, p.to_bytes().unwrap(), "deterministic");
        let q = Package::parse(&bytes).unwrap();
        assert_eq!(q.manifest().id(), "acme.sample");
        assert_eq!(q.wasm(), EMPTY_WASM);
        assert_eq!(q.readme(), Some("# hi"));
        assert_eq!(q.verify(&[]), SignatureStatus::Unsigned);
        assert_eq!(q.sha256(), p.sha256());
    }

    #[test]
    fn rejects_traversal_and_bad_names() {
        let m = manifest_bytes();
        for bad in ["../manifest.json", "/etc/passwd", "sub/plugin.wasm", "..", ".hidden", "a\\b.wasm", "C:x.wasm"] {
            let pkg = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), (bad, EntryType::Regular, EMPTY_WASM)]);
            let e = Package::parse(&pkg).unwrap_err();
            assert!(matches!(e, PackageError::InvalidEntryName(_)), "{bad}: {e}");
        }
    }

    #[test]
    fn rejects_links_dirs_unknown_and_duplicates() {
        let m = manifest_bytes();
        let sym = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), ("plugin.wasm", EntryType::Symlink, b"")]);
        assert!(matches!(Package::parse(&sym), Err(PackageError::UnsupportedEntryType { .. })));
        let dir = raw_targz(&[("plugins", EntryType::Directory, b"")]);
        assert!(matches!(Package::parse(&dir), Err(PackageError::UnsupportedEntryType { .. })));
        let hard = raw_targz(&[("plugin.wasm", EntryType::Link, b"")]);
        assert!(matches!(Package::parse(&hard), Err(PackageError::UnsupportedEntryType { .. })));
        let pax = raw_targz(&[("pax", EntryType::XHeader, b"")]);
        assert!(matches!(Package::parse(&pax), Err(PackageError::UnsupportedEntryType { .. })));
        let unknown = raw_targz(&[
            (MANIFEST_ENTRY, EntryType::Regular, &m),
            ("plugin.wasm", EntryType::Regular, EMPTY_WASM),
            ("evil.sh", EntryType::Regular, b"rm -rf /"),
        ]);
        assert!(matches!(Package::parse(&unknown), Err(PackageError::UnknownEntry(_))));
        let other_wasm = raw_targz(&[
            (MANIFEST_ENTRY, EntryType::Regular, &m),
            ("plugin.wasm", EntryType::Regular, EMPTY_WASM),
            ("second.wasm", EntryType::Regular, EMPTY_WASM),
        ]);
        assert!(matches!(Package::parse(&other_wasm), Err(PackageError::UnknownEntry(_))));
        let dup = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), (MANIFEST_ENTRY, EntryType::Regular, &m)]);
        assert!(matches!(Package::parse(&dup), Err(PackageError::DuplicateEntry(_))));
        let missing = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m)]);
        assert!(matches!(Package::parse(&missing), Err(PackageError::MissingWasm(_))));
        let nomani = raw_targz(&[("plugin.wasm", EntryType::Regular, EMPTY_WASM)]);
        assert!(matches!(Package::parse(&nomani), Err(PackageError::MissingManifest)));
        let notwasm = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), ("plugin.wasm", EntryType::Regular, b"MZ")]);
        assert!(matches!(Package::parse(&notwasm), Err(PackageError::NotWasm(_))));
        let many: Vec<(&str, EntryType, &[u8])> = (0..5).map(|_| ("x.wasm", EntryType::Regular, EMPTY_WASM)).collect();
        // duplicate is detected first unless the count limit hits; use a tiny limit instead.
        let limits = PackageLimits { max_entries: 1, ..Default::default() };
        assert!(matches!(Package::parse_with_limits(&raw_targz(&many), &limits), Err(PackageError::TooManyEntries(1))));
    }

    #[test]
    fn size_limits_and_bombs() {
        let m = manifest_bytes();
        // Compressed size limit.
        let limits = PackageLimits { max_package_bytes: 10, ..Default::default() };
        let ok = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), ("plugin.wasm", EntryType::Regular, EMPTY_WASM)]);
        assert!(matches!(Package::parse_with_limits(&ok, &limits), Err(PackageError::TooLarge { .. })));
        // Oversize wasm entry (declared size checked before reading).
        let mut big = EMPTY_WASM.to_vec();
        big.resize(4096, 0);
        let limits = PackageLimits { max_wasm_bytes: 1024, ..Default::default() };
        let pkg = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), ("plugin.wasm", EntryType::Regular, &big)]);
        assert!(matches!(Package::parse_with_limits(&pkg, &limits), Err(PackageError::EntryTooLarge { .. })));
        // Zip-bomb style: 8 MiB of zeros compresses to a few KiB; must stop at the
        // decompression limit without allocating the whole thing.
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        std::io::Write::write_all(&mut enc, &zeros).unwrap();
        let bomb = enc.finish().unwrap();
        assert!(bomb.len() < 1024 * 1024);
        // All-zero tar = end of archive immediately: no manifest. With a smaller
        // decompression limit the limiter must trip instead.
        let limits = PackageLimits { max_uncompressed_bytes: 1024 * 1024, ..Default::default() };
        let r = Package::parse_with_limits(&bomb, &limits);
        assert!(matches!(r, Err(PackageError::MissingManifest | PackageError::UncompressedTooLarge(_))), "{r:?}");
        // Bomb inside a real entry: huge wasm entry of zeros.
        let mut huge = EMPTY_WASM.to_vec();
        huge.resize(48 * 1024 * 1024, 0);
        let pkg = raw_targz(&[(MANIFEST_ENTRY, EntryType::Regular, &m), ("plugin.wasm", EntryType::Regular, &huge)]);
        let limits = PackageLimits { max_wasm_bytes: 64 * 1024 * 1024, max_uncompressed_bytes: 8 * 1024 * 1024, ..Default::default() };
        assert!(matches!(Package::parse_with_limits(&pkg, &limits), Err(PackageError::UncompressedTooLarge(_))));
    }

    #[test]
    fn garbage_never_panics() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let valid = Package::from_parts(manifest_bytes(), EMPTY_WASM.to_vec(), None, None).unwrap().to_bytes().unwrap();
        for i in 0..400 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let mut data = if i % 2 == 0 { valid.clone() } else { vec![0u8; (seed % 2048) as usize] };
            for (j, b) in data.iter_mut().enumerate() {
                if i % 2 == 1 || (seed >> (j % 64)) & 0x3F == 0 {
                    *b = (seed.rotate_left(j as u32) & 0xFF) as u8;
                }
            }
            let _ = Package::parse(&data);
        }
        assert!(Package::parse(b"").is_err());
        assert!(Package::parse(b"\x1f\x8b garbage").is_err());
        assert!(Package::parse(&valid[..valid.len() / 2]).is_err());
    }
}
