//! What an uploaded agent build says about itself, read from the file only
//! (nothing is ever executed or unpacked).
//!
//! * Windows program: the version resource (`ProductVersion`).
//! * RPM: the name, version and architecture tags of the package header.
//! * Everything else (ELF programs, deb with xz-compressed control data, MSI)
//!   carries no version that can be read without an unpacker; there the
//!   version in the file name (`ilios-agent_0.1.3_amd64.deb`) is compared.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Largest part of a file read into memory (resource section, RPM header).
const MAX_PART: usize = 8 * 1024 * 1024;

/// Facts read from an artifact; `None` = the format does not tell.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub package: Option<&'static str>,
    pub os: Option<&'static str>,
    pub arch: Option<&'static str>,
    pub version: Option<String>,
}

fn u16le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u32be(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?)).ok()
}

/// Read up to `len` bytes at `at` (short at the end of the file).
fn part(f: &mut std::fs::File, at: u64, len: usize) -> io::Result<Vec<u8>> {
    f.seek(SeekFrom::Start(at))?;
    let mut v = Vec::new();
    f.take(len.min(MAX_PART) as u64).read_to_end(&mut v)?;
    Ok(v)
}

/// Inspect the artifact at `path`. Unknown or damaged formats give an empty
/// or partial result, never an error.
pub fn inspect(path: &Path) -> io::Result<Artifact> {
    let mut f = std::fs::File::open(path)?;
    let head = part(&mut f, 0, 4096)?;
    if head.starts_with(b"MZ") {
        return pe(&mut f, &head);
    }
    if head.starts_with(b"\x7fELF") {
        let arch = match u16le(&head, 18) {
            Some(62) => Some("x86_64"),
            Some(183) => Some("aarch64"),
            _ => None,
        };
        return Ok(Artifact { package: Some("binary"), os: Some("linux"), arch, version: None });
    }
    if head.starts_with(b"\xed\xab\xee\xdb") {
        return rpm(&mut f);
    }
    if head.starts_with(b"!<arch>\ndebian-binary") {
        return Ok(Artifact { package: Some("deb"), os: Some("linux"), ..Default::default() });
    }
    if head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return Ok(Artifact { package: Some("msi"), os: Some("windows"), ..Default::default() });
    }
    Ok(Artifact::default())
}

fn pe(f: &mut std::fs::File, head: &[u8]) -> io::Result<Artifact> {
    let mut a = Artifact { package: Some("binary"), os: Some("windows"), ..Default::default() };
    let Some(pe_at) = u32le(head, 0x3c) else { return Ok(a) };
    // PE signature, COFF header, optional header and section table
    let h = part(f, u64::from(pe_at), 64 * 1024)?;
    if !h.starts_with(b"PE\0\0") {
        return Ok(a);
    }
    a.arch = match u16le(&h, 4) {
        Some(0x8664) => Some("x86_64"),
        Some(0xaa64) => Some("aarch64"),
        _ => None,
    };
    let (Some(sections), Some(opt)) = (u16le(&h, 6), u16le(&h, 20)) else { return Ok(a) };
    for i in 0..usize::from(sections) {
        let at = 24 + usize::from(opt) + i * 40;
        if h.get(at..at + 8) != Some(b".rsrc\0\0\0") {
            continue;
        }
        if let (Some(size), Some(raw)) = (u32le(&h, at + 16), u32le(&h, at + 20)) {
            let res = part(f, u64::from(raw), size as usize)?;
            a.version = version_resource(&res);
        }
        break;
    }
    Ok(a)
}

/// The `ProductVersion` string of a VERSIONINFO resource: a UTF-16 key, padded
/// to 32 bits, followed by the UTF-16 value.
fn version_resource(res: &[u8]) -> Option<String> {
    let key: Vec<u8> = "ProductVersion\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let at = res.windows(key.len()).position(|w| w == key)? + key.len();
    let units: Vec<u16> = res[at..].as_chunks::<2>().0.iter().take(128).map(|c| u16::from_le_bytes(*c)).collect();
    let start = units.iter().position(|u| *u != 0)?;
    let value: Vec<u16> = units[start..].iter().copied().take_while(|u| *u != 0).collect();
    let v = String::from_utf16(&value).ok()?;
    version_in(&v)
}

fn rpm(f: &mut std::fs::File) -> io::Result<Artifact> {
    let mut a = Artifact { package: Some("rpm"), os: Some("linux"), ..Default::default() };
    // lead (96 bytes), signature header padded to 8 bytes, main header
    let data = part(f, 96, MAX_PART)?;
    let Some(sig) = rpm_header_len(&data, 0) else { return Ok(a) };
    let main = sig.div_ceil(8) * 8;
    a.version = rpm_tag(&data, main, 1001).and_then(|v| version_in(&v));
    a.arch = match rpm_tag(&data, main, 1022).as_deref() {
        Some("x86_64") => Some("x86_64"),
        Some("aarch64") => Some("aarch64"),
        _ => None,
    };
    Ok(a)
}

/// Length of the RPM header structure at `at`: 16 bytes, the index (16 bytes
/// an entry) and the data store.
fn rpm_header_len(b: &[u8], at: usize) -> Option<usize> {
    if b.get(at..at + 3)? != b"\x8e\xad\xe8" {
        return None;
    }
    let (n, store) = (u32be(b, at + 8)?, u32be(b, at + 12)?);
    n.checked_mul(16)?.checked_add(store)?.checked_add(16)
}

/// A string tag of the RPM header at `at`.
fn rpm_tag(b: &[u8], at: usize, tag: usize) -> Option<String> {
    rpm_header_len(b, at)?;
    let n = u32be(b, at + 8)?;
    let store = at.checked_add(16)?.checked_add(n.checked_mul(16)?)?;
    let entry = (0..n.min(10_000)).map(|i| at + 16 + i * 16).find(|e| u32be(b, *e) == Some(tag))?;
    let from = store.checked_add(u32be(b, entry + 8)?)?;
    let s: Vec<u8> = b.get(from..)?.iter().copied().take(128).take_while(|c| *c != 0).collect();
    String::from_utf8(s).ok()
}

/// The first `major.minor.patch` in `s`, with a pre-release suffix written as
/// `-rc1`, `~rc1` or `.rc1`.
pub fn version_in(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.')) {
            i += 1;
            continue;
        }
        let end = i + s[i..].find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len() - i);
        let core = s[i..end].trim_end_matches('.');
        if core.split('.').count() == 3 && core.split('.').all(|p| !p.is_empty()) {
            let rest = s[i + core.len()..].trim_start_matches(['-', '~', '.']);
            let pre: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.').collect();
            let is_pre = ["alpha", "beta", "rc", "pre", "dev"].iter().any(|p| pre.starts_with(p));
            let pre = pre.trim_end_matches(|c: char| !c.is_ascii_digit());
            return Some(if is_pre && !pre.is_empty() { format!("{core}-{pre}") } else { core.to_string() });
        }
        i = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(b: &[u8]) -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), b).unwrap();
        f
    }

    /// A PE file with one `.rsrc` section holding a `ProductVersion` string.
    fn pe_with_version(v: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        let sec = 0x80 + 24 + 0xf0;
        let mut res: Vec<u8> = vec![1, 2, 3, 4];
        res.extend("ProductVersion\0".encode_utf16().flat_map(u16::to_le_bytes));
        res.extend([0, 0]);
        res.extend(format!("{v}\0").encode_utf16().flat_map(u16::to_le_bytes));
        b[sec..sec + 8].copy_from_slice(b".rsrc\0\0\0");
        b[sec + 16..sec + 20].copy_from_slice(&(res.len() as u32).to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x400u32.to_le_bytes());
        b.extend(res);
        b
    }

    fn rpm_header(tags: &[(u32, &str)]) -> Vec<u8> {
        let (mut index, mut store) = (Vec::new(), Vec::new());
        for (t, v) in tags {
            for x in [*t, 6, store.len() as u32, 1] {
                index.extend(x.to_be_bytes());
            }
            store.extend(v.as_bytes());
            store.push(0);
        }
        let mut h = b"\x8e\xad\xe8\x01\0\0\0\0".to_vec();
        h.extend((tags.len() as u32).to_be_bytes());
        h.extend((store.len() as u32).to_be_bytes());
        h.extend(index);
        h.extend(store);
        h
    }

    #[test]
    fn reads_versions() {
        let a = inspect(write(&pe_with_version("0.1.3")).path()).unwrap();
        assert_eq!(a, Artifact { package: Some("binary"), os: Some("windows"), arch: Some("x86_64"), version: Some("0.1.3".into()) });

        let mut rpm = vec![0u8; 96];
        rpm[..4].copy_from_slice(b"\xed\xab\xee\xdb");
        let mut sig = rpm_header(&[(1000, "abc")]);
        sig.resize(sig.len().div_ceil(8) * 8, 0);
        rpm.extend(sig);
        rpm.extend(rpm_header(&[(1000, "ilios-agent"), (1001, "0.2.0~rc1"), (1022, "x86_64")]));
        let a = inspect(write(&rpm).path()).unwrap();
        assert_eq!((a.package, a.arch, a.version.as_deref()), (Some("rpm"), Some("x86_64"), Some("0.2.0-rc1")));
    }

    #[test]
    fn damaged_files_are_no_error() {
        for b in [&b""[..], b"MZ", b"\x7fELF", b"\xed\xab\xee\xdb", b"text", &pe_with_version("1.2.3")[..0x100]] {
            assert_eq!(inspect(write(b).path()).unwrap().version, None);
        }
        let mut huge = vec![0u8; 96];
        huge[..4].copy_from_slice(b"\xed\xab\xee\xdb");
        huge.extend(b"\x8e\xad\xe8\x01\0\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff");
        assert_eq!(inspect(write(&huge).path()).unwrap().version, None);
    }

    #[test]
    fn versions_in_file_names() {
        for (name, v) in [
            ("ilios-agent_0.1.3_amd64.deb", Some("0.1.3")),
            ("ilios-agent_0.1.3-1_amd64.deb", Some("0.1.3")),
            ("ilios-agent-0.2.0~rc1-1.x86_64.rpm", Some("0.2.0-rc1")),
            ("ilios-agent-0.2.0-rc1-x86_64.msi", Some("0.2.0-rc1")),
            ("ILIOS-Agent-1.10.2.msi", Some("1.10.2")),
            ("ilios-agent", None),
            ("agent-10.0.0.5.bin", None),
            ("agent-1.2.bin", None),
        ] {
            assert_eq!(version_in(name).as_deref(), v, "{name}");
        }
    }
}
