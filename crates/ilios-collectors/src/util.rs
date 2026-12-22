//! Shared helpers for the collectors in this crate: strict settings parsing,
//! cancellable sleeping, persistent JSON state, hashing, glob filtering,
//! path expansion and file metadata.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ilios_core::CollectorError;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

/// Parse module settings strictly (structs use `deny_unknown_fields`).
/// `null` is treated as `{}` so every default applies.
pub fn parse_settings<T: DeserializeOwned>(module: &str, v: &serde_json::Value) -> Result<T, CollectorError> {
    let v = if v.is_null() { serde_json::json!({}) } else { v.clone() };
    serde_json::from_value(v).map_err(|e| CollectorError::Config(format!("{module}: {e}")))
}

/// Shorthand for a configuration error.
pub fn config_err(module: &str, msg: impl std::fmt::Display) -> CollectorError {
    CollectorError::Config(format!("{module}: {msg}"))
}

/// Sleep for `d` unless cancelled first. Returns `true` when cancelled.
pub async fn sleep_or_cancel(cancel: &CancellationToken, d: Duration) -> bool {
    tokio::select! {
        _ = cancel.cancelled() => true,
        _ = tokio::time::sleep(d) => false,
    }
}

/// Load a JSON state file. Missing or corrupt files yield `None` (a corrupt
/// file is renamed to `*.corrupt` so it is not silently overwritten).
pub fn load_state<T: DeserializeOwned>(dir: &Path, name: &str) -> Option<T> {
    let path = dir.join(name);
    let bytes = std::fs::read(&path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "corrupt state file, starting fresh");
            let _ = std::fs::rename(&path, path.with_extension("corrupt"));
            None
        }
    }
}

/// Atomically persist a JSON state file (write temp file, then rename).
pub fn save_state<T: Serialize>(dir: &Path, name: &str, value: &T) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    {
        // Never write through something that is already there (a planted link).
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let data = serde_json::to_vec(value).map_err(std::io::Error::other)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Streaming SHA-256 of a file.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Read at most `max` bytes from the start of a file.
pub fn read_head(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(max.min(8192));
    f.take(max as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Include/exclude glob filter. Paths are matched with `/` separators; on
/// Windows matching is case-insensitive.
#[derive(Debug, Clone)]
pub struct GlobFilter {
    include: Option<GlobSet>,
    exclude: GlobSet,
}

impl GlobFilter {
    pub fn new(include: &[String], exclude: &[String]) -> Result<Self, String> {
        let include = if include.is_empty() { None } else { Some(build_globset(include)?) };
        Ok(GlobFilter { include, exclude: build_globset(exclude)? })
    }

    /// True when the path passes the filter.
    pub fn allows(&self, path: &Path) -> bool {
        let s = normalize_for_match(path);
        if self.exclude.is_match(&s) {
            return false;
        }
        match &self.include {
            Some(inc) => inc.is_match(&s),
            None => true,
        }
    }

    /// True when the path is excluded (used to prune directories).
    pub fn excludes(&self, path: &Path) -> bool {
        self.exclude.is_match(normalize_for_match(path))
    }
}

/// Compile a list of globs into a set (helpful error naming the bad glob).
pub fn build_globset(globs: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        let pat = g.replace('\\', "/");
        let glob = globset::GlobBuilder::new(&pat)
            .case_insensitive(cfg!(windows))
            .literal_separator(false)
            .build()
            .map_err(|e| format!("invalid glob {g:?}: {e}"))?;
        b.add(glob);
    }
    b.build().map_err(|e| e.to_string())
}

/// Path as a `/`-separated string for glob matching.
pub fn normalize_for_match(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Compile a single glob (used for log file patterns).
pub fn compile_glob(g: &str) -> Result<globset::GlobMatcher, String> {
    Glob::new(&g.replace('\\', "/")).map(|g| g.compile_matcher()).map_err(|e| format!("invalid glob {g:?}: {e}"))
}

/// Expand `${VAR}`, `$VAR` (Unix style) and `%VAR%` (Windows style)
/// environment references. Unknown variables are left untouched.
pub fn expand_env(s: &str) -> String {
    expand_with(s, |k| std::env::var(k).ok())
}

fn expand_with(s: &str, get: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '%'
            && let Some(end) = chars[i + 1..].iter().position(|&c| c == '%')
        {
            let name: String = chars[i + 1..i + 1 + end].iter().collect();
            if !name.is_empty()
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')')
                && let Some(v) = get(&name)
            {
                out.push_str(&v);
                i += end + 2;
                continue;
            }
        }
        if c == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{'
                && let Some(end) = chars[i + 2..].iter().position(|&c| c == '}')
            {
                let name: String = chars[i + 2..i + 2 + end].iter().collect();
                if let Some(v) = get(&name) {
                    out.push_str(&v);
                    i += end + 3;
                    continue;
                }
            } else {
                let len = chars[i + 1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '_').count();
                if len > 0 {
                    let name: String = chars[i + 1..i + 1 + len].iter().collect();
                    if let Some(v) = get(&name) {
                        out.push_str(&v);
                        i += len + 1;
                        continue;
                    }
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Portable subset of file metadata used by FIM / drift / secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct FileMeta {
    pub size: u64,
    /// Unix mode in octal (`0644`) or Windows attribute summary (`attrs:0x20`).
    pub mode: Option<String>,
    /// Unix `uid:gid`; not available on Windows through std.
    pub owner: Option<String>,
    pub mtime: Option<DateTime<Utc>>,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Neither a regular file, directory nor symlink (socket, FIFO, device).
    pub is_special: bool,
    /// Unix: any exec bit set.
    pub exec_bit: bool,
    /// Unix: world-writable / world-readable bits.
    pub world_writable: bool,
    pub world_readable: bool,
}

/// Collect [`FileMeta`] without following symlinks.
pub fn file_meta(path: &Path) -> std::io::Result<FileMeta> {
    let md = std::fs::symlink_metadata(path)?;
    let mut m = FileMeta {
        size: md.len(),
        mtime: md.modified().ok().map(DateTime::<Utc>::from),
        is_dir: md.is_dir(),
        is_symlink: md.file_type().is_symlink(),
        is_special: !md.is_file() && !md.is_dir() && !md.file_type().is_symlink(),
        ..Default::default()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = md.mode() & 0o7777;
        m.mode = Some(format!("{mode:04o}"));
        m.owner = Some(format!("{}:{}", md.uid(), md.gid()));
        m.exec_bit = mode & 0o111 != 0;
        m.world_writable = mode & 0o002 != 0;
        m.world_readable = mode & 0o004 != 0;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.mode = Some(format!("attrs:0x{:x}", md.file_attributes()));
    }
    Ok(m)
}

/// True when the directory is world-writable (Unix). Always false on Windows
/// (ACL inspection belongs to the platform crate).
pub fn dir_world_writable(dir: &Path) -> bool {
    file_meta(dir).map(|m| m.world_writable).unwrap_or(false)
}

/// Classify the leading bytes of a file as an executable format, if any.
pub fn executable_magic(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x7fELF") {
        Some("elf")
    } else if head.starts_with(b"MZ") {
        Some("pe")
    } else if head.starts_with(b"#!") {
        Some("script")
    } else if head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) {
        Some("macho")
    } else {
        None
    }
}

/// File extensions treated as executable/script content on any OS.
pub fn executable_extension(path: &Path) -> bool {
    const EXT: &[&str] = &[
        "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "msp", "lnk", "sh", "elf",
        "so", "jar", "py", "pl",
    ];
    path.extension().and_then(|e| e.to_str()).map(|e| EXT.contains(&e.to_ascii_lowercase().as_str())).unwrap_or(false)
}

/// True when `path` is equal to or below `root`.
pub fn is_under(path: &Path, root: &Path) -> bool {
    if cfg!(windows) {
        let p = normalize_for_match(path).to_ascii_lowercase();
        let r = normalize_for_match(root).to_ascii_lowercase();
        let r = r.trim_end_matches('/');
        p == r || p.starts_with(&format!("{r}/"))
    } else {
        path.starts_with(root)
    }
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut n = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_default() += 1;
        n += 1;
    }
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n as f64;
            -p * p.log2()
        })
        .sum()
}

/// Truncate a string to `max` bytes on a char boundary, appending `…`.
pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Canonicalize where possible (keeps the original on error).
pub fn canonical_or_same(p: &Path) -> PathBuf {
    match std::fs::canonicalize(p) {
        Ok(c) => strip_verbatim(c),
        Err(_) => p.to_path_buf(),
    }
}

/// Remove the `\\?\` prefix that `canonicalize` adds on Windows.
pub fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

/// Stable string form of a path for state maps and events.
pub fn path_key(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_expansion() {
        let get = |k: &str| match k {
            "HOME" => Some("/home/u".to_string()),
            "USERPROFILE" => Some(r"C:\Users\u".to_string()),
            _ => None,
        };
        let cases = [
            ("$HOME/x", "/home/u/x"),
            ("${HOME}/x", "/home/u/x"),
            (r"%USERPROFILE%\Downloads", r"C:\Users\u\Downloads"),
            ("$NOPE/x", "$NOPE/x"),
            ("100%", "100%"),
            ("%NOPE%", "%NOPE%"),
        ];
        for (inp, want) in cases {
            assert_eq!(expand_with(inp, get), want, "{inp}");
        }
    }

    #[test]
    fn glob_filter() {
        let f = GlobFilter::new(&["**/*.conf".into()], &["**/skip/**".into()]).unwrap();
        assert!(f.allows(Path::new("/etc/nginx/nginx.conf")));
        assert!(!f.allows(Path::new("/etc/nginx/skip/a.conf")));
        assert!(!f.allows(Path::new("/etc/passwd")));
        assert!(GlobFilter::new(&["[".into()], &[]).is_err());
    }

    #[test]
    fn magic_and_entropy() {
        assert_eq!(executable_magic(b"\x7fELF\x02"), Some("elf"));
        assert_eq!(executable_magic(b"MZ\x90\x00"), Some("pe"));
        assert_eq!(executable_magic(b"#!/bin/sh"), Some("script"));
        assert_eq!(executable_magic(b"hello"), None);
        assert!(shannon_entropy("aaaaaaaa") < 0.1);
        assert!(shannon_entropy("Zx9!qP2#Lm7&") > 3.0);
    }

    #[test]
    fn truncate_on_boundary() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("ąbc", 1), "…");
        assert_eq!(truncate("abcdef", 3), "abc…");
    }

    #[test]
    fn state_roundtrip_and_corruption() {
        let d = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            // A link planted at the temporary name must not be followed: this runs as root in the helper.
            std::fs::write(d.path().join("victim"), b"keep").unwrap();
            std::os::unix::fs::symlink(d.path().join("victim"), d.path().join("s.json.tmp")).unwrap();
        }
        save_state(d.path(), "s.json", &vec![1, 2, 3]).unwrap();
        #[cfg(unix)]
        assert_eq!(std::fs::read(d.path().join("victim")).unwrap(), b"keep");
        assert_eq!(load_state::<Vec<i32>>(d.path(), "s.json"), Some(vec![1, 2, 3]));
        std::fs::write(d.path().join("s.json"), b"{not json").unwrap();
        assert_eq!(load_state::<Vec<i32>>(d.path(), "s.json"), None);
        assert!(d.path().join("s.corrupt").exists());
    }

    #[test]
    fn under() {
        assert!(is_under(Path::new("/etc/ssh/sshd_config"), Path::new("/etc")));
        assert!(!is_under(Path::new("/etcx/a"), Path::new("/etc")));
    }
}
