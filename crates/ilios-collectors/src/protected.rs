//! Files whose content never leaves the host.
//!
//! Which files the collectors read is decided on the server, by everybody who
//! may edit module settings, while the collectors may run with root or
//! LocalSystem rights. Without a limit on the host itself, a stolen operator
//! account could read `/etc/shadow` or the agent's own key through a "log
//! file" or a "configuration file". Changes of such files are still reported
//! by hash; only the content is withheld.
//!
//! The list covers well-known stores of credentials. It cannot know every
//! application's own secret file: diffs are redacted in addition
//! ([`crate::secrets::redact_secrets`]), and so is every event
//! (`PrivacyPolicy`).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::util;

/// File names (lower case) that hold credentials wherever they are.
const NAMES: &[&str] = &[
    // system accounts
    "shadow",
    "shadow-",
    "gshadow",
    "gshadow-",
    "opasswd",
    "master.passwd",
    "ntds.dit",
    // clients' stored passwords and tokens
    ".pgpass",
    "pgpass.conf",
    ".my.cnf",
    ".mylogin.cnf",
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".htpasswd",
    ".vault-token",
    ".npmrc",
    ".pypirc",
    ".env",
    ".smbcredentials",
    "consolehost_history.txt",
    ".bash_history",
    ".zsh_history",
    // keys
    "master.key",
    "agent.key",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

/// Extensions (lower case) of key stores.
const EXTENSIONS: &[&str] = &["key", "pfx", "p12", "jks", "keystore", "kdb", "kdbx", "keytab", "ppk", "gpg"];

/// Path fragments (lower case, `/` separators).
const FRAGMENTS: &[&str] = &[
    "/.aws/credentials",
    "/.azure/",
    "/.config/gcloud/",
    "/.docker/config.json",
    "/.kube/config",
    "/.gnupg/",
    "/etc/kubernetes/admin.conf",
    "/etc/ssl/private/",
    "/etc/pki/tls/private/",
    "/run/secrets/",
    "/run/credentials/",
    "/system32/config/",
    "/system32/microsoft/protect/",
    "/microsoft/protect/",
    "/microsoft/credentials/",
    "/microsoft/vault/",
    "/microsoft/crypto/",
];

/// ILIOS's own configuration and state (keys, tokens, database password).
const OWN: &[&str] = &[
    "/etc/ilios/",
    "/etc/ilios-agent/",
    "/etc/ilios-server/",
    "/var/lib/ilios",
    "/programdata/ilios/agent/",
    "/programdata/ilios/server/",
];

/// Why the content of `path` must not be collected, judged by its name.
pub fn secret_path(path: &Path) -> Option<&'static str> {
    let p = util::normalize_for_match(path).to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or("");
    if NAMES.contains(&name) || name.starts_with(".env.") {
        return Some("a credential store");
    }
    if name.rsplit_once('.').is_some_and(|(stem, ext)| !stem.is_empty() && EXTENSIONS.contains(&ext)) {
        return Some("a key store");
    }
    if FRAGMENTS.iter().any(|f| p.contains(f)) || (p.starts_with("/proc/") && matches!(name, "environ" | "mem" | "cmdline")) {
        return Some("a credential store");
    }
    // the logs next to the Windows configuration are ordinary logs
    if OWN.iter().any(|f| p.contains(f)) && !p.contains("/logs/") {
        return Some("ILIOS's own configuration or state");
    }
    None
}

/// A line of `/etc/shadow` or `.htpasswd`.
static HASH_LINE: LazyLock<Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    Regex::new(r"(?m)^[^:\s]+:(\$(1|2[abxy]?|5|6|7|y|gy|apr1|argon2[a-z]*)\$[^\s:]+|[^\s:]*:\d*:\d*:\d*:\d*:\d*:\d*:\d*\r?$)").unwrap()
});

fn single_token(text: &str) -> bool {
    let t = text.trim();
    (32..=512).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
}

/// Why `text`, a whole file, must not be collected, judged by its content (a
/// copy of a secret file under another name).
pub fn secret_text(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY") {
        Some("it contains a private key")
    } else if HASH_LINE.is_match(text) {
        Some("it contains password hashes")
    } else if single_token(text) {
        Some("it looks like a key")
    } else {
        None
    }
}

/// The same for a log file, judged by how it *starts* only: whoever can write
/// a line into a log must not be able to switch its monitoring off.
fn secret_log_head(head: &[u8], size: u64) -> Option<&'static str> {
    let text = String::from_utf8_lossy(head);
    let first = text.trim_start_matches('\u{feff}').trim_start().lines().next().unwrap_or("");
    if first.starts_with("-----BEGIN ") {
        Some("it is a key or certificate file")
    } else if HASH_LINE.is_match(first) {
        Some("it contains password hashes")
    } else if size <= 512 && single_token(&text) {
        Some("it looks like a key")
    } else {
        None
    }
}

/// The path of an open file, after following links.
fn real_path(file: &File, path: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // from the handle: the path may point elsewhere by now
        if let Ok(p) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
            return p;
        }
    }
    let _ = file;
    util::canonical_or_same(path)
}

/// Opens `path`, a regular file and no link to one, and says whether its name is one of a secret file.
pub fn open(path: &Path) -> io::Result<(File, Option<&'static str>)> {
    let f = util::open_regular(path)?;
    let why = secret_name(&f, path);
    Ok((f, why))
}

/// Judges the name of an open file, and the name of the file a link leads to.
fn secret_name(f: &File, path: &Path) -> Option<&'static str> {
    secret_path(path).or_else(|| secret_path(&real_path(f, path)))
}

/// Opens a log file (or a link to one), or refuses it when it is a secret file.
pub fn open_log(path: &Path) -> io::Result<File> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = util::open_regular_follow(path)?;
    let why = match secret_name(&f, path) {
        Some(w) => Some(w),
        None => {
            let mut head = Vec::new();
            (&mut f).take(1024).read_to_end(&mut head)?;
            f.seek(SeekFrom::Start(0))?;
            secret_log_head(&head, f.metadata()?.len())
        }
    };
    match why {
        Some(w) => Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("not collected: {w}"))),
        None => Ok(f),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for p in [
            "/etc/shadow",
            "/etc/shadow-",
            "/etc/security/opasswd",
            "/root/.pgpass",
            "/home/a/.ssh/id_ed25519",
            "/etc/nginx/tls/site.key",
            "/etc/ilios/server.toml",
            "/var/lib/ilios-agent/agent.key",
            "/var/lib/ilios/master.key",
            "/root/.aws/credentials",
            "/proc/1/environ",
            "/srv/app/.env",
            "/srv/app/.env.production",
            r"C:\Windows\System32\config\SAM",
            r"C:\ProgramData\ILIOS\agent\state\agent.key",
            r"C:\ProgramData\ILIOS\server\server.toml",
            r"C:\Users\a\AppData\Roaming\Microsoft\Protect\S-1-5\x",
        ] {
            assert!(secret_path(Path::new(p)).is_some(), "{p}");
        }
        for p in [
            "/etc/ssh/sshd_config",
            "/etc/passwd",
            "/etc/pam.d/common-password",
            "/var/log/auth.log",
            "/etc/apache2/sites-enabled/a.conf",
            "/etc/security/limits.conf",
            "/var/log/ilios/server.log",
            r"C:\ProgramData\ILIOS\server\logs\ilios-server.log",
            r"C:\Windows\System32\drivers\etc\hosts",
            "/etc/nginx/key.conf",
        ] {
            assert!(secret_path(Path::new(p)).is_none(), "{p}");
        }
    }

    #[test]
    fn contents() {
        for t in [
            "root:$6$SALT$HASH:19000:0:99999:7:::\n",
            "# copy\ndaemon:*:19000:0:99999:7:::\n",
            "web:$apr1$x$y\n",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            "RkFLRUZBS0VGQUtFRkFLRUZBS0VGQUtFRkFLRUZBS0U=\n",
        ] {
            assert!(secret_text(t).is_some(), "{t}");
        }
        for t in ["root:x:0:0:root:/root:/bin/bash\n", "127.0.0.1 localhost\n", "PermitRootLogin no\n", ""] {
            assert!(secret_text(t).is_none(), "{t}");
        }
        // a log line that mentions a key does not switch the log off
        assert!(secret_log_head(b"10.0.0.1 - GET /?q=-----BEGIN PRIVATE KEY-----\n", 60).is_none());
        assert!(secret_log_head(b"-----BEGIN PRIVATE KEY-----\nAAAA\n", 60).is_some());
    }
}
