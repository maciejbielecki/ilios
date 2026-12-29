//! Agent identity on disk (architecture §5, step 5).
//!
//! ```text
//! <state>/agent.key      P-256 private key, owner-only, or on Windows handed to
//!                        the agent service account (see crate::secure_state)
//! <state>/agent.crt      client certificate issued by the server CA
//! <state>/ca.crt         the pinned agent CA certificate
//! <state>/identity.json  agent id, system id, server URL, update key, pin
//! ```
//!
//! `identity.json` is written last, so its presence means a complete
//! enrollment. Certificate renewal swaps key and certificate with a
//! crash-safe protocol: both are written as `*.new`, then `agent.key.new` is
//! renamed over `agent.key`, then `agent.crt.new` over `agent.crt`. On load,
//! a leftover `agent.crt.new` without `agent.key.new` means the key was
//! already swapped and the certificate rename is completed; two leftovers
//! mean nothing was swapped yet and both are discarded.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use ilios_pki::Zeroizing;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const KEY_FILE: &str = "agent.key";
pub const CERT_FILE: &str = "agent.crt";
pub const CA_FILE: &str = "ca.crt";
pub const IDENTITY_FILE: &str = "identity.json";

/// Public, non-secret identity facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub agent_id: Uuid,
    pub system_id: Uuid,
    /// gRPC URL of the server (from the bundle / `--server`).
    pub server_url: String,
    /// Base64 Ed25519 public key that signs agent updates (pinned at enrollment).
    pub update_public_key: String,
    /// SHA-256 fingerprint of the pinned CA certificate (lowercase hex).
    pub ca_fingerprint: String,
    pub enrolled_at: DateTime<Utc>,
    pub cert_not_before: DateTime<Utc>,
    pub cert_not_after: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
}

/// Secret + certificate material needed for mutual TLS.
pub struct Material {
    pub key_pem: Zeroizing<String>,
    pub cert_pem: String,
    pub ca_pem: String,
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material").field("key_pem", &"<redacted>").finish_non_exhaustive()
    }
}

fn p(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

fn new_of(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.new"))
}

impl Identity {
    /// Whether a complete identity exists in `state_dir`.
    pub fn exists(state_dir: &Path) -> bool {
        p(state_dir, IDENTITY_FILE).exists()
    }

    /// Read `identity.json` (no secrets).
    pub fn load(state_dir: &Path) -> Result<Identity> {
        let path = p(state_dir, IDENTITY_FILE);
        let text = crate::fsutil::read_small(&path).with_context(|| {
            format!("this agent is not enrolled ({} missing); run `ilios-agent enroll --bundle-file <file>`", path.display())
        })?;
        serde_json::from_str(&text).with_context(|| format!("{} is corrupt", path.display()))
    }

    /// Lifetime fraction remaining (0.0 – 1.0) at `now`.
    pub fn remaining_fraction(&self, now: DateTime<Utc>) -> f64 {
        let total = (self.cert_not_after - self.cert_not_before).num_seconds().max(1) as f64;
        let left = (self.cert_not_after - now).num_seconds() as f64;
        (left / total).clamp(0.0, 1.0)
    }

    /// Renewal is due when less than a third of the lifetime remains.
    pub fn renewal_due(&self, now: DateTime<Utc>) -> bool {
        self.remaining_fraction(now) < 1.0 / 3.0
    }

    /// Load identity + key material, completing an interrupted renewal.
    pub fn load_material(state_dir: &Path) -> Result<(Identity, Material)> {
        recover_interrupted_renewal(state_dir)?;
        let ident = Identity::load(state_dir)?;
        let key_pem = Zeroizing::new(
            std::fs::read_to_string(p(state_dir, KEY_FILE)).with_context(|| format!("cannot read {}", p(state_dir, KEY_FILE).display()))?,
        );
        let cert_pem = std::fs::read_to_string(p(state_dir, CERT_FILE))
            .with_context(|| format!("cannot read {}", p(state_dir, CERT_FILE).display()))?;
        let ca_pem =
            std::fs::read_to_string(p(state_dir, CA_FILE)).with_context(|| format!("cannot read {}", p(state_dir, CA_FILE).display()))?;
        if !ilios_pki::cert_matches_key(&cert_pem, &key_pem).unwrap_or(false) {
            bail!("{} does not belong to {}; the identity is damaged — re-enroll with `ilios-agent enroll --force`", CERT_FILE, KEY_FILE);
        }
        Ok((ident, Material { key_pem, cert_pem, ca_pem }))
    }

    /// Store a fresh identity (enrollment). `identity.json` is written last.
    pub fn store(state_dir: &Path, ident: &Identity, m: &Material) -> Result<()> {
        let grant = crate::secure_state::ensure_state_dir(state_dir)?;
        // Remove a previous identity marker first so a crash in between never
        // leaves an identity.json that points at mismatched files.
        let _ = std::fs::remove_file(p(state_dir, IDENTITY_FILE));
        for n in [KEY_FILE, CERT_FILE] {
            let _ = std::fs::remove_file(new_of(state_dir, n));
        }
        crate::secure_state::write_key(&p(state_dir, KEY_FILE), m.key_pem.as_bytes(), grant.as_deref())?;
        crate::fsutil::write_atomic(&p(state_dir, CERT_FILE), m.cert_pem.as_bytes())?;
        crate::fsutil::write_atomic(&p(state_dir, CA_FILE), m.ca_pem.as_bytes())?;
        Self::write_json(state_dir, ident)
    }

    fn write_json(state_dir: &Path, ident: &Identity) -> Result<()> {
        let json = serde_json::to_vec_pretty(ident)?;
        crate::fsutil::write_atomic(&p(state_dir, IDENTITY_FILE), &json)
    }

    /// Swap in a renewed key + certificate (crash-safe, see module docs) of
    /// `agent_id`.
    pub fn store_renewed(
        state_dir: &Path,
        agent_id: Uuid,
        key_pem: &str,
        cert_pem: &str,
        not_before: DateTime<Utc>,
        not_after: DateTime<Utc>,
    ) -> Result<Identity> {
        let mut ident = Identity::load(state_dir)?;
        if ident.agent_id != agent_id {
            bail!("this computer was enrolled anew during the certificate renewal; the new identity is kept");
        }
        let key_new = new_of(state_dir, KEY_FILE);
        let crt_new = new_of(state_dir, CERT_FILE);
        crate::secure_state::write_key(&key_new, key_pem.as_bytes(), crate::secure_state::key_grant().as_deref())?;
        crate::fsutil::write_atomic(&crt_new, cert_pem.as_bytes())?;
        std::fs::rename(&key_new, p(state_dir, KEY_FILE)).context("cannot activate the renewed key")?;
        std::fs::rename(&crt_new, p(state_dir, CERT_FILE)).context("cannot activate the renewed certificate")?;
        ident.cert_not_before = not_before;
        ident.cert_not_after = not_after;
        Self::write_json(state_dir, &ident)?;
        Ok(ident)
    }

    /// Remove all identity files (used by `enroll --force`).
    pub fn remove(state_dir: &Path) -> Result<()> {
        for n in [IDENTITY_FILE, KEY_FILE, CERT_FILE, CA_FILE] {
            match std::fs::remove_file(p(state_dir, n)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("cannot remove {n}")),
            }
        }
        Ok(())
    }
}

fn recover_interrupted_renewal(state_dir: &Path) -> Result<()> {
    let key_new = new_of(state_dir, KEY_FILE);
    let crt_new = new_of(state_dir, CERT_FILE);
    match (key_new.exists(), crt_new.exists()) {
        (true, true) | (true, false) => {
            tracing::warn!("discarding an interrupted certificate renewal (nothing was activated)");
            let _ = std::fs::remove_file(&key_new);
            let _ = std::fs::remove_file(&crt_new);
        }
        (false, true) => {
            tracing::warn!("completing an interrupted certificate renewal");
            std::fs::rename(&crt_new, p(state_dir, CERT_FILE)).context("cannot complete renewal")?;
            if let Ok(pem) = std::fs::read_to_string(p(state_dir, CERT_FILE))
                && let (Ok(info), Ok(mut ident)) = (ilios_pki::cert_info_from_pem(&pem), Identity::load(state_dir))
            {
                ident.cert_not_before = info.not_before;
                ident.cert_not_after = info.not_after;
                Identity::write_json(state_dir, &ident)?;
            }
        }
        (false, false) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_pki::CertificateAuthority;

    fn issue(ca: &CertificateAuthority, id: Uuid) -> (Zeroizing<String>, String) {
        let (key, csr) = ilios_pki::generate_key_and_csr("x").unwrap();
        let cert = ca.issue_agent_cert(id, &csr, 90).unwrap();
        (key, cert.cert_pem)
    }

    fn ident(id: Uuid, ca: &CertificateAuthority, cert: &str) -> Identity {
        let info = ilios_pki::cert_info_from_pem(cert).unwrap();
        Identity {
            agent_id: id,
            system_id: Uuid::new_v4(),
            server_url: "https://localhost:8444".into(),
            update_public_key: "AAAA".into(),
            ca_fingerprint: ca.fingerprint(),
            enrolled_at: Utc::now(),
            cert_not_before: info.not_before,
            cert_not_after: info.not_after,
            agent_name: None,
        }
    }

    #[test]
    fn store_load_renew_and_recover() {
        let dir = tempfile::tempdir().unwrap();
        let st = dir.path().join("state");
        let ca = CertificateAuthority::generate("test CA", 365).unwrap();
        let id = Uuid::new_v4();
        let (key, cert) = issue(&ca, id);
        let i = ident(id, &ca, &cert);
        assert!(!Identity::exists(&st));
        Identity::store(&st, &i, &Material { key_pem: key.clone(), cert_pem: cert.clone(), ca_pem: ca.cert_pem().into() }).unwrap();
        assert!(Identity::exists(&st));
        assert!(ilios_pki::secure_fs::is_private(&st.join(KEY_FILE)).unwrap());
        let (back, m) = Identity::load_material(&st).unwrap();
        assert_eq!(back, i);
        assert_eq!(m.cert_pem, cert);
        assert!(!back.renewal_due(Utc::now()));
        assert!(back.renewal_due(back.cert_not_after - chrono::Duration::days(10)));

        // renewal
        let (k2, c2) = issue(&ca, id);
        let info = ilios_pki::cert_info_from_pem(&c2).unwrap();
        // `enroll --force` in the meantime: its identity must survive.
        assert!(Identity::store_renewed(&st, Uuid::new_v4(), &k2, &c2, info.not_before, info.not_after).is_err());
        assert_ne!(Identity::load_material(&st).unwrap().1.cert_pem, c2);
        Identity::store_renewed(&st, id, &k2, &c2, info.not_before, info.not_after).unwrap();
        let (_, m) = Identity::load_material(&st).unwrap();
        assert_eq!(m.cert_pem, c2);

        // interrupted renewal: key swapped, cert not yet → completed on load
        let (k3, c3) = issue(&ca, id);
        std::fs::write(st.join(KEY_FILE), k3.as_bytes()).unwrap();
        std::fs::write(st.join("agent.crt.new"), &c3).unwrap();
        let (_, m) = Identity::load_material(&st).unwrap();
        assert_eq!(m.cert_pem, c3);
        assert!(!st.join("agent.crt.new").exists());

        // interrupted renewal before any swap → discarded, old identity intact
        let (k4, c4) = issue(&ca, id);
        std::fs::write(st.join("agent.key.new"), k4.as_bytes()).unwrap();
        std::fs::write(st.join("agent.crt.new"), &c4).unwrap();
        let (_, m) = Identity::load_material(&st).unwrap();
        assert_eq!(m.cert_pem, c3);
        assert!(!st.join("agent.key.new").exists());

        // mismatched key/cert is detected
        std::fs::write(st.join(KEY_FILE), k4.as_bytes()).unwrap();
        let err = Identity::load_material(&st).unwrap_err().to_string();
        assert!(err.contains("re-enroll"), "{err}");

        Identity::remove(&st).unwrap();
        assert!(!Identity::exists(&st));
        assert!(Identity::load(&st).unwrap_err().to_string().contains("not enrolled"));
    }
}
