//! Server-side PKI: load-or-create the agent CA and the Ed25519
//! update-signing key (`pki_authorities`, private parts sealed with the
//! secret box), issue/re-issue the server certificate for
//! `server.hostnames`, and build the rustls configurations of the listeners.
//! All X.509 work is done by `ilios-pki`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context as _, anyhow};
use chrono::{DateTime, Duration, Utc};
use ilios_pki::{CertificateAuthority, IssuedCert, signing};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::SecretBox;

/// Validity of the agent CA (20 years).
pub const CA_VALIDITY_DAYS: u32 = 7300;
/// Validity of the server certificate.
pub const SERVER_CERT_DAYS: u32 = 365;
/// Re-issue the server certificate when less than this remains.
pub const SERVER_CERT_RENEW_DAYS: i64 = 30;
/// Advisory lock key serializing PKI bootstrap ("ILIOSPKI").
const PKI_LOCK_KEY: i64 = 0x494C_494F_5350_4B49;

/// Server certificate material currently presented by the listeners.
#[derive(Clone)]
pub struct ServerCert {
    /// Leaf + CA (PEM).
    pub chain_pem: String,
    pub key_pem: Zeroizing<String>,
    pub not_after: DateTime<Utc>,
    pub hostnames: Vec<String>,
    pub fingerprint: String,
}

#[derive(Serialize, Deserialize)]
struct ServerCertMeta {
    hostnames: Vec<String>,
    not_after: DateTime<Utc>,
    ca_fingerprint: String,
    fingerprint: String,
}

/// PKI handle stored in `AppState::pki`.
pub struct Pki {
    ca: CertificateAuthority,
    /// Row id of the active `agent_ca` authority.
    pub ca_id: Uuid,
    update_secret: Zeroizing<String>,
    /// Base64 Ed25519 public key returned to agents at enrollment.
    pub update_public_key: String,
    server: RwLock<ServerCert>,
    tls_dir: PathBuf,
}

impl std::fmt::Debug for Pki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pki").field("ca_fingerprint", &self.ca.fingerprint()).finish_non_exhaustive()
    }
}

const AUTH_TABLE: &str = "pki_authorities";
const AUTH_COL: &str = "private_enc";

impl Pki {
    /// Load the CA + signing key from the database (creating them on first
    /// start) and make sure a valid server certificate exists in
    /// `<data_dir>/tls`.
    pub async fn load_or_create(db: &PgPool, secrets: &SecretBox, data_dir: &Path, hostnames: &[String]) -> anyhow::Result<Pki> {
        let mut tx = db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(PKI_LOCK_KEY).execute(&mut *tx).await?;

        // --- agent CA
        let row = sqlx::query(
            "SELECT id, public_pem, private_enc FROM pki_authorities
             WHERE purpose = 'agent_ca' AND active ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (ca, ca_id) = match row {
            Some(r) => {
                let id: Uuid = r.try_get("id")?;
                let cert_pem: String = r.try_get("public_pem")?;
                let enc: Vec<u8> = r.try_get("private_enc")?;
                let key = secrets
                    .open_string(AUTH_TABLE, AUTH_COL, &id.to_string(), &enc)
                    .context("agent CA private key (is the master key the one this database was created with?)")?;
                (CertificateAuthority::from_pem(&cert_pem, &key).map_err(|e| anyhow!("agent CA: {e}"))?, id)
            }
            None => {
                let ca =
                    CertificateAuthority::generate("ILIOS Agent CA", CA_VALIDITY_DAYS).map_err(|e| anyhow!("generating agent CA: {e}"))?;
                let id = Uuid::now_v7();
                let enc = secrets.seal_str(AUTH_TABLE, AUTH_COL, &id.to_string(), &ca.key_pem())?;
                sqlx::query(
                    "INSERT INTO pki_authorities (id, purpose, public_pem, private_enc, fingerprint, active, not_after)
                     VALUES ($1, 'agent_ca', $2, $3, $4, true, $5)",
                )
                .bind(id)
                .bind(ca.cert_pem())
                .bind(enc)
                .bind(ca.fingerprint())
                .bind(ca.not_after())
                .execute(&mut *tx)
                .await?;
                tracing::info!(fingerprint = %ca.fingerprint(), "created the agent CA");
                (ca, id)
            }
        };

        // --- update-signing key
        let row = sqlx::query(
            "SELECT id, public_pem, private_enc FROM pki_authorities
             WHERE purpose = 'update_signing' AND active ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (update_secret, update_public_key) = match row {
            Some(r) => {
                let id: Uuid = r.try_get("id")?;
                let public: String = r.try_get("public_pem")?;
                let enc: Vec<u8> = r.try_get("private_enc")?;
                let secret = secrets.open_string(AUTH_TABLE, AUTH_COL, &id.to_string(), &enc)?;
                let derived = signing::public_from_secret(&secret).map_err(|e| anyhow!("update-signing key: {e}"))?;
                if derived != public {
                    return Err(anyhow!("update-signing key: stored public key does not match the private key"));
                }
                (secret, public)
            }
            None => {
                let (secret, public) = signing::generate_keypair();
                let id = Uuid::now_v7();
                let enc = secrets.seal_str(AUTH_TABLE, AUTH_COL, &id.to_string(), &secret)?;
                let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &public)?;
                sqlx::query(
                    "INSERT INTO pki_authorities (id, purpose, public_pem, private_enc, fingerprint, active)
                     VALUES ($1, 'update_signing', $2, $3, $4, true)",
                )
                .bind(id)
                .bind(&public)
                .bind(enc)
                .bind(crate::crypto::sha256_hex(&raw))
                .execute(&mut *tx)
                .await?;
                tracing::info!("created the update-signing key");
                (secret, public)
            }
        };
        tx.commit().await?;

        let tls_dir = data_dir.join("tls");
        let server = load_or_issue_server_cert(&ca, secrets, &tls_dir, hostnames)?;
        Ok(Pki { ca, ca_id, update_secret, update_public_key, server: RwLock::new(server), tls_dir })
    }

    /// PEM of the agent CA certificate.
    pub fn ca_pem(&self) -> &str {
        self.ca.cert_pem()
    }

    /// SHA-256 fingerprint (hex) of the agent CA certificate.
    pub fn ca_fingerprint(&self) -> String {
        self.ca.fingerprint()
    }

    /// Issue an agent client certificate (CSR subject ignored).
    pub fn issue_agent_cert(&self, agent_id: Uuid, csr_pem: &str, days: u32) -> Result<IssuedCert, ilios_pki::Error> {
        self.ca.issue_agent_cert(agent_id, csr_pem, days)
    }

    /// Ed25519 signature (base64) over an update artifact digest.
    pub fn sign_update(&self, sha256: &[u8; 32]) -> Result<String, ilios_pki::Error> {
        signing::sign_digest(&self.update_secret, signing::Context::AgentUpdate, sha256)
    }

    /// Signature over an update artifact and its version/platform/package.
    pub fn sign_update_info(&self, info: &signing::UpdateInfo<'_>, sha256: &[u8; 32]) -> Result<String, ilios_pki::Error> {
        signing::sign_update(&self.update_secret, info, sha256)
    }

    /// Signature over an order for a host action ([`crate::host_actions`]).
    pub fn sign_order(&self, document: &[u8]) -> Result<String, ilios_pki::Error> {
        signing::sign_order(&self.update_secret, document)
    }

    /// Current server certificate material.
    pub fn server_cert(&self) -> ServerCert {
        match self.server.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// rustls config of the gRPC listener: leaf + CA, optional client auth
    /// against the agent CA.
    pub fn grpc_tls_config(&self) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let s = self.server_cert();
        let cfg = ilios_pki::tls::server_config(&s.chain_pem, &s.key_pem, self.ca.cert_pem(), true)
            .map_err(|e| anyhow!("gRPC TLS configuration: {e}"))?;
        Ok(Arc::new(cfg))
    }

    /// rustls config of the HTTPS listener with the internal certificate.
    pub fn https_tls_config(&self) -> anyhow::Result<Arc<rustls::ServerConfig>> {
        let s = self.server_cert();
        let cfg =
            ilios_pki::tls::server_config_no_client_auth(&s.chain_pem, &s.key_pem).map_err(|e| anyhow!("HTTPS TLS configuration: {e}"))?;
        Ok(Arc::new(cfg))
    }

    /// Re-issue the server certificate when it nears expiry. Returns true
    /// when a new certificate was issued (listeners then rebuild their config).
    pub fn refresh_server_cert(&self, secrets: &SecretBox, hostnames: &[String]) -> anyhow::Result<bool> {
        let cur = self.server_cert();
        if !needs_reissue(&cur.hostnames, cur.not_after, hostnames) {
            return Ok(false);
        }
        let new = issue_and_store(&self.ca, secrets, &self.tls_dir, hostnames)?;
        if let Ok(mut g) = self.server.write() {
            *g = new;
        }
        Ok(true)
    }
}

fn normalized(h: &[String]) -> Vec<String> {
    let mut v: Vec<String> = h.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    v.sort();
    v.dedup();
    v
}

fn needs_reissue(have: &[String], not_after: DateTime<Utc>, want: &[String]) -> bool {
    normalized(have) != normalized(want) || not_after - Utc::now() < Duration::days(SERVER_CERT_RENEW_DAYS)
}

fn load_or_issue_server_cert(
    ca: &CertificateAuthority,
    secrets: &SecretBox,
    dir: &Path,
    hostnames: &[String],
) -> anyhow::Result<ServerCert> {
    match load_server_cert(ca, secrets, dir) {
        Ok(Some(c)) if !needs_reissue(&c.hostnames, c.not_after, hostnames) => return Ok(c),
        Ok(Some(_)) => tracing::info!("server certificate hostnames changed or expiry near; re-issuing"),
        Ok(None) => tracing::info!("issuing the server certificate"),
        Err(e) => tracing::warn!("stored server certificate unusable ({e:#}); re-issuing"),
    }
    issue_and_store(ca, secrets, dir, hostnames)
}

fn load_server_cert(ca: &CertificateAuthority, secrets: &SecretBox, dir: &Path) -> anyhow::Result<Option<ServerCert>> {
    let meta_p = dir.join("server.json");
    if !meta_p.exists() {
        return Ok(None);
    }
    let meta: ServerCertMeta = serde_json::from_slice(&std::fs::read(&meta_p)?)?;
    if meta.ca_fingerprint != ca.fingerprint() {
        return Err(anyhow!("issued by a different CA"));
    }
    let chain_pem = std::fs::read_to_string(dir.join("server.crt"))?;
    let enc = std::fs::read(dir.join("server.key.enc"))?;
    let key_pem = secrets.open_string("file", "tls/server.key", &meta.fingerprint, &enc)?;
    if !ilios_pki::cert_matches_key(leaf_pem(&chain_pem), &key_pem).map_err(|e| anyhow!("{e}"))? {
        return Err(anyhow!("certificate and key do not match"));
    }
    Ok(Some(ServerCert { chain_pem, key_pem, not_after: meta.not_after, hostnames: meta.hostnames, fingerprint: meta.fingerprint }))
}

/// The first (leaf) certificate of a PEM chain.
fn leaf_pem(chain: &str) -> &str {
    const END: &str = "-----END CERTIFICATE-----";
    match chain.find(END) {
        Some(i) => &chain[..i + END.len()],
        None => chain,
    }
}

fn issue_and_store(ca: &CertificateAuthority, secrets: &SecretBox, dir: &Path, hostnames: &[String]) -> anyhow::Result<ServerCert> {
    let issued = ca.issue_server_cert(hostnames, SERVER_CERT_DAYS).map_err(|e| anyhow!("issuing server certificate: {e}"))?;
    let key_pem = issued.key_pem.clone().ok_or_else(|| anyhow!("server certificate issued without key"))?;
    let chain_pem = format!("{}\n{}", issued.cert_pem.trim_end(), ca.cert_pem().trim_end()) + "\n";
    crate::fsutil::create_private_dir(dir)?;
    let enc = secrets.seal_str("file", "tls/server.key", &issued.fingerprint, &key_pem)?;
    crate::fsutil::write_private_file(&dir.join("server.key.enc"), &enc)?;
    crate::fsutil::write_private_file(&dir.join("server.crt"), chain_pem.as_bytes())?;
    let meta = ServerCertMeta {
        hostnames: hostnames.to_vec(),
        not_after: issued.not_after,
        ca_fingerprint: ca.fingerprint(),
        fingerprint: issued.fingerprint.clone(),
    };
    crate::fsutil::write_private_file(&dir.join("server.json"), &serde_json::to_vec_pretty(&meta)?)?;
    tracing::info!(hostnames = ?hostnames, not_after = %issued.not_after, "server certificate issued");
    Ok(ServerCert { chain_pem, key_pem, not_after: issued.not_after, hostnames: hostnames.to_vec(), fingerprint: issued.fingerprint })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reissue_rules() {
        let far = Utc::now() + Duration::days(300);
        let a = vec!["Localhost".to_string(), "10.0.0.1".into()];
        let b = vec!["10.0.0.1".to_string(), "localhost".into()];
        assert!(!needs_reissue(&a, far, &b));
        assert!(needs_reissue(&a, far, &["localhost".into()]));
        assert!(needs_reissue(&a, Utc::now() + Duration::days(5), &b));
    }

    #[test]
    fn server_cert_persists_and_reloads() {
        let ca = CertificateAuthority::generate("t", 800).unwrap();
        let sb = SecretBox::new(&crate::crypto::MasterKey::generate());
        let dir = tempfile::tempdir().unwrap();
        let h = vec!["localhost".to_string()];
        let a = load_or_issue_server_cert(&ca, &sb, dir.path(), &h).unwrap();
        let loaded = load_server_cert(&ca, &sb, dir.path());
        assert!(matches!(loaded, Ok(Some(_))), "reload failed: {:?}", loaded.as_ref().err());
        let b = load_or_issue_server_cert(&ca, &sb, dir.path(), &h).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        let c = load_or_issue_server_cert(&ca, &sb, dir.path(), &["other.example".into()]).unwrap();
        assert_ne!(a.fingerprint, c.fingerprint);
        // a different CA invalidates the stored certificate
        let ca2 = CertificateAuthority::generate("t2", 800).unwrap();
        let d = load_or_issue_server_cert(&ca2, &sb, dir.path(), &["other.example".into()]).unwrap();
        assert_ne!(c.fingerprint, d.fingerprint);
    }
}
