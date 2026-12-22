//! Enrollment (architecture §5 "Identity and enrollment").
//!
//! 1. Pin the CA: from the bundle (`f`), `--ca-fingerprint`, or the SHA-256
//!    of the certificate in `--ca-file`.
//! 2. Generate a P-256 key + CSR locally (the key never leaves the host).
//! 3. Connect with TLS accepting the server only if its chain contains the
//!    pinned CA and the leaf verifies against it, name check included
//!    (`ilios_pki::tls::client_config_pinned`).
//! 4. `Enrollment.Enroll(token, csr, host facts)`.
//! 5. Check the answer: the CA chain must contain the pinned CA, the issued
//!    certificate must carry the allocated agent id and belong to our key,
//!    the update key must be a valid Ed25519 public key.
//! 6. Store `agent.key` (owner-only), `agent.crt`, `ca.crt` (exactly the
//!    pinned CA), `identity.json`.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use ilios_pki::{EnrollmentBundle, Zeroizing};
use ilios_proto::v1::{EnrollRequest, RetireRequest};
use ilios_proto::{AgentLinkClient, EnrollmentClient};
use uuid::Uuid;

use crate::identity::{Identity, Material};
use crate::transport::conn::{self, ChannelOptions, explain_status};

/// Where the enrollment parameters come from.
#[derive(Debug, Clone)]
pub enum EnrollSource {
    Bundle(String),
    Manual { server: String, token: String, ca_fingerprint: Option<String>, ca_file: Option<PathBuf> },
}

/// Enrollment request.
#[derive(Debug, Clone)]
pub struct EnrollParams {
    pub source: EnrollSource,
    pub name: Option<String>,
    pub force: bool,
    pub state_dir: PathBuf,
    /// Pin the received update key for the privileged helper in this
    /// directory. Set when enrolling with administrator rights.
    pub helper_dir: Option<PathBuf>,
}

/// Largest bundle file accepted by [`read_bundle_file`] (a bundle is at most
/// 8 KiB; anything much larger is not a bundle file).
pub const MAX_BUNDLE_FILE_BYTES: u64 = 64 * 1024;

/// Normalize bundle text read from a file or stdin: decode UTF-8 (with or
/// without BOM) or UTF-16 with BOM (what Windows PowerShell 5 `>` writes),
/// strip surrounding whitespace, CR and LF. The result must be one
/// non-empty token. Errors never echo the content (it is a secret).
pub fn normalize_bundle_text(raw: &[u8], source: &str) -> Result<String> {
    let text = match raw {
        [0xFF, 0xFE, rest @ ..] | [0xFE, 0xFF, rest @ ..] => {
            if rest.len() % 2 != 0 {
                bail!("{source}: truncated UTF-16 text");
            }
            let le = raw[0] == 0xFF;
            let units: Vec<u16> =
                rest.as_chunks::<2>().0.iter().map(|c| if le { u16::from_le_bytes(*c) } else { u16::from_be_bytes(*c) }).collect();
            String::from_utf16(&units).map_err(|_| anyhow!("{source}: invalid UTF-16 text"))?
        }
        _ => {
            let raw = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
            String::from_utf8(raw.to_vec()).map_err(|_| anyhow!("{source}: not UTF-8 text (expected the ILIOS1… bundle string)"))?
        }
    };
    let t = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if t.is_empty() {
        bail!("{source}: no enrollment bundle found (empty)");
    }
    if t.chars().any(char::is_whitespace) {
        bail!("{source}: expected exactly one ILIOS1… bundle string, found several words or lines");
    }
    Ok(t.to_string())
}

/// Read the bundle from a file (see [`normalize_bundle_text`]).
pub fn read_bundle_file(path: &std::path::Path) -> Result<String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).with_context(|| format!("cannot read the bundle file {}", path.display()))?;
    let mut raw = Vec::new();
    f.take(MAX_BUNDLE_FILE_BYTES + 1).read_to_end(&mut raw).with_context(|| format!("cannot read the bundle file {}", path.display()))?;
    if raw.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        bail!("{} is larger than {MAX_BUNDLE_FILE_BYTES} bytes; it is not an enrollment bundle file", path.display());
    }
    normalize_bundle_text(&raw, &path.display().to_string())
}

/// Read the bundle from an installer's answers file and delete that file.
///
/// The Windows installer cannot hand a secret to a program on standard input,
/// so it writes `bundle=ILIOS1…` into a file inside the ACL-protected agent
/// folder. Lines other than `bundle=` (a `[section]` header, other keys) are
/// ignored. The file holds a secret, so it is removed whether or not it could
/// be used.
pub fn read_installer_answers(path: &std::path::Path) -> Result<String> {
    const NO_BUNDLE: &str = "no enrollment bundle was entered and this computer is not connected to an ILIOS server yet. \
                             Run Setup again and paste the bundle from the ILIOS console (Agents, Enroll an agent)";
    let raw = std::fs::read(path);
    let _ = std::fs::remove_file(path);
    // No file at all: the installer had nothing to write.
    let raw = match raw {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("{NO_BUNDLE}"),
        Err(e) => return Err(e).with_context(|| format!("cannot read the installer answers file {}", path.display())),
    };
    if raw.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        bail!("{} is larger than {MAX_BUNDLE_FILE_BYTES} bytes; it is not an installer answers file", path.display());
    }
    // Same decoding as a bundle file, but applied line by line.
    let text = match raw.as_slice() {
        [0xFF, 0xFE, rest @ ..] => {
            String::from_utf16_lossy(&rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
        }
        other => String::from_utf8_lossy(other.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(other)).into_owned(),
    };
    let value = text
        .lines()
        .filter_map(|l| l.trim().split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("bundle"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    if value.is_empty() {
        bail!("{NO_BUNDLE}");
    }
    normalize_bundle_text(value.as_bytes(), "the enrollment bundle")
}

/// Read one line from `input` and normalize it (see [`normalize_bundle_text`]).
pub fn read_bundle_line(mut input: impl std::io::BufRead) -> Result<String> {
    use std::io::{BufRead as _, Read as _};
    let mut raw = Vec::new();
    (&mut input).take(MAX_BUNDLE_FILE_BYTES + 1).read_until(b'\n', &mut raw).context("cannot read the bundle from stdin")?;
    // UTF-16LE: the line feed is 0x0A 0x00; keep its second byte.
    if raw.starts_with(&[0xFF, 0xFE]) && raw.len() % 2 == 1 {
        let mut b = [0u8; 1];
        if input.read(&mut b).context("cannot read the bundle from stdin")? == 1 {
            raw.push(b[0]);
        }
    }
    if raw.len() as u64 > MAX_BUNDLE_FILE_BYTES {
        bail!("stdin: line longer than {MAX_BUNDLE_FILE_BYTES} bytes; it is not an enrollment bundle");
    }
    normalize_bundle_text(&raw, "stdin")
}

/// Resolved server URL, pinned fingerprint and token.
#[derive(Clone)]
pub struct Resolved {
    pub url: String,
    pub fingerprint: String,
    pub token: Zeroizing<String>,
}

/// Resolve the CLI inputs into (url, pinned fingerprint, token).
pub fn resolve(source: &EnrollSource) -> Result<Resolved> {
    match source {
        EnrollSource::Bundle(b) => {
            let b = EnrollmentBundle::decode(b).map_err(|e| anyhow!("{e}"))?;
            Ok(Resolved { url: b.url.clone(), fingerprint: b.ca_fingerprint.clone(), token: Zeroizing::new(b.token.clone()) })
        }
        EnrollSource::Manual { server, token, ca_fingerprint, ca_file } => {
            let fingerprint = match (ca_fingerprint, ca_file) {
                (Some(fp), None) => ilios_pki::normalize_fingerprint(fp).map_err(|e| anyhow!("--ca-fingerprint: {e}"))?,
                (None, Some(file)) => {
                    let pem = std::fs::read_to_string(file).with_context(|| format!("cannot read {}", file.display()))?;
                    let certs = ilios_pki::tls::certs_from_pem(&pem).map_err(|e| anyhow!("{}: {e}", file.display()))?;
                    if certs.len() != 1 {
                        bail!("{} must contain exactly one CA certificate (found {})", file.display(), certs.len());
                    }
                    let info = ilios_pki::cert_info_from_der(certs[0].as_ref()).map_err(|e| anyhow!("{e}"))?;
                    if !info.is_ca {
                        bail!("{} is not a CA certificate", file.display());
                    }
                    info.fingerprint
                }
                (Some(_), Some(_)) => bail!("use either --ca-fingerprint or --ca-file, not both"),
                (None, None) => bail!("--ca-fingerprint or --ca-file is required with --server/--token"),
            };
            // Validate everything the same way a bundle is validated.
            let b = EnrollmentBundle::new(server.clone(), &fingerprint, token.clone()).map_err(|e| anyhow!("{e}"))?;
            Ok(Resolved { url: b.url.clone(), fingerprint: b.ca_fingerprint.clone(), token: Zeroizing::new(b.token.clone()) })
        }
    }
}

/// Pick the certificates of `chain_pem` whose fingerprint is `fp`.
fn pinned_ca_from_chain(chain_pem: &str, fp: &str) -> Result<String> {
    let certs = ilios_pki::tls::certs_from_pem(chain_pem).map_err(|e| anyhow!("CA chain from server: {e}"))?;
    for c in certs {
        if ilios_pki::fingerprint_der(c.as_ref()) == fp {
            let info = ilios_pki::cert_info_from_der(c.as_ref()).map_err(|e| anyhow!("{e}"))?;
            if !info.is_ca {
                bail!("the pinned certificate returned by the server is not a CA");
            }
            return Ok(der_to_pem(c.as_ref()));
        }
    }
    bail!("the CA chain returned by the server does not contain the pinned CA {fp}; refusing the identity")
}

fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// Validate an issued agent certificate against our key, the expected id and
/// the pinned CA. Returns (not_before, not_after).
pub fn check_issued(
    cert_pem: &str,
    key_pem: &str,
    expected_id: Uuid,
    ca_pem: &str,
) -> Result<(chrono::DateTime<Utc>, chrono::DateTime<Utc>)> {
    let info = ilios_pki::cert_info_from_pem(cert_pem).map_err(|e| anyhow!("issued certificate: {e}"))?;
    if info.agent_id != Some(expected_id) {
        bail!("the issued certificate is for agent {:?}, expected {expected_id}", info.agent_id);
    }
    if !ilios_pki::cert_matches_key(cert_pem, key_pem).map_err(|e| anyhow!("{e}"))? {
        bail!("the issued certificate does not belong to the key generated by this agent");
    }
    // The certificate must chain to the pinned CA: building an mTLS client
    // config validates the material; full chain validation happens at the
    // first AgentLink handshake (the server verifies the client cert).
    ilios_pki::tls::client_config_mtls(ca_pem, cert_pem, key_pem).map_err(|e| anyhow!("issued identity unusable: {e}"))?;
    Ok((info.not_before, info.not_after))
}

const RETIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// With the identity about to be replaced, tell its server that `successor`
/// takes over (`AgentLink.Retire` over mutual TLS). `Ok(None)` when the old
/// identity belongs to a different server than the new one.
async fn retire_previous(state: &std::path::Path, new_url: &str, new_ca_fingerprint: &str, successor: Uuid) -> Result<Option<Uuid>> {
    let (old, m) = Identity::load_material(state)?;
    if old.ca_fingerprint != new_ca_fingerprint {
        return Ok(None);
    }
    let tls =
        ilios_pki::tls::client_config_mtls(&m.ca_pem, &m.cert_pem, &m.key_pem).map_err(|e| anyhow!("previous identity unusable: {e}"))?;
    // Same CA, so the same server: reach it the way the new enrollment just did.
    let channel = conn::connect(new_url, tls, &ChannelOptions::default()).await?;
    AgentLinkClient::new(channel)
        .retire(RetireRequest { replaced_by: successor.to_string() })
        .await
        .map_err(|s| anyhow!("the server refused: {}", explain_status(&s)))?;
    Ok(Some(old.agent_id))
}

/// Run enrollment. Returns the stored identity.
pub async fn enroll(params: &EnrollParams) -> Result<Identity> {
    let state = &params.state_dir;
    if Identity::exists(state) && !params.force {
        let cur = Identity::load(state)?;
        bail!(
            "this agent is already enrolled as {} with {} (system {}); use --force to replace the identity",
            cur.agent_id,
            cur.server_url,
            cur.system_id
        );
    }
    let r = resolve(&params.source)?;
    let host = crate::platform::host_info();
    let name = params.name.clone().unwrap_or_else(|| host.hostname.clone());
    tracing::info!(server = %r.url, ca_fingerprint = %r.fingerprint, name = %name, "enrolling");

    let (key_pem, csr_pem) = ilios_pki::generate_key_and_csr(&name).map_err(|e| anyhow!("cannot generate key: {e}"))?;
    let tls = ilios_pki::tls::client_config_pinned(&r.fingerprint).map_err(|e| anyhow!("{e}"))?;
    let channel = conn::connect(&r.url, tls, &ChannelOptions::default()).await?;
    let mut client = EnrollmentClient::new(channel)
        .max_decoding_message_size(ilios_proto::MAX_MESSAGE_BYTES)
        .max_encoding_message_size(ilios_proto::MAX_MESSAGE_BYTES);
    let req = EnrollRequest {
        token: r.token.to_string(),
        csr_pem,
        host_info_json: serde_json::to_vec(&host)?,
        agent_version: crate::VERSION.to_string(),
        agent_name: name.clone(),
    };
    let resp = client.enroll(req).await.map_err(|s| {
        let hint = match s.code() {
            tonic::Code::Unauthenticated | tonic::Code::PermissionDenied | tonic::Code::NotFound => {
                " — the enrollment token is unknown, expired or already used; create a new one in the ILIOS console"
            }
            tonic::Code::ResourceExhausted => " — too many enrollment attempts; wait a minute and retry",
            _ => "",
        };
        anyhow!("enrollment refused by the server: {}{hint}", explain_status(&s))
    })?;
    let resp = resp.into_inner();
    let agent_id = Uuid::parse_str(&resp.agent_id).context("server returned an invalid agent id")?;
    let system_id = Uuid::parse_str(&resp.system_id).context("server returned an invalid system id")?;
    let ca_pem = pinned_ca_from_chain(&resp.ca_chain_pem, &r.fingerprint)?;
    let (not_before, not_after) = check_issued(&resp.certificate_pem, &key_pem, agent_id, &ca_pem)?;
    ilios_pki::signing::key_id(&resp.update_public_key).map_err(|e| anyhow!("server returned an invalid update public key: {e}"))?;
    if not_after <= Utc::now() {
        bail!("the issued certificate is already expired (not_after {not_after}) — check this machine's clock");
    }

    if params.force && Identity::exists(state) {
        // Give the old identity up on the server first, so this computer does not stay behind
        // there as a second agent. Best effort: the new identity is valid either way.
        match tokio::time::timeout(RETIRE_TIMEOUT, retire_previous(state, &r.url, &r.fingerprint, agent_id)).await {
            Ok(Ok(Some(old))) => {
                tracing::info!(retired = %old, replaced_by = %agent_id, "the previous agent identity was retired on the server")
            }
            Ok(Ok(None)) => tracing::info!("the previous identity belongs to another server; it was not retired"),
            Ok(Err(e)) => {
                tracing::warn!(error = %format!("{e:#}"), "the previous agent identity could not be retired; revoke it in the console if it is still listed")
            }
            Err(_) => tracing::warn!("retiring the previous agent identity timed out; revoke it in the console if it is still listed"),
        }
        Identity::remove(state)?;
    }
    let ident = Identity {
        agent_id,
        system_id,
        server_url: r.url.clone(),
        update_public_key: resp.update_public_key.clone(),
        ca_fingerprint: r.fingerprint.clone(),
        enrolled_at: Utc::now(),
        cert_not_before: not_before,
        cert_not_after: not_after,
        agent_name: Some(name),
    };
    if let Some(d) = &params.helper_dir {
        crate::trust::pin_key(d, &ident.update_public_key)?;
    }
    Identity::store(state, &ident, &Material { key_pem, cert_pem: resp.certificate_pem, ca_pem })?;
    tracing::info!(agent_id = %agent_id, system_id = %system_id, not_after = %not_after, "enrolled");
    Ok(ident)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_inputs() {
        let ca = ilios_pki::CertificateAuthority::generate("CA", 30).unwrap();
        let b = EnrollmentBundle::new("https://h:8444", &ca.fingerprint(), "tok").unwrap().encode();
        let r = resolve(&EnrollSource::Bundle(b)).unwrap();
        assert_eq!((r.url.as_str(), r.fingerprint.as_str(), r.token.as_str()), ("https://h:8444", ca.fingerprint().as_str(), "tok"));
        assert!(resolve(&EnrollSource::Bundle("garbage".into())).is_err());

        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("ca.pem");
        std::fs::write(&f, ca.cert_pem()).unwrap();
        let r = resolve(&EnrollSource::Manual { server: "https://h:1".into(), token: "t".into(), ca_fingerprint: None, ca_file: Some(f) })
            .unwrap();
        assert_eq!(r.fingerprint, ca.fingerprint());
        assert!(
            resolve(&EnrollSource::Manual { server: "https://h:1".into(), token: "t".into(), ca_fingerprint: None, ca_file: None })
                .is_err()
        );
        assert!(
            resolve(&EnrollSource::Manual {
                server: "http://h:1".into(),
                token: "t".into(),
                ca_fingerprint: Some(ca.fingerprint()),
                ca_file: None
            })
            .is_err()
        );

        // chain check
        assert!(pinned_ca_from_chain(ca.cert_pem(), &ca.fingerprint()).is_ok());
        let other = ilios_pki::CertificateAuthority::generate("other", 30).unwrap();
        assert!(pinned_ca_from_chain(other.cert_pem(), &ca.fingerprint()).is_err());
    }

    fn utf16(s: &str, le: bool) -> Vec<u8> {
        let mut v = if le { vec![0xFF, 0xFE] } else { vec![0xFE, 0xFF] };
        for u in s.encode_utf16() {
            v.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        v
    }

    #[test]
    fn bundle_text_is_trimmed_and_decoded() {
        let b = "ILIOS1.eyJ1IjoiaHR0cHM6Ly9oOjEifQ";
        for raw in [
            b.as_bytes().to_vec(),
            format!("{b}\n").into_bytes(),
            format!("{b}\r\n").into_bytes(),
            format!("  \t{b} \r\n\r\n").into_bytes(),
            format!("\u{feff}{b}\r\n").into_bytes(), // UTF-8 BOM (Notepad, Out-File -Encoding utf8BOM)
            utf16(&format!("{b}\r\n"), true),        // UTF-16LE with BOM (Windows PowerShell 5 `>`)
            utf16(&format!("{b}\n"), false),
        ] {
            assert_eq!(normalize_bundle_text(&raw, "t").unwrap(), b, "{raw:?}");
        }
        for (raw, msg) in [
            (b"".to_vec(), "empty"),
            (b" \r\n\r\n".to_vec(), "empty"),
            (b"\xEF\xBB\xBF\r\n".to_vec(), "empty"),
            (format!("{b}\n{b}\n").into_bytes(), "exactly one"),
            (b"ILIOS1.a b".to_vec(), "exactly one"),
            (b"\xFF\xFEI".to_vec(), "truncated UTF-16"),
            (b"\xC3\x28".to_vec(), "not UTF-8"),
        ] {
            let e = normalize_bundle_text(&raw, "src").unwrap_err().to_string();
            assert!(e.starts_with("src: ") && e.contains(msg), "{raw:?}: {e}");
        }
        // The secret is never echoed in errors.
        let e = normalize_bundle_text(b"ILIOS1.secret-part other", "f").unwrap_err().to_string();
        assert!(!e.contains("secret-part"), "{e}");
    }

    #[test]
    fn bundle_from_file_and_stdin() {
        let b = "ILIOS1.eyJ1IjoiaHR0cHM6Ly9oOjEifQ";
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("bundle.txt");
        std::fs::write(&f, format!("\u{feff}{b}\r\n")).unwrap();
        assert_eq!(read_bundle_file(&f).unwrap(), b);
        std::fs::write(&f, utf16(&format!("{b}\r\n"), true)).unwrap();
        assert_eq!(read_bundle_file(&f).unwrap(), b);
        // installer answers: the bundle is found among other lines, and the file never survives
        let ini = dir.path().join("enroll.ini");
        std::fs::write(&ini, format!("[enroll]\r\nother=1\r\nBundle = {b}\r\n")).unwrap();
        assert_eq!(read_installer_answers(&ini).unwrap(), b);
        assert!(!ini.exists());
        std::fs::write(&ini, "[enroll]\r\nbundle=two words\r\n").unwrap();
        let e = read_installer_answers(&ini).unwrap_err().to_string();
        assert!(e.contains("exactly one") && !e.contains("two words"), "{e}");
        assert!(!ini.exists());
        for empty in ["[enroll]\r\n", "[enroll]\r\nbundle=\r\n"] {
            std::fs::write(&ini, empty).unwrap();
            assert!(read_installer_answers(&ini).unwrap_err().to_string().contains("no enrollment bundle was entered"));
        }
        assert!(read_installer_answers(&ini).unwrap_err().to_string().contains("no enrollment bundle was entered"), "missing file");
        let missing = read_bundle_file(&dir.path().join("nope.txt")).unwrap_err();
        assert!(format!("{missing:#}").contains("cannot read the bundle file"), "{missing:#}");
        std::fs::write(&f, vec![b'A'; MAX_BUNDLE_FILE_BYTES as usize + 1]).unwrap();
        assert!(read_bundle_file(&f).unwrap_err().to_string().contains("larger than"));

        // stdin: only the first line counts.
        assert_eq!(read_bundle_line(std::io::Cursor::new(format!("{b}\r\nnext line\n"))).unwrap(), b);
        assert_eq!(read_bundle_line(std::io::Cursor::new(b.to_string())).unwrap(), b);
        let mut le = utf16(&format!("{b}\r\n"), true);
        le.extend(utf16("x", true).into_iter().skip(2));
        assert_eq!(read_bundle_line(std::io::Cursor::new(le)).unwrap(), b);
        assert!(read_bundle_line(std::io::Cursor::new("")).unwrap_err().to_string().contains("empty"));
        // The decoded bundle text resolves like a --bundle argument.
        let ca = ilios_pki::CertificateAuthority::generate("CA", 30).unwrap();
        let real = EnrollmentBundle::new("https://h:8444", &ca.fingerprint(), "tok").unwrap().encode();
        std::fs::write(&f, format!("\u{feff}{real}\r\n")).unwrap();
        let r = resolve(&EnrollSource::Bundle(read_bundle_file(&f).unwrap())).unwrap();
        assert_eq!(r.url, "https://h:8444");
    }
}
