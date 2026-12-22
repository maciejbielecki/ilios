//! WebAuthn Level 3, the relying party's side: what a browser returns from
//! `navigator.credentials.create()` and `.get()` is checked here. No database
//! and no HTTP; see [`super::passkeys`] and `api/passkeys.rs` for those.
//!
//! Attestation is not evaluated (`attestation: "none"`): ILIOS does not care
//! which make an authenticator is, and the statement is neither trusted nor stored.

pub mod cbor;
pub mod challenge;
pub mod cose;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::crypto::{constant_time_eq, sha256};
use cbor::Value;
use cose::PublicKey;

/// Longest credential id the specification allows.
const MAX_CREDENTIAL_ID: usize = 1023;
/// Longest field accepted from the browser (after base64).
const MAX_FIELD: usize = 16 * 1024;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKED_UP: u8 = 0x10;
const FLAG_ATTESTED: u8 = 0x40;
const FLAG_EXTENSIONS: u8 = 0x80;

/// The web address passkeys are bound to, derived from the public URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// Host name (`rp.id`).
    pub id: String,
    /// `https://host[:port]` as browsers report it.
    pub origin: String,
}

impl RelyingParty {
    /// From the public address of the web UI; the error is a sentence for the administrator.
    pub fn from_public_url(url: &str) -> Result<RelyingParty, String> {
        if url.trim().is_empty() {
            return Err("the public address of the web interface is not set".into());
        }
        let u = ilios_notify::http::parse_service_url("address", url).map_err(|e| e.to_string())?;
        let host = u.host_str().unwrap_or_default();
        if host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("passkeys need a host name, and {host} is an IP address"));
        }
        let local = host == "localhost" || host.ends_with(".localhost");
        if u.scheme() != "https" && !local {
            return Err("passkeys need an address that starts with https://".into());
        }
        Ok(RelyingParty { id: host.to_string(), origin: u.origin().ascii_serialization() })
    }
}

/// base64url without padding, as in the JSON form of WebAuthn.
#[derive(Clone, PartialEq, Eq)]
pub struct Base64Url(pub Vec<u8>);

impl std::fmt::Debug for Base64Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Base64Url({} bytes)", self.0.len())
    }
}

impl<'de> Deserialize<'de> for Base64Url {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let s = String::deserialize(d)?;
        if s.len() > MAX_FIELD {
            return Err(D::Error::custom("too long"));
        }
        URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map(Base64Url).map_err(|_| D::Error::custom("not base64url"))
    }
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `PublicKeyCredential.toJSON()` after `create()`. Browsers add members
/// (extension results, the attachment), so unknown ones are ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct RegistrationCredential {
    #[serde(rename = "rawId")]
    pub raw_id: Base64Url,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: AttestationResponse,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data: Base64Url,
    pub attestation_object: Base64Url,
    #[serde(default)]
    pub transports: Vec<String>,
}

/// `PublicKeyCredential.toJSON()` after `get()`.
#[derive(Debug, Clone, Deserialize)]
pub struct AssertionCredential {
    #[serde(rename = "rawId")]
    pub raw_id: Base64Url,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: AssertionResponse,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data: Base64Url,
    pub authenticator_data: Base64Url,
    pub signature: Base64Url,
    #[serde(default)]
    pub user_handle: Option<Base64Url>,
}

/// A credential that passed [`verify_registration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub credential_id: Vec<u8>,
    /// COSE_Key bytes, to be parsed again with [`parse_key`].
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

/// What a valid assertion says about the ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asserted {
    /// PIN, fingerprint or face were checked by the authenticator.
    pub user_verified: bool,
    pub sign_count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: Base64Url,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    #[serde(default)]
    top_origin: Option<String>,
}

/// Check `clientDataJSON`; returns the challenge it answers. The caller must
/// check that challenge ([`challenge::Challenges`]).
fn client_data(raw: &[u8], kind: &str, rp: &RelyingParty) -> Result<Vec<u8>, &'static str> {
    let c: ClientData = serde_json::from_slice(raw).map_err(|_| "the client data cannot be read")?;
    if c.kind != kind {
        return Err("the answer belongs to another operation");
    }
    if c.origin != rp.origin {
        return Err("the web interface was opened under another address than the configured one");
    }
    if c.cross_origin || c.top_origin.is_some() {
        return Err("the answer comes from an embedded page");
    }
    Ok(c.challenge.0)
}

struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    credential: Option<(&'a [u8], &'a [u8], PublicKey)>,
}

fn auth_data<'a>(raw: &'a [u8], rp: &RelyingParty) -> Result<AuthData<'a>, &'static str> {
    const SHORT: &str = "the authenticator data is too short";
    let (rp_hash, rest) = raw.split_at_checked(32).ok_or(SHORT)?;
    let (head, mut rest) = rest.split_at_checked(5).ok_or(SHORT)?;
    if !constant_time_eq(rp_hash, &sha256(rp.id.as_bytes())) {
        return Err("the passkey belongs to another web address");
    }
    let flags = head[0];
    if flags & FLAG_USER_PRESENT == 0 {
        return Err("the authenticator was not touched");
    }
    if flags & FLAG_BACKED_UP != 0 && flags & FLAG_BACKUP_ELIGIBLE == 0 {
        return Err("contradictory flags in the authenticator data");
    }
    let mut credential = None;
    if flags & FLAG_ATTESTED != 0 {
        // 16 bytes say which make the authenticator is; not of interest
        let (lead, r) = rest.split_at_checked(18).ok_or(SHORT)?;
        let len = usize::from(u16::from_be_bytes([lead[16], lead[17]]));
        if len == 0 || len > MAX_CREDENTIAL_ID {
            return Err("unsupported length of the credential id");
        }
        let (id, r) = r.split_at_checked(len).ok_or(SHORT)?;
        let (key, after) = cbor::decode_first(r)?;
        credential = Some((id, &r[..r.len() - after.len()], PublicKey::from_cose(&key)?));
        rest = after;
    }
    if flags & FLAG_EXTENSIONS != 0 {
        let (ext, after) = cbor::decode_first(rest)?;
        if !ext.is_map() {
            return Err("malformed extensions in the authenticator data");
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err("data after the authenticator data");
    }
    Ok(AuthData { flags, sign_count: u32::from_be_bytes([head[1], head[2], head[3], head[4]]), credential })
}

/// Parse a stored [`Registered::public_key`].
pub fn parse_key(cose: &[u8]) -> Result<PublicKey, &'static str> {
    PublicKey::from_cose(&cbor::decode(cose)?)
}

/// Check the answer to `create()`. `fresh` tells whether a challenge is one
/// this server issued for this registration.
pub fn verify_registration(
    c: &RegistrationCredential,
    rp: &RelyingParty,
    fresh: impl FnOnce(&[u8]) -> bool,
) -> Result<(Registered, Vec<u8>), &'static str> {
    if c.kind != "public-key" {
        return Err("not a passkey");
    }
    let challenge = client_data(&c.response.client_data.0, "webauthn.create", rp)?;
    if !fresh(&challenge) {
        return Err(EXPIRED);
    }
    let att = cbor::decode(&c.response.attestation_object.0)?;
    let (Some(fmt), Some(stmt), Some(raw)) =
        (att.field("fmt").and_then(Value::as_text), att.field("attStmt"), att.field("authData").and_then(Value::as_bytes))
    else {
        return Err("the attestation object is incomplete");
    };
    if !stmt.is_map() || (fmt == "none" && *stmt != Value::Map(Vec::new())) {
        return Err("malformed attestation statement");
    }
    let data = auth_data(raw, rp)?;
    let (id, key, _) = data.credential.ok_or("the answer contains no new passkey")?;
    if id != c.raw_id.0 {
        return Err("contradictory credential ids");
    }
    Ok((Registered { credential_id: id.to_vec(), public_key: key.to_vec(), sign_count: data.sign_count }, challenge))
}

/// Message for a challenge that is unknown, used or too old.
pub const EXPIRED: &str = "the request expired or was used before; try again";

/// Check the answer to `get()` against the stored public key.
pub fn verify_assertion(
    c: &AssertionCredential,
    rp: &RelyingParty,
    public_key: &[u8],
    fresh: impl FnOnce(&[u8]) -> bool,
) -> Result<(Asserted, Vec<u8>), &'static str> {
    if c.kind != "public-key" {
        return Err("not a passkey");
    }
    let challenge = client_data(&c.response.client_data.0, "webauthn.get", rp)?;
    if !fresh(&challenge) {
        return Err(EXPIRED);
    }
    let raw = &c.response.authenticator_data.0;
    let data = auth_data(raw, rp)?;
    let signed = [raw.as_slice(), &sha256(&c.response.client_data.0)].concat();
    if !parse_key(public_key)?.verify(&signed, &c.response.signature.0) {
        return Err("the signature is wrong");
    }
    Ok((Asserted { user_verified: data.flags & FLAG_USER_VERIFIED != 0, sign_count: data.sign_count }, challenge))
}

#[cfg(test)]
mod tests;
