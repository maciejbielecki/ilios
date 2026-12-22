//! ID tokens: signature (RS256, ES256) with the provider's published keys and
//! the checks of OpenID Connect Core 3.1.3.7.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::auth::webauthn::cose::PublicKey;
use crate::crypto::constant_time_eq;

/// Difference between the clocks of ILIOS and the provider that is tolerated.
pub const CLOCK_SKEW_SECS: i64 = 120;
/// Longest ID token accepted; long lists of groups need some room.
const MAX_TOKEN: usize = 64 * 1024;
const MAX_KEYS: usize = 100;

/// A signing key of the provider.
#[derive(Debug, Clone)]
pub struct Key {
    kid: Option<String>,
    key: PublicKey,
}

/// Keys of a JWKS document usable for signatures; others are left out.
pub fn parse_keys(jwks: &Value) -> Option<Vec<Key>> {
    let text = |k: &Value, f: &str| k.get(f).and_then(Value::as_str).map(str::to_string);
    let bytes = |k: &Value, f: &str| URL_SAFE_NO_PAD.decode(k.get(f)?.as_str()?.trim_end_matches('=')).ok();
    let one = |k: &Value| -> Option<Key> {
        if text(k, "use").is_some_and(|u| u != "sig") {
            return None;
        }
        let alg = text(k, "alg");
        let key = match text(k, "kty")?.as_str() {
            "RSA" if alg.as_deref().is_none_or(|a| a == "RS256") => {
                let n: Vec<u8> = bytes(k, "n")?.into_iter().skip_while(|b| *b == 0).collect();
                let e = bytes(k, "e")?;
                if !(256..=1024).contains(&n.len()) {
                    return None;
                }
                PublicKey::Rs256 { n, e }
            }
            "EC" if text(k, "crv")? == "P-256" && alg.as_deref().is_none_or(|a| a == "ES256") => {
                PublicKey::Es256([&[4u8][..], &bytes(k, "x")?, &bytes(k, "y")?].concat().try_into().ok()?)
            }
            _ => return None,
        };
        Some(Key { kid: text(k, "kid"), key })
    };
    Some(jwks.get("keys")?.as_array()?.iter().take(MAX_KEYS).filter_map(one).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// Signed with a key that is not (yet) known: the keys may have changed.
    UnknownKey,
    Invalid(&'static str),
}

/// What the token must say.
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    /// Unix time.
    pub now: i64,
}

/// Claims of a verified token.
#[derive(Debug, Clone)]
pub struct Claims {
    pub subject: String,
    /// When the person proved who they are to the provider (unix time).
    pub auth_time: Option<i64>,
    pub all: Map<String, Value>,
}

impl Claims {
    pub fn text(&self, name: &str) -> Option<&str> {
        self.all.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
    }

    /// A claim holding one or several strings. `a.b` also means member `b` of `a`.
    pub fn strings(&self, name: &str) -> Vec<&str> {
        let nested = || name.split_once('.').and_then(|(a, b)| self.all.get(a)?.get(b));
        match self.all.get(name).or_else(nested) {
            Some(Value::String(s)) => vec![s],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    crit: Option<Value>,
}

/// Check signature and claims.
pub fn verify(token: &str, keys: &[Key], want: &Expected<'_>) -> Result<Claims, TokenError> {
    use TokenError::Invalid;
    const MALFORMED: TokenError = Invalid("malformed ID token");
    if token.len() > MAX_TOKEN {
        return Err(Invalid("the ID token is too long"));
    }
    let (signed, signature) = token.rsplit_once('.').ok_or(MALFORMED)?;
    let (header, payload) = signed.split_once('.').ok_or(MALFORMED)?;
    let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).map_err(|_| MALFORMED);
    let header: Header = serde_json::from_slice(&decode(header)?).map_err(|_| MALFORMED)?;
    if header.crit.is_some() {
        return Err(Invalid("the ID token uses an unknown extension"));
    }
    let signature = decode(signature)?;
    let rsa = match header.alg.as_str() {
        "RS256" => true,
        "ES256" => false,
        _ => return Err(Invalid("the ID token is not signed with RS256 or ES256")),
    };
    let mut candidates = keys
        .iter()
        .filter(|k| matches!(k.key, PublicKey::Rs256 { .. }) == rsa && (header.kid.is_none() || k.kid.is_none() || k.kid == header.kid))
        .peekable();
    if candidates.peek().is_none() {
        return Err(TokenError::UnknownKey);
    }
    let good = candidates.any(|k| match &k.key {
        // JWS has the two halves of an ECDSA signature side by side, not in ASN.1
        PublicKey::Es256(p) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, p).verify(signed.as_bytes(), &signature).is_ok(),
        other => other.verify(signed.as_bytes(), &signature),
    });
    if !good {
        // without a key id a changed key looks like a wrong signature
        return Err(if header.kid.is_none() { TokenError::UnknownKey } else { Invalid("the signature of the ID token is wrong") });
    }

    let all: Map<String, Value> = serde_json::from_slice(&decode(payload)?).map_err(|_| MALFORMED)?;
    let text = |n: &str| all.get(n).and_then(Value::as_str);
    // providers may send whole seconds as 1.7e9
    let time = |n: &str| all.get(n).and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    if text("iss") != Some(want.issuer) {
        return Err(Invalid("the ID token comes from another issuer"));
    }
    let audience: Vec<&str> = match all.get("aud") {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audience.contains(&want.client_id) {
        return Err(Invalid("the ID token is meant for another application"));
    }
    let azp = all.get("azp").and_then(Value::as_str);
    if azp.is_some_and(|a| a != want.client_id) || (audience.len() > 1 && azp.is_none()) {
        return Err(Invalid("the ID token was issued to another application"));
    }
    let expires = time("exp").ok_or(Invalid("the ID token has no expiry"))?;
    if want.now.saturating_sub(CLOCK_SKEW_SECS) >= expires {
        return Err(Invalid("the ID token has expired; check the clocks of both servers"));
    }
    let latest = want.now.saturating_add(CLOCK_SKEW_SECS);
    if time("iat").is_none_or(|t| t > latest) || time("nbf").is_some_and(|t| t > latest) {
        return Err(Invalid("the ID token is from the future; check the clocks of both servers"));
    }
    if !text("nonce").is_some_and(|n| constant_time_eq(n.as_bytes(), want.nonce.as_bytes())) {
        return Err(Invalid("the ID token belongs to another login"));
    }
    let subject = text("sub").filter(|s| !s.is_empty() && s.len() <= 255).ok_or(Invalid("the ID token names nobody"))?.to_string();
    let auth_time = time("auth_time");
    Ok(Claims { subject, auth_time, all })
}
