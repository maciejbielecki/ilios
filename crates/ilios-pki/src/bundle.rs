//! Enrollment bundle: `ILIOS1.` + base64url-no-pad(JSON {"u","f","t"}).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::util::normalize_fingerprint;
use crate::{Error, Result};

/// Prefix (format version 1) of every enrollment bundle string.
pub const BUNDLE_PREFIX: &str = "ILIOS1.";

const MAX_BUNDLE_LEN: usize = 8 * 1024;
const MAX_URL_LEN: usize = 2048;
const MAX_TOKEN_LEN: usize = 512;

/// Everything an agent needs to enroll, as one copy-pasteable string.
///
/// `Debug` redacts the token.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrollmentBundle {
    /// gRPC URL of the server, `https://host[:port][/...]`.
    pub url: String,
    /// SHA-256 fingerprint of the agent CA certificate (64 lowercase hex after
    /// [`EnrollmentBundle::new`] / [`EnrollmentBundle::decode`]).
    pub ca_fingerprint: String,
    /// The one-time enrollment token secret.
    pub token: String,
}

impl fmt::Debug for EnrollmentBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentBundle")
            .field("url", &self.url)
            .field("ca_fingerprint", &self.ca_fingerprint)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    u: String,
    f: String,
    t: String,
}

impl EnrollmentBundle {
    /// Builds a validated bundle (fingerprint normalized).
    pub fn new(url: impl Into<String>, ca_fingerprint: &str, token: impl Into<String>) -> Result<Self> {
        let b = Self {
            url: url.into(),
            ca_fingerprint: normalize_fingerprint(ca_fingerprint).map_err(|e| Error::Bundle(format!("CA fingerprint: {e}")))?,
            token: token.into(),
        };
        b.validate()?;
        Ok(b)
    }

    /// Checks all fields: URL `https://` with a host and no whitespace,
    /// fingerprint of 64 hex digits, token 1..=512 printable ASCII characters.
    pub fn validate(&self) -> Result<()> {
        validate_url(&self.url)?;
        normalize_fingerprint(&self.ca_fingerprint).map_err(|e| Error::Bundle(format!("CA fingerprint: {e}")))?;
        if self.token.is_empty() || self.token.len() > MAX_TOKEN_LEN {
            return Err(Error::Bundle(format!("token must be 1..={MAX_TOKEN_LEN} characters")));
        }
        if !self.token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(Error::Bundle("token contains whitespace or non-ASCII characters".into()));
        }
        Ok(())
    }

    /// Encodes as `ILIOS1.<base64url(JSON)>`. Fields are written as they are;
    /// use [`EnrollmentBundle::new`] to validate first.
    pub fn encode(&self) -> String {
        let json = serde_json::json!({ "u": self.url, "f": self.ca_fingerprint, "t": self.token });
        format!("{BUNDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json.to_string()))
    }

    /// Decodes and strictly validates a bundle string (surrounding whitespace
    /// is ignored). Errors explain what is wrong without echoing the token.
    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.len() > MAX_BUNDLE_LEN {
            return Err(Error::Bundle(format!("longer than {MAX_BUNDLE_LEN} characters")));
        }
        let Some(payload) = s.strip_prefix(BUNDLE_PREFIX) else {
            if s.starts_with("ILIOS") && s.contains('.') {
                return Err(Error::Bundle(format!("unsupported bundle version; this agent understands {BUNDLE_PREFIX:?}")));
            }
            return Err(Error::Bundle(format!("must start with {BUNDLE_PREFIX:?} (copy the whole string from the ILIOS console)")));
        };
        if payload.is_empty() {
            return Err(Error::Bundle("payload is empty".into()));
        }
        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| Error::Bundle("payload is not base64url without padding (was the string truncated or altered?)".into()))?;
        let wire: Wire = serde_json::from_slice(&json).map_err(|e| {
            Error::Bundle(format!(
                "payload is not the expected JSON object {{\"u\",\"f\",\"t\"}} (line {}, column {})",
                e.line(),
                e.column()
            ))
        })?;
        Self::new(wire.u, &wire.f, wire.t)
    }
}

fn validate_url(url: &str) -> Result<()> {
    if url.len() > MAX_URL_LEN {
        return Err(Error::Bundle(format!("URL longer than {MAX_URL_LEN} characters")));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(Error::Bundle(format!("URL {url:?} must start with https://")));
    };
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::Bundle("URL contains whitespace or control characters".into()));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(Error::Bundle("URL must not contain credentials".into()));
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        let Some((h, after)) = v6.split_once(']') else {
            return Err(Error::Bundle("URL has an unterminated IPv6 address".into()));
        };
        if !after.is_empty() && !after.starts_with(':') {
            return Err(Error::Bundle("URL has garbage after the IPv6 address".into()));
        }
        validate_port(after.strip_prefix(':'))?;
        h
    } else {
        let (h, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        validate_port(port)?;
        h
    };
    if host.is_empty() {
        return Err(Error::Bundle("URL has no host".into()));
    }
    Ok(())
}

fn validate_port(port: Option<&str>) -> Result<()> {
    match port {
        None => Ok(()),
        Some(p) if p.parse::<u16>().is_ok_and(|n| n > 0) => Ok(()),
        Some(_) => Err(Error::Bundle("URL has an invalid port".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp() -> String {
        "0123456789abcdef".repeat(4)
    }

    #[test]
    fn round_trip() {
        let b = EnrollmentBundle::new("https://ilios.example.org:7443", &fp().to_uppercase(), "tok_EN-123").unwrap();
        assert_eq!(b.ca_fingerprint, fp());
        let s = b.encode();
        assert!(s.starts_with("ILIOS1."));
        assert!(!s.contains('=') && !s.contains('+') && !s.contains('/'));
        assert_eq!(EnrollmentBundle::decode(&s).unwrap(), b);
        assert_eq!(EnrollmentBundle::decode(&format!("  {s}\n")).unwrap(), b);
        for url in ["https://10.0.0.5:7443", "https://[::1]:7443", "https://h", "https://h/grpc"] {
            let b = EnrollmentBundle::new(url, &fp(), crate::random_token(32)).unwrap();
            assert_eq!(EnrollmentBundle::decode(&b.encode()).unwrap(), b);
        }
    }

    #[test]
    fn debug_redacts_token() {
        let b = EnrollmentBundle::new("https://h", &fp(), "supersecret").unwrap();
        assert!(!format!("{b:?}").contains("supersecret"));
    }

    fn enc(json: &str) -> String {
        format!("ILIOS1.{}", URL_SAFE_NO_PAD.encode(json))
    }

    #[test]
    fn malformed_bundles() {
        let f = fp();
        let cases: Vec<(String, &str)> = vec![
            (String::new(), "start with"),
            ("hello".into(), "start with"),
            ("ILIOS2.abc".into(), "unsupported bundle version"),
            ("ILIOS1.".into(), "empty"),
            ("ILIOS1.###".into(), "base64url"),
            (format!("ILIOS1.{}=", URL_SAFE_NO_PAD.encode("{}")), "base64url"),
            (enc("not json"), "JSON"),
            (enc("[]"), "JSON"),
            (enc(r#"{"u":"https://h","f":"x"}"#), "JSON"),
            (enc(&format!(r#"{{"u":"https://h","f":"{f}","t":"x","extra":1}}"#)), "JSON"),
            (enc(&format!(r#"{{"u":"http://h","f":"{f}","t":"x"}}"#)), "https://"),
            (enc(&format!(r#"{{"u":"https://","f":"{f}","t":"x"}}"#)), "no host"),
            (enc(&format!(r#"{{"u":"https://h:99999","f":"{f}","t":"x"}}"#)), "port"),
            (enc(&format!(r#"{{"u":"https://u:p@h","f":"{f}","t":"x"}}"#)), "credentials"),
            (enc(&format!(r#"{{"u":"https://h x","f":"{f}","t":"x"}}"#)), "whitespace"),
            (enc(&format!(r#"{{"u":"https://[::1","f":"{f}","t":"x"}}"#)), "IPv6"),
            (enc(r#"{"u":"https://h","f":"abcd","t":"x"}"#), "fingerprint"),
            (enc(&format!(r#"{{"u":"https://h","f":"{f}","t":""}}"#)), "token"),
            (enc(&format!(r#"{{"u":"https://h","f":"{f}","t":"a b"}}"#)), "token"),
            (enc(&format!(r#"{{"u":"https://h","f":"{f}","t":"{}"}}"#, "a".repeat(600))), "token"),
            (format!("ILIOS1.{}", "A".repeat(MAX_BUNDLE_LEN)), "longer"),
        ];
        for (input, needle) in cases {
            let err = EnrollmentBundle::decode(&input).unwrap_err().to_string();
            assert!(err.contains(needle), "{input:?}: {err}");
        }
        // Truncations of a valid bundle never decode to something else silently.
        let good = EnrollmentBundle::new("https://h", &f, "tok").unwrap().encode();
        for i in 0..good.len() {
            assert!(EnrollmentBundle::decode(&good[..i]).is_err(), "{i}");
        }
    }
}
