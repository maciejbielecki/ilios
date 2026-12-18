//! TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s step) and one-time recovery codes.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use zeroize::Zeroizing;

/// TOTP step in seconds.
pub const STEP: i64 = 30;
/// Accepted clock drift in steps (±).
pub const SKEW: i64 = 1;
/// Number of recovery codes generated when MFA is enabled.
pub const RECOVERY_CODES: usize = 10;

/// A fresh 160-bit secret, base32 (no padding).
pub fn generate_secret() -> Zeroizing<String> {
    let mut b = Zeroizing::new([0u8; 20]);
    rand::rng().fill_bytes(b.as_mut());
    Zeroizing::new(data_encoding::BASE32_NOPAD.encode(b.as_ref()))
}

fn decode_secret(secret_b32: &str) -> Option<Zeroizing<Vec<u8>>> {
    let clean: String = secret_b32.chars().filter(|c| !c.is_whitespace() && *c != '=').collect::<String>().to_uppercase();
    data_encoding::BASE32_NOPAD.decode(clean.as_bytes()).ok().map(Zeroizing::new)
}

/// HOTP value for counter `counter` (RFC 4226).
pub fn hotp(key: &[u8], counter: u64) -> u32 {
    let Ok(mut mac) = Hmac::<Sha1>::new_from_slice(key) else { return 0 };
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | (h[off + 3] as u32);
    bin % 1_000_000
}

/// TOTP code for unix time `t`.
pub fn totp_at(secret_b32: &str, t: i64) -> Option<String> {
    let key = decode_secret(secret_b32)?;
    Some(format!("{:06}", hotp(&key, (t / STEP) as u64)))
}

/// Verify `code` at unix time `now`; returns the matching time step so callers
/// can reject replays of an already used step.
pub fn verify_at(secret_b32: &str, code: &str, now: i64) -> Option<i64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let key = decode_secret(secret_b32)?;
    let step = now / STEP;
    for s in (step - SKEW)..=(step + SKEW) {
        if s < 0 {
            continue;
        }
        let expected = format!("{:06}", hotp(&key, s as u64));
        if crate::crypto::constant_time_eq(expected.as_bytes(), code.as_bytes()) {
            return Some(s);
        }
    }
    None
}

/// `otpauth://` provisioning URI for authenticator apps.
pub fn otpauth_url(secret_b32: &str, issuer: &str, account: &str) -> String {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    let i = utf8_percent_encode(issuer, NON_ALPHANUMERIC).to_string();
    let a = utf8_percent_encode(account, NON_ALPHANUMERIC).to_string();
    format!("otpauth://totp/{i}:{a}?secret={secret_b32}&issuer={i}&algorithm=SHA1&digits=6&period={STEP}")
}

/// Generate recovery codes (`xxxxx-xxxxx`, lowercase base32 alphabet).
pub fn generate_recovery_codes() -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..RECOVERY_CODES)
        .map(|_| {
            let mut s = String::with_capacity(11);
            for i in 0..10 {
                if i == 5 {
                    s.push('-');
                }
                let idx = (rng.next_u32() as usize) % ALPHABET.len();
                s.push(ALPHABET[idx] as char);
            }
            s
        })
        .collect()
}

/// Normalized hash of a recovery code as stored in `users.mfa_recovery_hashes`.
pub fn recovery_hash(code: &str) -> String {
    let norm: String = code.trim().to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    crate::crypto::sha256_hex(norm.as_bytes())
}

/// Does `code` look like a recovery code rather than a TOTP?
pub fn looks_like_recovery_code(code: &str) -> bool {
    let n = code.trim().chars().filter(|c| c.is_ascii_alphanumeric()).count();
    n == 10 && !code.trim().chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1 secret "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        // 8-digit vectors truncated to the last 6 digits.
        assert_eq!(totp_at(RFC_SECRET, 59).unwrap(), "287082");
        assert_eq!(totp_at(RFC_SECRET, 1111111109).unwrap(), "081804");
        assert_eq!(totp_at(RFC_SECRET, 1234567890).unwrap(), "005924");
        assert_eq!(totp_at(RFC_SECRET, 2000000000).unwrap(), "279037");
    }

    #[test]
    fn verify_window() {
        let s = generate_secret();
        let now = 1_700_000_000;
        let code = totp_at(&s, now).unwrap();
        assert_eq!(verify_at(&s, &code, now), Some(now / STEP));
        assert!(verify_at(&s, &code, now + STEP).is_some());
        assert!(verify_at(&s, &code, now + 3 * STEP).is_none());
        assert!(verify_at(&s, "12345", now).is_none());
        assert!(verify_at(&s, "abcdef", now).is_none());
    }

    #[test]
    fn recovery_codes() {
        let c = generate_recovery_codes();
        assert_eq!(c.len(), RECOVERY_CODES);
        assert!(c.iter().all(|x| x.len() == 11 && looks_like_recovery_code(x)));
        assert_eq!(recovery_hash(&c[0]), recovery_hash(&c[0].to_uppercase().replace('-', "")));
        assert!(!looks_like_recovery_code("123456"));
    }

    #[test]
    fn otpauth() {
        let u = otpauth_url("ABC", "ILIOS", "alice@x");
        assert!(u.starts_with("otpauth://totp/ILIOS:alice%40x?secret=ABC&issuer=ILIOS"));
    }
}
