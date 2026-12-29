//! Small deterministic helpers.

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Deterministic UUID (version 4 layout) derived from the given parts. Used
/// for detection ids and test event ids so that output is reproducible.
pub(crate) fn uuid_from(parts: &[&[u8]]) -> Uuid {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    uuid::Builder::from_random_bytes(b).into_uuid()
}

/// Longest text that is kept in memory for each entity, group or value.
pub(crate) const KEPT_CHARS: usize = 512;

/// `s` for the memory of an analysis. An agent decides how long its texts are;
/// long ones are cut and told apart by a hash of the whole.
pub(crate) fn kept(s: &str) -> std::borrow::Cow<'_, str> {
    if s.len() <= KEPT_CHARS {
        return s.into();
    }
    let head: String = s.chars().take(200).collect();
    format!("{head}…{}", fingerprint(&[s])).into()
}

/// Short stable hex fingerprint of the given parts.
pub(crate) fn fingerprint(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_separated() {
        assert_eq!(uuid_from(&[b"a", b"b"]), uuid_from(&[b"a", b"b"]));
        assert_ne!(uuid_from(&[b"ab"]), uuid_from(&[b"a", b"b"]));
        assert_eq!(fingerprint(&["x"]).len(), 24);
        assert_ne!(fingerprint(&["a", "bc"]), fingerprint(&["ab", "c"]));
    }
}
