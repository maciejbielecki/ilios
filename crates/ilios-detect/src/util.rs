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
