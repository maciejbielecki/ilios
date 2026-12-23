//! Challenges that need no storage until they are used: a random number, the
//! time and a MAC over both, the purpose and what the challenge is bound to
//! (a session or an account). Asking for many costs the server nothing. A used
//! one is remembered until it expires; a restart invalidates all of them.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ring::hmac;

/// How long the user has to touch the authenticator.
pub const LIFETIME: Duration = Duration::from_secs(300);
const NONCE: usize = 16;
const TIME: usize = 8;
const LEN: usize = NONCE + TIME + 32;

/// What a challenge may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Register,
    /// Login without a password.
    Login,
    /// Second factor after the password.
    SecondFactor,
    Confirm,
}

pub struct Challenges {
    key: hmac::Key,
    start: Instant,
    used: Mutex<HashMap<[u8; NONCE], Instant>>,
}

impl Default for Challenges {
    fn default() -> Self {
        let key = rand::random::<[u8; 32]>();
        Challenges { key: hmac::Key::new(hmac::HMAC_SHA256, &key), start: Instant::now(), used: Mutex::default() }
    }
}

impl Challenges {
    fn message(purpose: Purpose, bound_to: &[u8], head: &[u8]) -> Vec<u8> {
        [&[purpose as u8], head, bound_to].concat()
    }

    pub fn issue(&self, purpose: Purpose, bound_to: &[u8]) -> Vec<u8> {
        self.issue_at(purpose, bound_to, Instant::now())
    }

    fn issue_at(&self, purpose: Purpose, bound_to: &[u8], now: Instant) -> Vec<u8> {
        let mut c = rand::random::<[u8; NONCE]>().to_vec();
        c.extend(now.saturating_duration_since(self.start).as_secs().to_be_bytes());
        let tag = hmac::sign(&self.key, &Self::message(purpose, bound_to, &c));
        c.extend(tag.as_ref());
        c
    }

    /// Whether `challenge` was issued for this and has not expired.
    pub fn valid(&self, purpose: Purpose, bound_to: &[u8], challenge: &[u8]) -> bool {
        self.valid_at(purpose, bound_to, challenge, Instant::now())
    }

    fn valid_at(&self, purpose: Purpose, bound_to: &[u8], challenge: &[u8], now: Instant) -> bool {
        if challenge.len() != LEN {
            return false;
        }
        let (head, tag) = challenge.split_at(NONCE + TIME);
        if hmac::verify(&self.key, &Self::message(purpose, bound_to, head), tag).is_err() {
            return false;
        }
        let issued = head[NONCE..].iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
        now.saturating_duration_since(self.start).as_secs().saturating_sub(issued) < LIFETIME.as_secs()
    }

    /// Use up a [`Challenges::valid`] challenge; false when it was used before.
    pub fn consume(&self, challenge: &[u8]) -> bool {
        self.consume_at(challenge, Instant::now())
    }

    fn consume_at(&self, challenge: &[u8], now: Instant) -> bool {
        let Some(nonce) = challenge.first_chunk::<NONCE>() else { return false };
        let Ok(mut used) = self.used.lock() else { return false };
        // one second more: the time inside the challenge is rounded down
        used.retain(|_, t| now.saturating_duration_since(*t) <= LIFETIME + Duration::from_secs(1));
        used.insert(*nonce, now).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_use_bound_and_expiring() {
        let c = Challenges::default();
        let t = Instant::now();
        let ch = c.issue_at(Purpose::Login, b"", t);
        assert!(c.valid_at(Purpose::Login, b"", &ch, t));
        assert!(!c.valid_at(Purpose::Confirm, b"", &ch, t) && !c.valid_at(Purpose::Login, b"x", &ch, t));
        assert!(c.valid_at(Purpose::Login, b"", &ch, t + LIFETIME - Duration::from_secs(2)));
        assert!(!c.valid_at(Purpose::Login, b"", &ch, t + LIFETIME + Duration::from_secs(1)));
        assert!(c.consume_at(&ch, t) && !c.consume_at(&ch, t + Duration::from_secs(9)));
        assert!(!Challenges::default().valid(Purpose::Login, b"", &ch), "another process");
        for i in 0..ch.len() {
            let mut m = ch.clone();
            m[i] ^= 1;
            assert!(!c.valid_at(Purpose::Login, b"", &m, t));
        }
        assert!(!c.valid(Purpose::Login, b"", &ch[1..]) && !c.valid(Purpose::Login, b"", &[]));
    }
}
