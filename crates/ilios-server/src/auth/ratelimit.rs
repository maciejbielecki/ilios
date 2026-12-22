//! Per-client token-bucket rate limiting. A client is an IPv4 address or an
//! IPv6 /64 ([`super::clientip::limit_key`]).
//!
//! Two classes: [`Class::General`] (every `/api` request) and [`Class::Auth`]
//! (login, setup, MFA verification, gRPC enrollment).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Rate-limit class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    General,
    Auth,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Thread-safe limiter.
#[derive(Debug)]
pub struct RateLimiter {
    general_per_min: u32,
    auth_per_min: u32,
    buckets: Mutex<HashMap<(Class, IpAddr), Bucket>>,
}

impl RateLimiter {
    pub fn new(general_per_min: u32, auth_per_min: u32) -> Self {
        RateLimiter { general_per_min, auth_per_min, buckets: Mutex::new(HashMap::new()) }
    }

    /// Take one token. `Err(seconds)` = rejected, retry after that many seconds.
    pub fn check(&self, class: Class, ip: IpAddr) -> Result<(), u64> {
        self.check_at(class, ip, Instant::now())
    }

    fn check_at(&self, class: Class, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let per_min = match class {
            Class::General => self.general_per_min,
            Class::Auth => self.auth_per_min,
        }
        .max(1) as f64;
        let rate = per_min / 60.0;
        let ip = super::clientip::limit_key(ip);
        let Ok(mut m) = self.buckets.lock() else { return Ok(()) };
        if m.len() > 100_000 {
            m.retain(|_, b| now.duration_since(b.last).as_secs() < 120);
        }
        let b = m.entry((class, ip)).or_insert(Bucket { tokens: per_min, last: now });
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate).min(per_min);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - b.tokens) / rate).ceil().max(1.0) as u64)
        }
    }

    /// Drop idle buckets (called by the maintenance loop).
    pub fn prune(&self) {
        let now = Instant::now();
        if let Ok(mut m) = self.buckets.lock() {
            m.retain(|_, b| now.duration_since(b.last).as_secs() < 300);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn ipv6_is_counted_by_prefix() {
        let rl = RateLimiter::new(600, 2);
        let t0 = Instant::now();
        let check = |ip: &str| rl.check_at(Class::Auth, ip.parse().unwrap(), t0);
        assert!(check("2001:db8:1:2::1").is_ok());
        assert!(check("2001:db8:1:2:aaaa::2").is_ok());
        assert!(check("2001:db8:1:2:ffff:ffff:ffff:ffff").is_err(), "a new address of the same /64 got a new bucket");
        assert!(check("2001:db8:1:3::1").is_ok());
        assert!(check("192.0.2.1").is_ok() && check("::ffff:192.0.2.1").is_ok());
        assert!(check("192.0.2.1").is_err(), "a mapped address is the IPv4 client");
    }

    #[test]
    fn bucket_limits_and_refills() {
        let rl = RateLimiter::new(600, 3);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(rl.check_at(Class::Auth, ip, t0).is_ok());
        }
        let retry = rl.check_at(Class::Auth, ip, t0).unwrap_err();
        assert!((1..=20).contains(&retry), "{retry}");
        // other IP / other class unaffected
        assert!(rl.check_at(Class::Auth, "10.0.0.2".parse().unwrap(), t0).is_ok());
        assert!(rl.check_at(Class::General, ip, t0).is_ok());
        // 3/min => one token every 20 s
        assert!(rl.check_at(Class::Auth, ip, t0 + Duration::from_secs(21)).is_ok());
    }
}
