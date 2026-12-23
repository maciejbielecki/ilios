//! Client IP resolution. The TCP peer address is the client unless the peer
//! is a configured trusted proxy; then `X-Forwarded-For` is walked from the
//! right, skipping trusted proxies. `X-Forwarded-For` is never trusted by default.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use ipnet::IpNet;

/// Peer address attached to every HTTP connection by the listener.
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

/// The resolved client IP, inserted into request extensions by middleware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// IPv4-mapped IPv6 addresses as IPv4.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The address limits are counted by: an IPv4 address, or the /64 of an IPv6
/// address (a single host owns at least that much and can change the rest at
/// will).
pub fn limit_key(ip: IpAddr) -> IpAddr {
    match normalize(ip) {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// Resolve the client IP for a request from `peer`.
pub fn resolve(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer = normalize(peer);
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    if trusted.is_empty() || !is_trusted(&peer) {
        return peer;
    }
    let mut hops: Vec<IpAddr> = Vec::new();
    for v in headers.get_all("x-forwarded-for") {
        let Ok(s) = v.to_str() else { return peer };
        for part in s.split(',') {
            let p = part.trim();
            let parsed = p.parse::<IpAddr>().ok().or_else(|| p.parse::<SocketAddr>().ok().map(|sa| sa.ip()));
            match parsed {
                Some(ip) => hops.push(normalize(ip)),
                None => return peer,
            }
        }
    }
    for ip in hops.iter().rev() {
        if !is_trusted(ip) {
            return *ip;
        }
    }
    hops.first().copied().unwrap_or(peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn h(v: &str) -> HeaderMap {
        let mut m = HeaderMap::new();
        m.insert("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        m
    }

    #[test]
    fn untrusted_by_default() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(resolve(peer, &h("1.2.3.4"), &[]), peer);
    }

    #[test]
    fn trusted_proxy_chain() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        // spoofed left-most entry is ignored; right-most untrusted wins
        assert_eq!(resolve(proxy, &h("6.6.6.6, 198.51.100.7, 10.0.0.4"), &trusted), "198.51.100.7".parse::<IpAddr>().unwrap());
        // untrusted peer: header ignored
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(resolve(other, &h("1.1.1.1"), &trusted), other);
        // garbage header: fall back to the peer
        assert_eq!(resolve(proxy, &h("not-an-ip"), &trusted), proxy);
        // mapped v6 normalized
        let mapped: IpAddr = "::ffff:10.0.0.5".parse().unwrap();
        assert_eq!(resolve(mapped, &HeaderMap::new(), &trusted), proxy);
    }
}
