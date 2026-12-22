//! Connection limits of a listener: how many connections it holds in total
//! and per client, and how many TLS handshakes run at once.
//!
//! A client is an IPv4 address or an IPv6 /64 ([`clientip::limit_key`]).
//! Connections over a limit are closed right after `accept`. Handshakes over
//! a limit wait (the handshake timeout keeps running), so that many agents
//! behind one address that reconnect together are served one after another,
//! while a single client can never occupy more than its share of the slots.
//! `http.trusted_proxies` speak for many clients and are only counted in the
//! totals.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use ipnet::IpNet;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::auth::clientip;

/// Concurrent TLS handshakes of a listener.
pub const MAX_HANDSHAKES: usize = 256;
/// Concurrent TLS handshakes of one client.
pub const MAX_HANDSHAKES_PER_CLIENT: usize = 32;

#[derive(Debug)]
struct Client {
    connections: usize,
    handshakes: Arc<Semaphore>,
}

/// The limits of one listener.
#[derive(Debug)]
pub struct ConnLimits {
    total: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    per_client: usize,
    exempt: Vec<IpNet>,
    clients: Mutex<HashMap<IpAddr, Client>>,
}

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Total,
    PerClient,
}

/// One admitted connection; dropping it frees its place. Kept inside the
/// connection's I/O object, so that an upgraded (WebSocket) connection counts
/// until it is closed.
#[derive(Debug)]
pub struct ConnPermit {
    limits: Arc<ConnLimits>,
    /// `None` for a trusted proxy.
    client: Option<(IpAddr, Arc<Semaphore>)>,
    _total: OwnedSemaphorePermit,
}

impl ConnLimits {
    pub fn new(total: usize, per_client: usize, exempt: &[IpNet]) -> Arc<ConnLimits> {
        Arc::new(ConnLimits {
            total: Arc::new(Semaphore::new(total.min(Semaphore::MAX_PERMITS))),
            handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES)),
            per_client,
            exempt: exempt.to_vec(),
            clients: Mutex::new(HashMap::new()),
        })
    }

    /// Whether `ip` is a trusted proxy.
    pub fn is_exempt(&self, ip: IpAddr) -> bool {
        let ip = clientip::normalize(ip);
        self.exempt.iter().any(|n| n.contains(&ip))
    }

    /// Admit a connection from `ip` or say which limit it exceeds.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<ConnPermit, Refused> {
        let total = self.total.clone().try_acquire_owned().map_err(|_| Refused::Total)?;
        let client = if self.is_exempt(ip) {
            None
        } else {
            let key = clientip::limit_key(ip);
            let mut m = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            let c =
                m.entry(key).or_insert_with(|| Client { connections: 0, handshakes: Arc::new(Semaphore::new(MAX_HANDSHAKES_PER_CLIENT)) });
            if c.connections >= self.per_client {
                return Err(Refused::PerClient);
            }
            c.connections += 1;
            Some((key, c.handshakes.clone()))
        };
        Ok(ConnPermit { limits: self.clone(), client, _total: total })
    }
}

/// A running handshake; dropping it frees the slot.
#[derive(Debug)]
pub struct HandshakePermit {
    _client: Option<OwnedSemaphorePermit>,
    _total: OwnedSemaphorePermit,
}

impl ConnPermit {
    /// Wait for a handshake slot, first within the client's own share.
    pub async fn handshake(&self) -> Option<HandshakePermit> {
        let client = match &self.client {
            Some((_, s)) => Some(s.clone().acquire_owned().await.ok()?),
            None => None,
        };
        let total = self.limits.handshakes.clone().acquire_owned().await.ok()?;
        Some(HandshakePermit { _client: client, _total: total })
    }

    /// The peer is a trusted proxy.
    pub fn is_proxy(&self) -> bool {
        self.client.is_none()
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let Some((key, _)) = &self.client else { return };
        let mut m = self.limits.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = m.get_mut(key) {
            c.connections -= 1;
            if c.connections == 0 {
                m.remove(key);
            }
        }
    }
}

/// At most one log line every ten seconds about refused connections: a flood
/// of connections must not become a flood of log lines.
#[derive(Debug, Default)]
pub struct RefusalLog {
    last: Option<std::time::Instant>,
    suppressed: u64,
}

impl RefusalLog {
    pub fn note(&mut self, listener: &str, remote: std::net::SocketAddr, why: Refused) {
        if self.last.is_some_and(|t| t.elapsed().as_secs() < 10) {
            self.suppressed += 1;
            return;
        }
        let limit = match why {
            Refused::Total => "max_connections",
            Refused::PerClient => "max_connections_per_client",
        };
        tracing::warn!(%remote, also_refused = self.suppressed, "{listener}: connection refused, limit {listener}.{limit} reached");
        self.last = Some(std::time::Instant::now());
        self.suppressed = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn total_and_per_client() {
        let l = ConnLimits::new(4, 2, &[]);
        let a1 = l.admit(ip("192.0.2.1")).unwrap();
        let _a2 = l.admit(ip("192.0.2.1")).unwrap();
        assert_eq!(l.admit(ip("::ffff:192.0.2.1")).unwrap_err(), Refused::PerClient);
        let _b = l.admit(ip("2001:db8::1")).unwrap();
        let _c = l.admit(ip("2001:db8::ffff:1")).unwrap();
        assert_eq!(l.admit(ip("192.0.2.9")).unwrap_err(), Refused::Total);
        drop(a1);
        // the freed place is usable again; the /64 is one client
        assert_eq!(l.admit(ip("2001:db8::2")).unwrap_err(), Refused::PerClient);
        drop(l.admit(ip("192.0.2.1")).unwrap());
        assert_eq!(l.clients.lock().unwrap().len(), 2);
    }

    #[test]
    fn trusted_proxies_are_not_one_client() {
        let l = ConnLimits::new(10, 1, &["10.0.0.0/8".parse().unwrap()]);
        let held: Vec<_> = (0..5).map(|_| l.admit(ip("10.1.2.3")).unwrap()).collect();
        assert!(held.iter().all(ConnPermit::is_proxy));
        let _one = l.admit(ip("192.0.2.1")).unwrap();
        assert_eq!(l.admit(ip("192.0.2.1")).unwrap_err(), Refused::PerClient);
    }

    #[tokio::test]
    async fn handshake_slots_are_shared() {
        let l = ConnLimits::new(1000, 1000, &[]);
        let one: Vec<_> = (0..MAX_HANDSHAKES_PER_CLIENT + 1).map(|_| l.admit(ip("192.0.2.1")).unwrap()).collect();
        let mut held = Vec::new();
        for p in &one[..MAX_HANDSHAKES_PER_CLIENT] {
            held.push(p.handshake().await.unwrap());
        }
        let wait = std::time::Duration::from_millis(50);
        let last = &one[MAX_HANDSHAKES_PER_CLIENT];
        assert!(tokio::time::timeout(wait, last.handshake()).await.is_err(), "more than its share");
        let other = l.admit(ip("192.0.2.2")).unwrap();
        assert!(tokio::time::timeout(wait, other.handshake()).await.is_ok(), "another client gets a slot");
        held.pop();
        assert!(tokio::time::timeout(wait, last.handshake()).await.is_ok(), "waits for a slot of its own");
    }
}
