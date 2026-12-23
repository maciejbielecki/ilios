//! Addresses: those of a name, and those of this computer.

use std::net::{IpAddr, ToSocketAddrs as _};
use std::sync::Arc;

pub trait Network: Send + Sync {
    /// Addresses of `host`; empty when there is no answer.
    fn lookup(&self, host: &str) -> Vec<IpAddr>;
    /// Addresses of this computer apart from loopback; empty when they cannot
    /// be found out.
    fn own(&self) -> Vec<IpAddr>;
}

pub fn system() -> Arc<dyn Network> {
    Arc::new(System)
}

struct System;

impl Network for System {
    /// The sandbox of the Linux helper has no internet sockets: there it
    /// answers only when the system resolves names without them (`/etc/hosts`,
    /// `nss-resolve`), not with plain `dns` in `nsswitch.conf`.
    fn lookup(&self, host: &str) -> Vec<IpAddr> {
        (host, 0).to_socket_addrs().map(|a| a.map(|a| a.ip()).collect()).unwrap_or_default()
    }

    /// Netlink on Linux, which the sandbox allows.
    fn own(&self) -> Vec<IpAddr> {
        crate::platform::host_info().ip_addresses.iter().filter_map(|a| a.parse().ok()).collect()
    }
}
