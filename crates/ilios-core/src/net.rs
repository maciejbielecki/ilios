//! Address classes shared by the outgoing clients (LLM providers and
//! notification channels). Pure functions, no I/O.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Instance metadata services of the common clouds that are **not** inside
/// 169.254.0.0/16 or fe80::/10 (those ranges are refused as a whole).
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer
    Ipv4Addr::new(192, 0, 0, 192),     // Oracle Cloud
];
/// AWS instance metadata over IPv6.
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// The IPv4 address an IPv6 address stands for: IPv4-mapped (`::ffff:a.b.c.d`)
/// and the NAT64 prefix `64:ff9b::/96`. Without this a refused IPv4 address
/// could be written as an IPv6 one.
pub fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = ip.segments();
    (s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]).then(|| Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7])))
}

/// Addresses no configured service of ILIOS ever lives at: link-local ranges
/// and cloud metadata services. Requests to them are refused whatever the
/// configuration says, because they hand out credentials of the machine.
pub fn is_link_local_or_metadata(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || METADATA_V4.contains(&v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => is_link_local_or_metadata(IpAddr::V4(v4)),
            None => (v6.segments()[0] & 0xffc0) == 0xfe80 || v6 == METADATA_V6,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_and_metadata() {
        for ip in [
            "169.254.169.254",
            "169.254.10.10",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(is_link_local_or_metadata(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["127.0.0.1", "10.0.0.5", "100.64.0.1", "8.8.8.8", "::1", "fd00::1", "2001:4860:4860::8888", "64:ff9b::808:808"] {
            assert!(!is_link_local_or_metadata(ip.parse().unwrap()), "{ip}");
        }
    }
}
