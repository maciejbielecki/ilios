//! Reading a downloaded threat list: one value per line, or one column of a
//! CSV file.
//!
//! The lists come from strangers. A value is taken only when it can be
//! nothing but an address of the public Internet, a registrable-looking
//! domain or a SHA-256; what would hit the own network or half of the
//! Internet is left out and counted.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ilios_notify::is_non_public_ip;
use ipnet::IpNet;

/// What a list contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// Addresses and networks.
    Ip,
    Domain,
    Sha256,
}

impl ListKind {
    pub const NAMES: [&str; 3] = ["ip", "domain", "sha256"];

    pub fn parse(s: &str) -> Option<ListKind> {
        Some(match s {
            "ip" => ListKind::Ip,
            "domain" => ListKind::Domain,
            "sha256" => ListKind::Sha256,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ListKind::Ip => "ip",
            ListKind::Domain => "domain",
            ListKind::Sha256 => "sha256",
        }
    }
}

/// How the values are found in a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFormat {
    /// The first word of every line.
    Text,
    /// The column with this number, counted from 1.
    Csv { column: usize },
}

/// Names and addresses of this server, which no list may contain.
#[derive(Debug, Clone, Default)]
pub struct OwnServer {
    pub names: Vec<String>,
    pub addrs: Vec<IpAddr>,
}

/// Result of reading a list.
#[derive(Debug, Default)]
pub struct Parsed {
    /// `(kind, value)` as stored in `threat_indicators`, sorted, no duplicates.
    pub entries: BTreeSet<(&'static str, String)>,
    /// Lines that are not a value of the expected kind.
    pub invalid: usize,
    /// Values that must not be imported (private, own, too broad).
    pub excluded: usize,
    /// A few of the lines left out, with the reason.
    pub examples: Vec<(String, &'static str)>,
    /// More than `max_entries` values.
    pub too_many: bool,
}

const MAX_EXAMPLES: usize = 10;
/// Broadest networks taken from a list. A wider one is a mistake, or would
/// raise an alarm for every second connection.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 19;

/// Networks that are never public (those [`is_non_public_ip`] knows).
const NON_PUBLIC: [&str; 18] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/127",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Endings that exist only inside networks.
const LOCAL_ENDINGS: [&str; 9] = ["local", "localhost", "localdomain", "lan", "home", "internal", "intranet", "corp", "home.arpa"];

enum Reject {
    Invalid(&'static str),
    Excluded(&'static str),
}

/// Read `body`. Stops after `max_entries` values.
pub fn parse(body: &[u8], kind: ListKind, format: ListFormat, own: &OwnServer, max_entries: usize) -> Parsed {
    let non_public: Vec<IpNet> = NON_PUBLIC.iter().filter_map(|n| n.parse().ok()).collect();
    let mut out = Parsed::default();
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let mut delimiter = None;
    for raw in body.split(|b| *b == b'\n') {
        // the values are ASCII; whatever else is in the line is not looked at
        let line = String::from_utf8_lossy(&raw[..raw.len().min(4096)]);
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';', '!']) || line.starts_with("//") {
            continue;
        }
        let value = match format {
            ListFormat::Text => first_word(line, kind).to_string(),
            ListFormat::Csv { column } => {
                let d = *delimiter.get_or_insert_with(|| guess_delimiter(line));
                match csv_column(line, d, column) {
                    Some(v) => v,
                    None => {
                        out.reject(line, Reject::Invalid("the line has no such column"));
                        continue;
                    }
                }
            }
        };
        let r = match kind {
            ListKind::Ip => address(&value, own, &non_public),
            ListKind::Domain => domain(&value, own),
            ListKind::Sha256 => sha256(&value),
        };
        match r {
            Ok(v) => {
                if out.entries.len() >= max_entries && !out.entries.contains(&v) {
                    out.too_many = true;
                    return out;
                }
                out.entries.insert(v);
            }
            Err(why) => out.reject(&value, why),
        }
    }
    out
}

impl Parsed {
    fn reject(&mut self, value: &str, why: Reject) {
        let reason = match why {
            Reject::Invalid(r) => {
                self.invalid += 1;
                r
            }
            Reject::Excluded(r) => {
                self.excluded += 1;
                r
            }
        };
        if self.examples.len() < MAX_EXAMPLES {
            self.examples.push((value.chars().filter(|c| !c.is_control()).take(100).collect(), reason));
        }
    }
}

/// `1.2.3.0/24 ; SBL1`, `1.2.3.4<TAB>7`, `0.0.0.0 bad.example` (hosts file).
fn first_word(line: &str, kind: ListKind) -> &str {
    let mut words = line.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '#')).filter(|w| !w.is_empty());
    let first = words.next().unwrap_or_default();
    match kind {
        ListKind::Domain if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") => words.next().unwrap_or(first),
        _ => first,
    }
}

fn guess_delimiter(line: &str) -> char {
    [',', ';', '\t', '|'].into_iter().max_by_key(|d| (line.matches(*d).count(), *d == ',')).unwrap_or(',')
}

/// Field `column` (from 1) of a CSV line with optional double quotes.
fn csv_column(line: &str, delimiter: char, column: usize) -> Option<String> {
    let mut field = String::new();
    let mut n = 1;
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            c if c == delimiter && !quoted => {
                if n == column {
                    break;
                }
                n += 1;
                field.clear();
            }
            c => field.push(c),
        }
    }
    (n == column).then(|| field.trim().to_string())
}

fn address(raw: &str, own: &OwnServer, non_public: &[IpNet]) -> Result<(&'static str, String), Reject> {
    const NOT_IP: Reject = Reject::Invalid("not an IP address or network");
    // "1.2.3.4:443" and "[2001::1]:443" name an address as well
    let bare = match raw.strip_prefix('[') {
        Some(r) => r.split(']').next().unwrap_or_default(),
        None if raw.matches(':').count() == 1 => raw.split(':').next().unwrap_or_default(),
        None => raw,
    };
    let net: IpNet = if bare.contains('/') {
        bare.parse::<IpNet>().map_err(|_| NOT_IP)?.trunc()
    } else {
        IpNet::from(bare.parse::<IpAddr>().map_err(|_| NOT_IP)?.to_canonical())
    };
    let addr = net.addr();
    if is_non_public_ip(&addr) || non_public.iter().any(|n| n.contains(&net) || net.contains(n)) {
        return Err(Reject::Excluded("private or reserved address"));
    }
    if own.addrs.iter().any(|a| net.contains(&a.to_canonical())) {
        return Err(Reject::Excluded("address of this server"));
    }
    let min = if addr.is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
    if net.prefix_len() < min {
        return Err(Reject::Excluded("network too large"));
    }
    if net.prefix_len() == net.max_prefix_len() { Ok(("ip", addr.to_string())) } else { Ok(("cidr", net.to_string())) }
}

fn domain(raw: &str, own: &OwnServer) -> Result<(&'static str, String), Reject> {
    const NOT_DOMAIN: Reject = Reject::Invalid("not a domain name");
    // a column with URLs: the host counts
    let host = match raw.split_once("://") {
        Some((_, rest)) => rest.split(['/', '?', '#']).next().unwrap_or_default().rsplit('@').next().unwrap_or_default(),
        None => raw,
    };
    let host = host.split(':').next().unwrap_or_default();
    let d = host.trim_start_matches("*.").trim_matches('.').to_ascii_lowercase();
    let labels_ok = d.split('.').all(|l| {
        (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') && !l.starts_with('-')
    });
    let last = d.rsplit('.').next().unwrap_or_default();
    if d.len() > 253 || !labels_ok || last.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NOT_DOMAIN);
    }
    let ends_with = |name: &str, end: &str| name == end || name.strip_suffix(end).is_some_and(|r| r.ends_with('.'));
    if LOCAL_ENDINGS.iter().any(|e| ends_with(&d, e)) {
        return Err(Reject::Excluded("name of a local network"));
    }
    if !d.contains('.') {
        // an indicator covers the subdomains: this would be a whole TLD
        return Err(Reject::Excluded("a whole top-level domain"));
    }
    if own.names.iter().any(|n| ends_with(&n.trim_end_matches('.').to_ascii_lowercase(), &d)) {
        return Err(Reject::Excluded("name of this server"));
    }
    Ok(("domain", d))
}

fn sha256(raw: &str) -> Result<(&'static str, String), Reject> {
    match raw.len() {
        _ if !raw.bytes().all(|b| b.is_ascii_hexdigit()) => Err(Reject::Invalid("not a SHA-256 hash")),
        64 => Ok(("sha256", raw.to_ascii_lowercase())),
        32 | 40 => Err(Reject::Invalid("an MD5 or SHA-1 hash; only SHA-256 can be matched")),
        _ => Err(Reject::Invalid("not a SHA-256 hash")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(p: &Parsed) -> Vec<&str> {
        p.entries.iter().map(|e| e.1.as_str()).collect()
    }

    fn own() -> OwnServer {
        OwnServer { names: vec!["ilios.example.org".into(), "localhost".into()], addrs: vec!["93.184.216.34".parse().unwrap()] }
    }

    #[test]
    fn text_lists_of_addresses() {
        let body = "\u{feff}# comment\r\n; another\n1.10.16.0/20 ; SBL256894\r\n45.9.20.7\t9\n45.9.20.7\n2a00:1450::/32\n\
             45.9.20.8:8080\n[2a00:1450:4001::5]:443\n\nhello\n10.1.2.3\n192.168.0.0/16\n0.0.0.0/0\n93.184.216.0/24\n5.0.0.0/7\n172.0.0.0/8\n";
        let p = parse(body.as_bytes(), ListKind::Ip, ListFormat::Text, &own(), 100);
        assert_eq!(values(&p), ["1.10.16.0/20", "2a00:1450::/32", "2a00:1450:4001::5", "45.9.20.7", "45.9.20.8"]);
        assert_eq!((p.invalid, p.excluded, p.too_many), (1, 6, false), "{:?}", p.examples);
        assert!(p.examples.contains(&("93.184.216.0/24".into(), "address of this server")));
        assert!(p.examples.contains(&("5.0.0.0/7".into(), "network too large")));
        // a public /8 that surrounds private addresses
        assert!(p.examples.contains(&("172.0.0.0/8".into(), "private or reserved address")));
    }

    #[test]
    fn domains_plain_hosts_file_and_urls() {
        let body = "0.0.0.0 bad.example.net\n*.evil.example.com\nEVIL.example.com.\nhttps://user@Phish.example.net:8443/login?x=1\n\
             com\nprinter.lan\nexample.org\nwww.example.org\n1.2.3.4\nno domain\nb\u{00fc}cher.example\n";
        let p = parse(body.as_bytes(), ListKind::Domain, ListFormat::Text, &own(), 100);
        assert_eq!(values(&p), ["bad.example.net", "evil.example.com", "phish.example.net", "www.example.org"]);
        // example.org would match ilios.example.org, the server itself
        assert!(p.examples.contains(&("example.org".into(), "name of this server")));
        assert!(p.examples.contains(&("com".into(), "a whole top-level domain")));
    }

    #[test]
    fn csv_with_a_chosen_column() {
        let h = "A".repeat(64);
        let body = format!(
            "# header follows\n\"first_seen\",\"sha256\",\"note\"\n\"2026-01-01, 10:00\",\"{h}\",\"say \"\"x\"\"\"\n\"y\",\"d41d8cd98f00b204e9800998ecf8427e\",\"\"\nshort\n"
        );
        let p = parse(body.as_bytes(), ListKind::Sha256, ListFormat::Csv { column: 2 }, &own(), 100);
        assert_eq!(values(&p), [h.to_lowercase()]);
        assert_eq!(p.invalid, 3, "{:?}", p.examples);
        let p = parse(b"x;45.9.20.7;y\nx;45.9.20.8;y\n", ListKind::Ip, ListFormat::Csv { column: 2 }, &own(), 100);
        assert_eq!(p.entries.len(), 2);
    }

    #[test]
    fn limits_and_garbage() {
        let many: String = (0..50).map(|i| format!("45.9.20.{i}\n")).collect();
        let p = parse(many.as_bytes(), ListKind::Ip, ListFormat::Text, &own(), 10);
        assert!(p.too_many && p.entries.len() == 10);
        assert!(!parse(many.as_bytes(), ListKind::Ip, ListFormat::Text, &own(), 50).too_many);
        let mut garbage: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        garbage.extend(vec![b'"'; 100_000]);
        for kind in [ListKind::Ip, ListKind::Domain, ListKind::Sha256] {
            for format in [ListFormat::Text, ListFormat::Csv { column: 1 }, ListFormat::Csv { column: 100 }] {
                let p = parse(&garbage, kind, format, &own(), 1000);
                assert!(p.examples.len() <= MAX_EXAMPLES);
            }
        }
        let html = b"<!DOCTYPE html>\n<html><body>\n<h1>Maintenance</h1>\n</body></html>";
        assert!(parse(html, ListKind::Domain, ListFormat::Text, &own(), 10).entries.is_empty());
    }
}
