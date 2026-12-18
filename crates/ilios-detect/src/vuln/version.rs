//! Version ordering for the supported package ecosystems.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// How versions of an ecosystem are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionScheme {
    /// Semantic-versioning-like ordering used for SEMVER ranges and all
    /// ecosystems without a dedicated scheme (see [`compare_generic`]).
    Generic,
    /// dpkg ordering, `[epoch:]upstream[-revision]` (Debian, Ubuntu).
    Debian,
    /// rpm ordering, `[epoch:]version[-release]` (Red Hat family, SUSE).
    Rpm,
}

impl VersionScheme {
    /// Scheme for an OSV ecosystem string such as `Debian:12`,
    /// `Ubuntu:22.04:LTS`, `Red Hat`, `AlmaLinux:9`, `npm`.
    pub fn for_ecosystem(ecosystem: &str) -> VersionScheme {
        let base = ecosystem.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        match base.as_str() {
            "debian" | "ubuntu" => VersionScheme::Debian,
            "red hat" | "redhat" | "rhel" | "almalinux" | "rocky linux" | "rocky" | "suse" | "opensuse" | "mageia" | "fedora"
            | "centos" | "oracle linux" | "amazon linux" => VersionScheme::Rpm,
            _ => VersionScheme::Generic,
        }
    }

    pub fn compare(self, a: &str, b: &str) -> Ordering {
        match self {
            VersionScheme::Generic => compare_generic(a, b),
            VersionScheme::Debian => compare_debian(a, b),
            VersionScheme::Rpm => compare_rpm(a, b),
        }
    }
}

// ---------------------------------------------------------------------------
// Debian (dpkg)
// ---------------------------------------------------------------------------

fn split_epoch(v: &str) -> (u64, &str) {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => (e.parse().unwrap_or(u64::MAX), rest),
        _ => (0, v),
    }
}

fn dpkg_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

fn cmp_digits(a: &[u8], b: &[u8]) -> Ordering {
    let a = trim_zeros(a);
    let b = trim_zeros(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|&c| c != b'0').unwrap_or(s.len());
    &s[i..]
}

/// dpkg `verrevcmp`.
fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        // Non-digit prefix.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = dpkg_order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = dpkg_order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        let si = i;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let sj = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let c = cmp_digits(&a[si..i], &b[sj..j]);
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

/// Compare Debian versions `[epoch:]upstream[-revision]`.
pub fn compare_debian(a: &str, b: &str) -> Ordering {
    let (ea, ra) = split_epoch(a.trim());
    let (eb, rb) = split_epoch(b.trim());
    let split = |s: &str| -> (String, String) {
        match s.rsplit_once('-') {
            Some((u, r)) => (u.to_string(), r.to_string()),
            None => (s.to_string(), String::new()),
        }
    };
    let (ua, va) = split(ra);
    let (ub, vb) = split(rb);
    ea.cmp(&eb).then_with(|| verrevcmp(&ua, &ub)).then_with(|| verrevcmp(&va, &vb))
}

// ---------------------------------------------------------------------------
// RPM
// ---------------------------------------------------------------------------

/// rpm `rpmvercmp` on one version or release string.
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        let (ta, tb) = (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~'));
        if ta || tb {
            if !(ta && tb) {
                return if ta { Ordering::Less } else { Ordering::Greater };
            }
            i += 1;
            j += 1;
            continue;
        }
        let (ca, cb) = (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^'));
        if ca || cb {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if !(ca && cb) {
                return if ca { Ordering::Less } else { Ordering::Greater };
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let (si, sj) = (i, j);
        let isnum = a[i].is_ascii_digit();
        if isnum {
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        if sj == j {
            // Segments of different types: numeric is newer.
            return if isnum { Ordering::Greater } else { Ordering::Less };
        }
        let c = if isnum { cmp_digits(&a[si..i], &b[sj..j]) } else { a[si..i].cmp(&b[sj..j]) };
        if c != Ordering::Equal {
            return c;
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (false, _) => Ordering::Greater,
        _ => Ordering::Less,
    }
}

/// Compare RPM versions `[epoch:]version[-release]`.
pub fn compare_rpm(a: &str, b: &str) -> Ordering {
    let (ea, ra) = split_epoch(a.trim());
    let (eb, rb) = split_epoch(b.trim());
    let split = |s: &str| -> (String, Option<String>) {
        match s.rsplit_once('-') {
            Some((v, r)) => (v.to_string(), Some(r.to_string())),
            None => (s.to_string(), None),
        }
    };
    let (va, la) = split(ra);
    let (vb, lb) = split(rb);
    ea.cmp(&eb).then_with(|| rpmvercmp(&va, &vb)).then_with(|| match (la, lb) {
        // A missing release compares equal (rpm semantics for requirements).
        (Some(x), Some(y)) => rpmvercmp(&x, &y),
        _ => Ordering::Equal,
    })
}

// ---------------------------------------------------------------------------
// Generic / semver
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Tok<'a> {
    Num(&'a str),
    Alpha(String),
}

fn tokens(s: &str) -> Vec<Tok<'_>> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Num(&s[st..i]));
        } else if b[i].is_ascii_alphabetic() {
            let st = i;
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(Tok::Alpha(s[st..i].to_ascii_lowercase()));
        } else {
            i += 1;
        }
    }
    out
}

fn cmp_tok(a: &Tok<'_>, b: &Tok<'_>) -> Ordering {
    match (a, b) {
        (Tok::Num(x), Tok::Num(y)) => cmp_digits(x.as_bytes(), y.as_bytes()),
        (Tok::Alpha(x), Tok::Alpha(y)) => x.cmp(y),
        (Tok::Num(_), Tok::Alpha(_)) => Ordering::Greater,
        (Tok::Alpha(_), Tok::Num(_)) => Ordering::Less,
    }
}

/// Generic ordering: an optional leading `v` is ignored, build metadata after
/// `+` is ignored, a `-suffix` is a pre-release (lower than the release, as in
/// SemVer). Numeric components compare numerically, alphabetic ones
/// case-insensitively, numbers sort after letters, and a version that ends
/// where the other continues with letters (`1.0` vs `1.0rc1`) is the greater.
pub fn compare_generic(a: &str, b: &str) -> Ordering {
    let norm = |s: &str| -> (String, Option<String>) {
        let s = s.trim();
        let s = s.strip_prefix(['v', 'V']).filter(|r| r.starts_with(|c: char| c.is_ascii_digit())).unwrap_or(s);
        let s = s.split('+').next().unwrap_or(s);
        match s.split_once('-') {
            Some((m, p)) => (m.to_string(), Some(p.to_string())),
            None => (s.to_string(), None),
        }
    };
    let (ma, pa) = norm(a);
    let (mb, pb) = norm(b);
    let c = cmp_tokens(&tokens(&ma), &tokens(&mb));
    if c != Ordering::Equal {
        return c;
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => {
            // SemVer pre-release identifiers.
            let ix: Vec<&str> = x.split('.').collect();
            let iy: Vec<&str> = y.split('.').collect();
            for (p, q) in ix.iter().zip(iy.iter()) {
                let pn = p.bytes().all(|c| c.is_ascii_digit()) && !p.is_empty();
                let qn = q.bytes().all(|c| c.is_ascii_digit()) && !q.is_empty();
                let c = match (pn, qn) {
                    (true, true) => cmp_digits(p.as_bytes(), q.as_bytes()),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => p.to_ascii_lowercase().cmp(&q.to_ascii_lowercase()),
                };
                if c != Ordering::Equal {
                    return c;
                }
            }
            ix.len().cmp(&iy.len())
        }
    }
}

fn cmp_tokens(a: &[Tok<'_>], b: &[Tok<'_>]) -> Ordering {
    for k in 0..a.len().max(b.len()) {
        match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) => {
                let c = cmp_tok(x, y);
                if c != Ordering::Equal {
                    return c;
                }
            }
            // `1.0` vs `1.0rc1`: trailing letters mean pre-release.
            (None, Some(Tok::Alpha(_))) => return Ordering::Greater,
            (Some(Tok::Alpha(_)), None) => return Ordering::Less,
            (None, Some(Tok::Num(n))) => {
                return if trim_zeros(n.as_bytes()).is_empty() { continue_zero(&b[k..], true) } else { Ordering::Less };
            }
            (Some(Tok::Num(n)), None) => {
                return if trim_zeros(n.as_bytes()).is_empty() { continue_zero(&a[k..], false) } else { Ordering::Greater };
            }
            (None, None) => break,
        }
    }
    Ordering::Equal
}

/// `1.0` == `1.0.0`: trailing zero components are not significant.
fn continue_zero(rest: &[Tok<'_>], rest_is_b: bool) -> Ordering {
    let all_zero = rest.iter().all(|t| matches!(t, Tok::Num(n) if trim_zeros(n.as_bytes()).is_empty()));
    if all_zero {
        Ordering::Equal
    } else {
        let bigger = rest.iter().find(|t| !matches!(t, Tok::Num(n) if trim_zeros(n.as_bytes()).is_empty()));
        let rest_greater = matches!(bigger, Some(Tok::Num(_)));
        match (rest_greater, rest_is_b) {
            (true, true) | (false, false) => Ordering::Less,
            _ => Ordering::Greater,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn debian_ordering() {
        let cases = [
            ("1.0", "1.0", Equal),
            ("1.0", "1.1", Less),
            ("1:1.0", "2.0", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~~", "1.0~", Less),
            ("1.0-1", "1.0-2", Less),
            ("1.0-1ubuntu1", "1.0-1", Greater),
            ("1.0a", "1.0", Greater),
            ("1.0+dfsg", "1.0", Greater),
            ("1.0.1", "1.0a", Greater), // '.' sorts after letters in dpkg
            ("3.0.11-1~deb12u2", "3.0.11-1", Less),
            ("2.36-9+deb12u4", "2.36-9+deb12u10", Less),
            ("010", "10", Equal),
            ("0:1.2", "1.2", Equal),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_debian(a, b), want, "{a} vs {b}");
            assert_eq!(compare_debian(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn rpm_ordering() {
        let cases = [
            ("1.0", "1.0", Equal),
            ("1.0", "1.0.1", Less),
            ("1.0a", "1.0", Greater),
            ("1.0", "1.0a", Less),
            ("2.0", "10", Less),
            ("1.0~rc1", "1.0", Less),
            ("1.0^git1", "1.0", Greater),
            ("1.0^git1", "1.0.1", Less),
            ("1:1.0", "2.0", Greater),
            ("1.0-1.el9", "1.0-2.el9", Less),
            ("3.0.7-27.el9", "3.0.7-25.el9_3", Greater),
            ("1.0-1", "1.0", Equal),
            ("a", "1", Less),
            ("1.01", "1.1", Equal),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_rpm(a, b), want, "{a} vs {b}");
            assert_eq!(compare_rpm(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn generic_ordering() {
        let cases = [
            ("1.2.3", "1.2.3", Equal),
            ("v1.2.3", "1.2.3", Equal),
            ("1.2.3+build5", "1.2.3", Equal),
            ("1.2.3", "1.2.10", Less),
            ("1.2", "1.2.0", Equal),
            ("1.2", "1.2.1", Less),
            ("1.0.0-alpha", "1.0.0", Less),
            ("1.0.0-alpha", "1.0.0-alpha.1", Less),
            ("1.0.0-alpha.1", "1.0.0-alpha.beta", Less),
            ("1.0.0-beta.2", "1.0.0-beta.11", Less),
            ("1.0.0-rc.1", "1.0.0", Less),
            ("1.0rc1", "1.0", Less),
            ("2.0a1", "2.0b1", Less),
            ("23.01", "22.01", Greater),
            ("10.0.19045.1", "10.0.19045.10", Less),
        ];
        for (a, b, want) in cases {
            assert_eq!(compare_generic(a, b), want, "{a} vs {b}");
            assert_eq!(compare_generic(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn scheme_for_ecosystem() {
        assert_eq!(VersionScheme::for_ecosystem("Debian:12"), VersionScheme::Debian);
        assert_eq!(VersionScheme::for_ecosystem("Ubuntu:22.04:LTS"), VersionScheme::Debian);
        assert_eq!(VersionScheme::for_ecosystem("Red Hat"), VersionScheme::Rpm);
        assert_eq!(VersionScheme::for_ecosystem("AlmaLinux:9"), VersionScheme::Rpm);
        assert_eq!(VersionScheme::for_ecosystem("npm"), VersionScheme::Generic);
    }

    #[test]
    fn never_panics_on_garbage() {
        let samples = ["", ":", "-", "::--", "~", "^", "1:", ":1", "99999999999999999999999:1", "a-b-c", "\u{1F600}1.0"];
        for a in samples {
            for b in samples {
                let _ = compare_debian(a, b);
                let _ = compare_rpm(a, b);
                let _ = compare_generic(a, b);
            }
        }
    }
}
