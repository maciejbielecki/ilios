//! Syslog on the wire: message framing on a stream (RFC 6587) and the message
//! itself (RFC 5424, RFC 3164 and what devices make of it).
//!
//! Everything here is input from the network. Nothing is refused: what cannot
//! be read as a header stays part of the text. Every length is bounded.

use chrono::{DateTime, Utc};

/// Longest message kept; the rest is cut off.
pub const MAX_MESSAGE: usize = 8192;
const MAX_PARAMS: usize = 32;
const MAX_PARAM_CHARS: usize = 512;

/// One message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    /// Facility and severity (0-191).
    pub priority: Option<u8>,
    /// Only when the message names a time zone.
    pub time: Option<DateTime<Utc>>,
    /// The time as written.
    pub time_text: String,
    pub hostname: String,
    pub app: String,
    pub procid: String,
    pub msgid: String,
    /// Structured data as (`id.name`, value).
    pub data: Vec<(String, String)>,
    pub text: String,
    pub truncated: bool,
}

impl Message {
    /// Severity 0 (emergency) to 7 (debug).
    pub fn severity(&self) -> Option<u8> {
        self.priority.map(|p| p & 7)
    }

    pub fn facility(&self) -> Option<u8> {
        self.priority.map(|p| p >> 3)
    }
}

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// `-` stands for "no value" in RFC 5424.
fn field(s: &str, max: usize) -> String {
    if s == "-" { String::new() } else { clip(s, max) }
}

/// Read one message. `None` when it is empty.
pub fn parse(raw: &[u8], truncated: bool) -> Option<Message> {
    let truncated = truncated || raw.len() > MAX_MESSAGE;
    let raw = &raw[..raw.len().min(MAX_MESSAGE)];
    let text: String = String::from_utf8_lossy(raw).chars().map(|c| if c.is_control() || c == '\u{feff}' { ' ' } else { c }).collect();
    let text = text.trim();
    let (priority, rest) = priority(text);
    let mut m = match rest.strip_prefix("1 ").and_then(rfc5424) {
        Some(m) if priority.is_some() => m,
        _ => rfc3164(rest),
    };
    m.priority = priority;
    m.truncated = truncated;
    (!m.text.is_empty() || !m.data.is_empty() || !m.app.is_empty()).then_some(m)
}

fn priority(s: &str) -> (Option<u8>, &str) {
    let read = || {
        let (n, rest) = s.strip_prefix('<')?.split_once('>')?;
        let ok = (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
        let n: u8 = n.parse().ok().filter(|n| ok && *n <= 191)?;
        Some((Some(n), rest.trim_start()))
    };
    read().unwrap_or((None, s))
}

/// The part after `<PRI>1 `.
fn rfc5424(s: &str) -> Option<Message> {
    let mut parts = s.splitn(6, ' ');
    let mut next = || parts.next();
    let (time, host, app, procid, msgid) = (next()?, next()?, next()?, next()?, next()?);
    let rest = next().unwrap_or("-");
    let parsed = DateTime::parse_from_rfc3339(time).ok().map(|t| t.with_timezone(&Utc));
    if time != "-" && parsed.is_none() {
        return None;
    }
    let (data, text) = structured_data(rest)?;
    Some(Message {
        time: parsed,
        time_text: field(time, 64),
        hostname: field(host, 255),
        app: field(app, 48),
        procid: field(procid, 128),
        msgid: field(msgid, 32),
        data,
        text: text.trim().to_string(),
        ..Default::default()
    })
}

/// `[id name="value" ...]...` and what follows. `None` when it is malformed.
fn structured_data(s: &str) -> Option<(Vec<(String, String)>, &str)> {
    if let Some(rest) = s.strip_prefix('-') {
        return (rest.is_empty() || rest.starts_with(' ')).then_some((Vec::new(), rest));
    }
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(element) = rest.strip_prefix('[') {
        let end = element.find([' ', ']'])?;
        let id = &element[..end];
        if id.is_empty() {
            return None;
        }
        rest = &element[end..];
        loop {
            rest = rest.trim_start_matches(' ');
            if let Some(r) = rest.strip_prefix(']') {
                rest = r;
                break;
            }
            let (name, r) = rest.split_once("=\"")?;
            if name.is_empty() || name.contains([' ', ']', '"']) {
                return None;
            }
            let (value, r) = quoted(r)?;
            if out.len() < MAX_PARAMS {
                out.push((clip(&format!("{id}.{name}"), 128), value));
            }
            rest = r;
        }
    }
    (rest.is_empty() || rest.starts_with(' ')).then_some((out, rest)).filter(|_| s.starts_with('['))
}

/// The value up to the closing quote, and what follows it.
fn quoted(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut kept = 0;
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        let c = match c {
            '"' => return Some((out, &s[i + 1..])),
            '\\' => match chars.next()? {
                (_, e @ ('"' | '\\' | ']')) => e,
                (_, other) => {
                    out.push('\\');
                    other
                }
            },
            c => c,
        };
        if kept < MAX_PARAM_CHARS {
            out.push(c);
            kept += 1;
        }
    }
    None
}

/// `Mmm dd hh:mm:ss host tag[pid]: text`, where devices leave out any part.
fn rfc3164(s: &str) -> Message {
    let mut m = Message::default();
    let mut rest = s;
    if let Some((time, r)) = bsd_time(rest) {
        m.time_text = time.to_string();
        rest = r;
    } else if let Some((first, r)) = rest.split_once(' ')
        && let Ok(t) = DateTime::parse_from_rfc3339(first)
    {
        m.time = Some(t.with_timezone(&Utc));
        m.time_text = clip(first, 64);
        rest = r;
    }
    // a host name is only recognisable by its place behind the time
    if !m.time_text.is_empty()
        && let Some((host, r)) = rest.split_once(' ')
        && !host.is_empty()
        && !host.ends_with(':')
        && !host.contains('[')
    {
        m.hostname = clip(host, 255);
        rest = r;
    }
    let rest = rest.trim_start();
    if let Some((app, pid, r)) = tag(rest) {
        m.app = app.to_string();
        m.procid = clip(pid, 128);
        m.text = r.trim().to_string();
    } else {
        m.text = rest.trim().to_string();
    }
    m
}

/// `Dec 22 14:03:59 ` (the day may be padded with a space or a zero).
fn bsd_time(s: &str) -> Option<(&str, &str)> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let time = s.get(..15)?;
    let b = time.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    let ok = MONTHS.contains(&time.get(..3)?)
        && b[3] == b' '
        && (b[4] == b' ' || b[4].is_ascii_digit())
        && b[5].is_ascii_digit()
        && b[6] == b' '
        && digits(7..9)
        && b[9] == b':'
        && digits(10..12)
        && b[12] == b':'
        && digits(13..15);
    let rest = s.get(15..)?;
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    (ok && rest.starts_with(' ')).then(|| (time, rest.trim_start()))
}

/// `name[pid]: ` or `name: `.
fn tag(s: &str) -> Option<(&str, &str, &str)> {
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || "-_./%".contains(c)))?;
    let (name, rest) = s.split_at(end);
    if name.is_empty() || name.len() > 48 || name.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let (pid, rest) = match rest.strip_prefix('[') {
        Some(r) => r.split_once(']')?,
        None => ("", rest),
    };
    let rest = rest.strip_prefix(':')?;
    // "http://..." is not a tag
    (rest.is_empty() || rest.starts_with(' ')).then_some((name, pid, rest))
}

/// Splits a stream into messages: octet counting (`123 <34>1 ...`) or one
/// message per line, recognised for every message anew.
#[derive(Debug, Default)]
pub struct Framer {
    buf: Vec<u8>,
    /// Bytes to drop: the rest of a counted message over the limit.
    skip: usize,
    /// Drop everything up to the end of the line.
    skip_line: bool,
}

enum Head {
    /// Length of the header and of the message.
    Counted(usize, usize),
    Line,
    /// Not decidable yet.
    More,
}

/// Digits of the largest accepted length.
const MAX_LENGTH_DIGITS: usize = 7;

fn head(buf: &[u8]) -> Head {
    let digits = buf.iter().take(MAX_LENGTH_DIGITS + 1).take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || buf[0] == b'0' || digits > MAX_LENGTH_DIGITS {
        return Head::Line;
    }
    match (buf.get(digits), buf.get(digits + 1)) {
        (None, _) | (Some(b' '), None) => Head::More,
        (Some(b' '), Some(b'<')) => {
            let n = buf[..digits].iter().fold(0, |n, b| n * 10 + usize::from(b - b'0'));
            Head::Counted(digits + 1, n)
        }
        _ => Head::Line,
    }
}

impl Framer {
    /// Add received bytes and take the messages that are complete, each with
    /// whether it was cut off.
    pub fn feed(&mut self, data: &[u8]) -> Vec<(Vec<u8>, bool)> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut at = 0;
        loop {
            let rest = &self.buf[at..];
            if self.skip > 0 {
                let n = self.skip.min(rest.len());
                self.skip -= n;
                at += n;
                if self.skip > 0 {
                    break;
                }
                continue;
            }
            if self.skip_line {
                match rest.iter().position(|b| *b == b'\n') {
                    Some(i) => {
                        at += i + 1;
                        self.skip_line = false;
                        continue;
                    }
                    None => {
                        at = self.buf.len();
                        break;
                    }
                }
            }
            let blank = rest.iter().take_while(|b| matches!(b, b'\n' | b'\r' | b' ' | 0)).count();
            if blank > 0 {
                at += blank;
                continue;
            }
            if rest.is_empty() {
                break;
            }
            match head(rest) {
                Head::More => break,
                Head::Counted(header, len) => {
                    let keep = len.min(MAX_MESSAGE);
                    let Some(message) = rest.get(header..header + keep) else { break };
                    out.push((message.to_vec(), len > keep));
                    self.skip = len - keep;
                    at += header + keep;
                }
                Head::Line => match rest.iter().position(|b| *b == b'\n') {
                    Some(i) => {
                        out.push((rest[..i.min(MAX_MESSAGE)].to_vec(), i > MAX_MESSAGE));
                        at += i + 1;
                    }
                    None if rest.len() > MAX_MESSAGE => {
                        out.push((rest[..MAX_MESSAGE].to_vec(), true));
                        self.skip_line = true;
                    }
                    None => break,
                },
            }
        }
        self.buf.drain(..at);
        out
    }

    /// The last line of a sender that closed the connection without ending it.
    pub fn finish(self) -> Option<Vec<u8>> {
        let open = self.skip > 0 || self.skip_line || self.buf.is_empty();
        (!open && matches!(head(&self.buf), Head::Line)).then_some(self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Message {
        parse(s.as_bytes(), false).unwrap()
    }

    #[test]
    fn rfc5424_messages() {
        let m = p("<165>1 2026-12-22T22:14:15.003+01:00 fw.example.net evntslog 42 ID47 \
                   [ex@32473 iut=\"3\" src=\"a \\\"b\\\" \\] c\"][x y=\"1\"] \u{feff}An event");
        assert_eq!((m.facility(), m.severity()), (Some(20), Some(5)));
        assert_eq!(m.time.unwrap().to_rfc3339(), "2026-12-22T21:14:15.003+00:00");
        assert_eq!(
            (m.hostname.as_str(), m.app.as_str(), m.procid.as_str(), m.msgid.as_str()),
            ("fw.example.net", "evntslog", "42", "ID47")
        );
        let data = [("ex@32473.iut", "3"), ("ex@32473.src", "a \"b\" ] c"), ("x.y", "1")];
        assert_eq!(m.data, data.map(|(k, v)| (k.to_string(), v.to_string())));
        assert_eq!(m.text, "An event");

        assert_eq!(parse(b"<34>1 - - - - - -", false), None, "nothing but an empty header");
        let m = p("<34>1 - nas - - - - hello");
        assert_eq!((m.hostname.as_str(), m.app.as_str(), m.text.as_str(), m.time), ("nas", "", "hello", None));
    }

    #[test]
    fn rfc3164_messages() {
        let table = [
            ("<34>Oct 11 22:14:15 mymachine su[77]: 'su root' failed", "mymachine", "su", "77", "'su root' failed"),
            ("<13>Feb  5 17:32:18 192.0.2.9 link up", "192.0.2.9", "", "", "link up"),
            ("<38>dropbear[1234]: Exit before auth", "", "dropbear", "1234", "Exit before auth"),
            ("<30>Jan 01 00:00:03 dnsmasq-dhcp[2]: DHCPACK", "", "dnsmasq-dhcp", "2", "DHCPACK"),
            ("<189>45: %SYS-5-CONFIG_I: Configured from console", "", "", "", "45: %SYS-5-CONFIG_I: Configured from console"),
            ("<190>%SYS-5-CONFIG_I: Configured", "", "%SYS-5-CONFIG_I", "", "Configured"),
            ("<14>system,info router rebooted", "", "", "", "system,info router rebooted"),
            ("<14>2026-12-22T10:00:00Z ap01 hostapd: associated", "ap01", "hostapd", "", "associated"),
            ("no priority at all", "", "", "", "no priority at all"),
            ("<999>x", "", "", "", "<999>x"),
            ("http://example.com/ was opened", "", "", "", "http://example.com/ was opened"),
        ];
        for (raw, host, app, pid, text) in table {
            let m = p(raw);
            assert_eq!((m.hostname.as_str(), m.app.as_str(), m.procid.as_str(), m.text.as_str()), (host, app, pid, text), "{raw}");
        }
        assert_eq!(p("<34>Oct 11 22:14:15 h a: b").time, None, "no year and no zone: not usable as a time");
        assert!(p("<14>2026-12-22T10:00:00Z ap01 x: y").time.is_some());
    }

    #[test]
    fn malformed_headers_become_text() {
        for raw in ["<34>1 yesterday h a - - - x", "<34>1 - h a - - [x y=\"1 x", "<34>1 - h a - - [x y] z", "<34>1 -"] {
            assert_eq!(p(raw).text, raw["<34>".len()..].trim_end(), "{raw}");
        }
        assert_eq!(parse(b"  \r\n\0", false), None);
        assert_eq!(parse(b"<13>", false), None);
    }

    /// Small generator, so that a failure can be repeated.
    struct Noise(u64);
    impl Noise {
        fn next(&mut self) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize
        }
    }

    #[test]
    fn survives_garbage() {
        let seeds: [&[u8]; 6] = [
            b"<34>1 2026-12-22T22:14:15Z h app 1 ID [a b=\"c\\\"\"][d e=\"f\"] text",
            b"<34>Oct 11 22:14:15 host su[1]: text",
            b"57 <34>1 - h a - - - x\n12 <3",
            b"[[[]]]\"\"\\\\]=\"",
            "zażółć \u{feff}<13>1 ś ł".as_bytes(),
            &[0xff, 0xfe, 0x80, b'<', b'1', b'>', 0xc3, 0x28, 0],
        ];
        let mut r = Noise(7);
        for i in 0..60_000 {
            let mut b = seeds[i % seeds.len()].to_vec();
            for _ in 0..r.next() % 6 {
                let at = r.next() % b.len();
                match r.next() % 4 {
                    0 => b[at] = r.next() as u8,
                    1 => b.truncate(at.max(1)),
                    2 => b.insert(at, b"[]\"\\ <>:1"[r.next() % 9]),
                    _ => b.extend_from_within(at..),
                }
            }
            if let Some(m) = parse(&b, false) {
                assert!(m.text.len() <= 3 * MAX_MESSAGE && m.hostname.chars().count() <= 255 && m.data.len() <= MAX_PARAMS);
            }
            let mut f = Framer::default();
            for part in b.chunks(1 + r.next() % 9) {
                f.feed(part);
            }
            f.finish();
        }
        let huge = vec![b'<'; 1 << 20];
        assert!(parse(&huge, false).unwrap().truncated);
    }

    fn frames(chunks: &[&[u8]]) -> Vec<(String, bool)> {
        let mut f = Framer::default();
        let mut out: Vec<_> = chunks.iter().flat_map(|c| f.feed(c)).collect();
        out.extend(f.finish().map(|b| (b, false)));
        out.into_iter().map(|(b, t)| (String::from_utf8(b).unwrap(), t)).collect()
    }

    #[test]
    fn frames_do_not_depend_on_the_chunks() {
        let stream = b"5 <1>ab<2>line one\r\n\n7 <3>a\nbc<4>7 apples\n2026 was a year\n6 <5>xyz<6>open end";
        let want = ["<1>ab", "<2>line one\r", "<3>a\nbc", "<4>7 apples", "2026 was a year", "<5>xyz", "<6>open end"];
        for size in 1..stream.len() {
            let chunks: Vec<&[u8]> = stream.chunks(size).collect();
            let got = frames(&chunks);
            assert_eq!(got.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), want, "chunks of {size}");
            assert!(got.iter().all(|f| !f.1));
        }
    }

    #[test]
    fn oversized_messages_are_cut_and_the_stream_goes_on() {
        let long = "x".repeat(3 * MAX_MESSAGE);
        let line = format!("<1>{long}\n<2>next\n");
        let counted = format!("{} <1>{long}9 <2>counte", long.len() + 3);
        for (stream, second) in [(line, "<2>next"), (counted, "<2>counte")] {
            for size in [1000, 100_000] {
                let got = frames(&stream.as_bytes().chunks(size).collect::<Vec<_>>());
                assert_eq!(got.len(), 2, "{second} {size}");
                assert_eq!((got[0].0.len(), got[0].1), (MAX_MESSAGE, true));
                assert_eq!(got[1], (second.to_string(), false));
            }
        }
        // a sender that never ends a line does not fill the memory
        let mut f = Framer::default();
        for _ in 0..1000 {
            f.feed(&[b'a'; 8192]);
            assert!(f.buf.len() <= 2 * MAX_MESSAGE);
        }
        // nor one that announces a message it does not send
        let mut f = Framer::default();
        f.feed(b"9999999 <1>");
        for _ in 0..1000 {
            f.feed(&[b'a'; 8192]);
            assert!(f.buf.len() <= 2 * MAX_MESSAGE);
        }
    }
}
