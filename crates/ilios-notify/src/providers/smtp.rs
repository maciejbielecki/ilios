//! E-mail over SMTP with a small built-in client (tokio + tokio-rustls/ring).
//!
//! `lettre` is not used: it is not in the workspace and its TLS features
//! would have to be audited for aws-lc/native-tls on every update. The client
//! implements exactly what notification delivery needs (RFC 5321):
//! greeting, EHLO, STARTTLS (mandatory when configured — no silent downgrade,
//! and buffered plaintext after STARTTLS is rejected to defeat command
//! injection), AUTH PLAIN / LOGIN, MAIL FROM, RCPT TO, DATA with
//! dot-stuffing, QUIT. The message is multipart/alternative (text + HTML,
//! UTF-8, base64 transfer encoding, RFC 2047 encoded headers).
//!
//! A refused recipient does not keep the message from the others. One refused
//! for now (4xx) is tried again within the same delivery, without those who
//! have the message; the delivery fails only when nobody accepted it.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use super::Channel;
use crate::config::{Cfg, FieldType, KindSpec, ca_field, field};
use crate::error::{DeliveryFailure, NotifyError, Redactor, snippet};
use crate::format::{render_html, render_plain, rfc2047_encode, severity_emoji, truncate_chars};
use crate::http::{ChannelOptions, ensure_crypto_provider};
use crate::model::{DeliveryReceipt, Notification, Refusal, Refusals};

pub(crate) fn spec() -> KindSpec {
    KindSpec {
        kind: "smtp",
        label: "E-mail (SMTP)",
        description: "Sends a text + HTML e-mail through an SMTP server.",
        fields: vec![
            field("host", FieldType::String, "SMTP server", "Host name or IP of the SMTP server.").required(),
            field(
                "port",
                FieldType::Integer { min: 1, max: 65535 },
                "Port",
                "587 for STARTTLS, 465 for implicit TLS, 25 for plain relays.",
            )
            .default(json!(587)),
            field(
                "security",
                FieldType::Enum(&["starttls", "tls", "none"]),
                "Connection security",
                "starttls: upgrade after connect (required, no downgrade); tls: implicit TLS (SMTPS); none: unencrypted.",
            )
            .default(json!("starttls")),
            field("username", FieldType::String, "Username", "Optional SMTP AUTH user name."),
            field("password", FieldType::String, "Password", "SMTP AUTH password.").secret(),
            field("from", FieldType::String, "From", "Sender, e.g. ILIOS <ilios@example.org>.").required().format("email"),
            field("to", FieldType::StringList, "To", "One or more recipient addresses.").required(),
            field("reply_to", FieldType::String, "Reply-To", "Optional Reply-To address.").format("email"),
            field("subject_prefix", FieldType::String, "Subject prefix", "Prepended to every subject.").default(json!("[ILIOS]")),
            field("helo_name", FieldType::String, "EHLO name", "Name announced in EHLO.").default(json!("localhost")),
            field(
                "allow_insecure_auth",
                FieldType::Boolean,
                "Allow password over unencrypted connection",
                "Only for trusted local relays: permits AUTH when security = none.",
            )
            .default(json!(false)),
            ca_field(),
        ],
        extra_schema: None,
    }
}

/// SMTP connection security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    StartTls,
    Tls,
    None,
}

/// An e-mail address with optional display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub addr: String,
}

impl Mailbox {
    /// Parse `addr@domain` or `Display Name <addr@domain>`.
    pub fn parse(s: &str) -> Result<Mailbox, NotifyError> {
        let s = s.trim();
        let bad = |why: &str| NotifyError::InvalidConfig(format!("invalid e-mail address {s:?}: {why}"));
        let (name, addr) = match (s.rfind('<'), s.ends_with('>')) {
            (Some(i), true) => {
                let name = s[..i].trim().trim_matches('"').trim();
                (if name.is_empty() { None } else { Some(name.to_string()) }, &s[i + 1..s.len() - 1])
            }
            _ => (None, s),
        };
        if let Some(n) = &name
            && n.chars().any(|c| c.is_control())
        {
            return Err(bad("control characters in display name"));
        }
        let addr = addr.trim();
        let (local, domain) = addr.rsplit_once('@').ok_or_else(|| bad("missing @"))?;
        if local.is_empty() || domain.is_empty() || addr.len() > 254 {
            return Err(bad("empty local part or domain"));
        }
        let ok_char = |c: char| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '(' | ')' | ',' | ';' | ':' | '\\' | '"' | '[' | ']');
        if !local.chars().all(|c| ok_char(c) || c == '@')
            || local.contains('@')
            || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            return Err(bad("unsupported characters (ASCII addresses only)"));
        }
        Ok(Mailbox { name, addr: addr.to_string() })
    }

    /// Header form: `=?UTF-8?B?…?= <addr>` / `"Name" <addr>` / `addr`.
    pub fn header(&self) -> String {
        match &self.name {
            None => self.addr.clone(),
            Some(n) if n.is_ascii() => format!("\"{}\" <{}>", n.replace(['"', '\\'], ""), self.addr),
            Some(n) => format!("{} <{}>", rfc2047_encode(n), self.addr),
        }
    }
}

/// SMTP channel.
pub struct SmtpChannel {
    host: String,
    port: u16,
    security: Security,
    credentials: Option<(String, String)>,
    from: Mailbox,
    to: Vec<Mailbox>,
    reply_to: Option<Mailbox>,
    subject_prefix: String,
    helo: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    redactor: Redactor,
    opts: ChannelOptions,
}

impl SmtpChannel {
    pub fn from_config(config: &Value, opts: &ChannelOptions) -> Result<Self, NotifyError> {
        let spec = spec();
        let c = Cfg::new(&spec, config)?;
        let host = c.req_str("host")?;
        if host.chars().any(|ch| ch.is_whitespace() || ch == '/' || ch == '@') {
            return Err(NotifyError::InvalidConfig("host must be a host name or IP address".into()));
        }
        let port = u16::try_from(c.int("port").unwrap_or(587)).map_err(|_| NotifyError::InvalidConfig("port out of range".into()))?;
        let security = match c.str("security").as_deref() {
            Some("tls") => Security::Tls,
            Some("none") => Security::None,
            _ => Security::StartTls,
        };
        let credentials = match (c.str("username"), c.raw_str("password")) {
            (Some(u), Some(p)) => Some((u, p)),
            (Some(_), None) => return Err(NotifyError::InvalidConfig("password is required with username".into())),
            (None, Some(_)) => return Err(NotifyError::InvalidConfig("username is required with password".into())),
            (None, None) => None,
        };
        if credentials.is_some() && security == Security::None && !c.bool("allow_insecure_auth") {
            return Err(NotifyError::InvalidConfig(
                "refusing to send a password over an unencrypted connection; use starttls/tls or set allow_insecure_auth".into(),
            ));
        }
        let to = c.list("to").iter().map(|s| Mailbox::parse(s)).collect::<Result<Vec<_>, _>>()?;
        if to.is_empty() {
            return Err(NotifyError::InvalidConfig("to needs at least one recipient".into()));
        }
        if to.len() > 100 {
            return Err(NotifyError::InvalidConfig("at most 100 recipients".into()));
        }
        let helo = c.req_str("helo_name")?;
        if !helo.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '[' | ']' | ':')) {
            return Err(NotifyError::InvalidConfig("helo_name contains invalid characters".into()));
        }
        let subject_prefix: String = c.str("subject_prefix").unwrap_or_default().chars().filter(|ch| !ch.is_control()).collect();
        let tls = if security == Security::None { None } else { Some(tls_config(c.raw_str("tls_ca_pem").as_deref())?) };
        let mut redactor = Redactor::default();
        if let Some((u, p)) = &credentials {
            redactor.add(p);
            let b64 = base64::engine::general_purpose::STANDARD;
            redactor.add(&b64.encode(format!("\0{u}\0{p}")));
            redactor.add(&b64.encode(p));
        }
        Ok(SmtpChannel {
            host,
            port,
            security,
            credentials,
            from: Mailbox::parse(&c.req_str("from")?)?,
            to,
            reply_to: c.str("reply_to").map(|r| Mailbox::parse(&r)).transpose()?,
            subject_prefix,
            helo,
            tls,
            redactor,
            opts: opts.clone(),
        })
    }

    /// The complete RFC 5322 message (CRLF line endings, before dot-stuffing).
    pub fn message(&self, n: &Notification) -> String {
        let boundary = format!("=_ilios_{}", uuid::Uuid::new_v4().simple());
        let subject = format!(
            "{}{}{} {}",
            self.subject_prefix,
            if self.subject_prefix.is_empty() { "" } else { " " },
            severity_emoji(n.severity),
            truncate_chars(&n.subject(), 200)
        );
        let domain = self.from.addr.rsplit_once('@').map(|(_, d)| d).unwrap_or("localhost");
        let mut h = String::new();
        let mut push = |k: &str, v: &str| {
            h.push_str(k);
            h.push_str(": ");
            h.push_str(v);
            h.push_str("\r\n");
        };
        push("Date", &n.ts.to_rfc2822());
        push("From", &self.from.header());
        push("To", &self.to.iter().map(Mailbox::header).collect::<Vec<_>>().join(", "));
        if let Some(r) = &self.reply_to {
            push("Reply-To", &r.header());
        }
        push("Subject", &rfc2047_encode(&subject).replace(" =?", "\r\n =?"));
        push("Message-ID", &format!("<{}.{}@{}>", n.id.simple(), uuid::Uuid::new_v4().simple(), domain));
        push("MIME-Version", "1.0");
        push("Auto-Submitted", "auto-generated");
        push("X-Ilios-Notification-Id", &n.id.to_string());
        push("X-Ilios-Trigger", n.trigger.as_str());
        push("X-Ilios-Severity", n.severity.as_str());
        push("Content-Type", &format!("multipart/alternative; boundary=\"{boundary}\""));
        let mut m = h;
        m.push_str("\r\nThis is a multi-part message in MIME format.\r\n");
        for (ctype, content) in [("text/plain", render_plain(n)), ("text/html", render_html(n, true))] {
            m.push_str(&format!("\r\n--{boundary}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"));
            m.push_str(&base64_lines(content.as_bytes()));
        }
        m.push_str(&format!("\r\n--{boundary}--\r\n"));
        m
    }

    /// One mail transaction for `to`. Recipients the server refuses do not
    /// stop it for the others.
    async fn deliver_once(&self, n: &Notification, to: &[&Mailbox]) -> Result<Transaction, SmtpFailure> {
        self.opts.address_policy.check_host(&self.host, self.port).await.map_err(SmtpFailure::Fatal)?;
        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| SmtpFailure::Retry(NotifyError::Unreachable(format!("connect {}:{}: {e}", self.host, self.port))))?;
        let _ = tcp.set_nodelay(true);
        let io: Box<dyn Io> = match self.security {
            Security::Tls => Box::new(self.tls_wrap(Box::new(tcp)).await?),
            _ => Box::new(tcp),
        };
        let mut s = Session { r: BufReader::new(io) };
        s.expect(&[220], Stage::Greeting).await?;
        let mut caps = s.ehlo(&self.helo).await?;
        if self.security == Security::StartTls {
            if !caps.iter().any(|c| c.eq_ignore_ascii_case("STARTTLS")) {
                return Err(SmtpFailure::Fatal(NotifyError::Rejected {
                    status: 0,
                    body_snippet: "server does not offer STARTTLS (security = starttls requires it)".into(),
                }));
            }
            s.cmd("STARTTLS", &[220], Stage::StartTls).await?;
            if !s.r.buffer().is_empty() {
                return Err(SmtpFailure::Fatal(NotifyError::Rejected {
                    status: 0,
                    body_snippet: "server sent data after STARTTLS before the TLS handshake (possible injection)".into(),
                }));
            }
            let plain = s.r.into_inner();
            s = Session { r: BufReader::new(Box::new(self.tls_wrap(plain).await?)) };
            caps = s.ehlo(&self.helo).await?;
        }
        if let Some((user, pass)) = &self.credentials {
            let auth_line = caps.iter().find(|c| c.to_ascii_uppercase().starts_with("AUTH")).cloned().unwrap_or_default();
            let mechs: Vec<String> = auth_line.split_whitespace().skip(1).map(|m| m.to_ascii_uppercase()).collect();
            let b64 = base64::engine::general_purpose::STANDARD;
            if mechs.iter().any(|m| m == "PLAIN") {
                let token = b64.encode(format!("\0{user}\0{pass}"));
                s.cmd(&format!("AUTH PLAIN {token}"), &[235], Stage::Auth).await?;
            } else if mechs.iter().any(|m| m == "LOGIN") {
                s.cmd("AUTH LOGIN", &[334], Stage::Auth).await?;
                s.cmd(&b64.encode(user), &[334], Stage::Auth).await?;
                s.cmd(&b64.encode(pass), &[235], Stage::Auth).await?;
            } else {
                return Err(SmtpFailure::Fatal(NotifyError::Auth {
                    detail: format!("server offers no supported AUTH mechanism (PLAIN/LOGIN); advertised: {auth_line:?}"),
                }));
            }
        }
        s.cmd(&format!("MAIL FROM:<{}>", self.from.addr), &[250], Stage::Envelope).await?;
        let mut refused = Vec::new();
        for (i, rcpt) in to.iter().enumerate() {
            s.write(format!("RCPT TO:<{}>\r\n", rcpt.addr).as_bytes()).await?;
            let r = s.read_reply().await?;
            match r.code {
                250 | 251 => {}
                // the server closes the connection: this is not about the recipient
                421 => return Err(classify_reply(&r, Stage::Envelope)),
                _ => refused.push(Declined { index: i, reply: snippet(&r.text()), failure: classify_reply(&r, Stage::Envelope) }),
            }
        }
        if refused.len() == to.len() {
            return Ok(Transaction { accepted: None, refused });
        }
        s.cmd("DATA", &[354], Stage::Envelope).await?;
        let data = dot_stuff(&self.message(n));
        s.write(data.as_bytes()).await?;
        let reply = s.cmd(".", &[250], Stage::Data).await?;
        Ok(Transaction { accepted: Some((s, reply.text())), refused })
    }

    async fn tls_wrap(&self, io: Box<dyn Io>) -> Result<tokio_rustls::client::TlsStream<Box<dyn Io>>, SmtpFailure> {
        let cfg = self.tls.clone().ok_or_else(|| SmtpFailure::Fatal(NotifyError::InvalidConfig("TLS not configured".into())))?;
        let name = rustls::pki_types::ServerName::try_from(self.host.clone())
            .map_err(|_| SmtpFailure::Fatal(NotifyError::InvalidConfig(format!("invalid TLS server name {:?}", self.host))))?;
        tokio_rustls::TlsConnector::from(cfg)
            .connect(name, io)
            .await
            .map_err(|e| SmtpFailure::Fatal(NotifyError::Unreachable(format!("TLS handshake with {} failed: {e}", self.host))))
    }
}

/// rustls client configuration (ring provider). With a custom CA bundle only
/// those roots are trusted; otherwise the OS trust store (platform verifier).
fn tls_config(ca_pem: Option<&str>) -> Result<Arc<rustls::ClientConfig>, NotifyError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    ensure_crypto_provider();
    let provider = Arc::new(crate::http::ring_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| NotifyError::InvalidConfig(format!("TLS setup: {e}")))?;
    let cfg = match ca_pem.filter(|p| !p.trim().is_empty()) {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|e| NotifyError::InvalidConfig(format!("tls_ca_pem: {e}")))?;
                roots.add(cert).map_err(|e| NotifyError::InvalidConfig(format!("tls_ca_pem: {e}")))?;
            }
            if roots.is_empty() {
                return Err(NotifyError::InvalidConfig("tls_ca_pem contains no certificate".into()));
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        None => {
            let verifier = rustls_platform_verifier::Verifier::new(provider)
                .map_err(|e| NotifyError::InvalidConfig(format!("TLS trust store: {e}")))?;
            builder.dangerous().with_custom_certificate_verifier(Arc::new(verifier)).with_no_client_auth()
        }
    };
    Ok(Arc::new(cfg))
}

/// Base64 in 76-character CRLF-terminated lines.
fn base64_lines(data: &[u8]) -> String {
    let enc = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(enc.len() + enc.len() / 76 * 2 + 2);
    for chunk in enc.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

/// Normalise line endings to CRLF and double leading dots (RFC 5321 §4.5.2).
/// The returned text ends with CRLF; the terminating `.` line is sent separately.
pub fn dot_stuff(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 16);
    let normalized = msg.replace("\r\n", "\n");
    let trimmed = normalized.strip_suffix('\n').unwrap_or(&normalized);
    for line in trimmed.split('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line.trim_end_matches('\r'));
        out.push_str("\r\n");
    }
    out
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Greeting,
    Ehlo,
    StartTls,
    Auth,
    Envelope,
    Data,
    Quit,
}

enum SmtpFailure {
    /// Worth another attempt (network trouble, 4xx transient reply).
    Retry(NotifyError),
    Fatal(NotifyError),
}

impl From<SmtpFailure> for NotifyError {
    fn from(f: SmtpFailure) -> Self {
        match f {
            SmtpFailure::Retry(e) | SmtpFailure::Fatal(e) => e,
        }
    }
}

/// What became of one mail transaction.
struct Transaction {
    /// The session (still open) and the reply to the message, unless every
    /// recipient was refused.
    accepted: Option<(Session, String)>,
    refused: Vec<Declined>,
}

/// A recipient the server did not accept.
struct Declined {
    /// Position in the list given to `deliver_once`.
    index: usize,
    reply: String,
    failure: SmtpFailure,
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        format!("{} {}", self.code, self.lines.join(" / "))
    }
}

const MAX_LINE: u64 = 4096;
const MAX_REPLY_LINES: usize = 128;

/// How long the goodbye may take. The message is delivered by then.
const QUIT_TIMEOUT: Duration = Duration::from_secs(2);

struct Session {
    r: BufReader<Box<dyn Io>>,
}

impl Session {
    async fn write(&mut self, data: &[u8]) -> Result<(), SmtpFailure> {
        let w = self.r.get_mut();
        w.write_all(data).await.map_err(io_err)?;
        w.flush().await.map_err(io_err)
    }

    async fn read_reply(&mut self) -> Result<Reply, SmtpFailure> {
        let mut lines = Vec::new();
        loop {
            let mut buf = Vec::new();
            let n = (&mut self.r).take(MAX_LINE).read_until(b'\n', &mut buf).await.map_err(io_err)?;
            if n == 0 {
                return Err(SmtpFailure::Retry(NotifyError::Unreachable("connection closed by SMTP server".into())));
            }
            let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
            let bytes = line.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
                return Err(SmtpFailure::Fatal(NotifyError::Rejected {
                    status: 0,
                    body_snippet: snippet(&format!("malformed SMTP reply: {line}")),
                }));
            }
            let code = line[..3].parse::<u16>().unwrap_or(0);
            let more = bytes.get(3) == Some(&b'-');
            lines.push(line.get(4..).unwrap_or("").to_string());
            if !more {
                return Ok(Reply { code, lines });
            }
            if lines.len() >= MAX_REPLY_LINES {
                return Err(SmtpFailure::Fatal(NotifyError::Rejected { status: code, body_snippet: "SMTP reply too long".into() }));
            }
        }
    }

    async fn expect(&mut self, ok: &[u16], stage: Stage) -> Result<Reply, SmtpFailure> {
        let r = self.read_reply().await?;
        if ok.contains(&r.code) {
            return Ok(r);
        }
        Err(classify_reply(&r, stage))
    }

    async fn cmd(&mut self, line: &str, ok: &[u16], stage: Stage) -> Result<Reply, SmtpFailure> {
        self.write(format!("{line}\r\n").as_bytes()).await?;
        self.expect(ok, stage).await
    }

    async fn ehlo(&mut self, helo: &str) -> Result<Vec<String>, SmtpFailure> {
        let r = self.cmd(&format!("EHLO {helo}"), &[250], Stage::Ehlo).await?;
        Ok(r.lines.into_iter().skip(1).collect())
    }
}

fn io_err(e: std::io::Error) -> SmtpFailure {
    SmtpFailure::Retry(NotifyError::Unreachable(format!("SMTP connection error: {e}")))
}

fn classify_reply(r: &Reply, stage: Stage) -> SmtpFailure {
    let detail = snippet(&r.text());
    let rejected = NotifyError::Rejected { status: r.code, body_snippet: detail.clone() };
    match (stage, r.code) {
        (_, 530 | 534 | 535 | 538) | (Stage::Auth, 500..=599) => SmtpFailure::Fatal(NotifyError::Auth { detail }),
        (_, 400..=499) => SmtpFailure::Retry(rejected),
        _ => SmtpFailure::Fatal(rejected),
    }
}

#[async_trait]
impl Channel for SmtpChannel {
    fn kind(&self) -> &'static str {
        "smtp"
    }

    async fn deliver(&self, n: &Notification) -> Result<DeliveryReceipt, DeliveryFailure> {
        self.deliver_among(n, self.to.iter().collect(), false).await
    }

    async fn deliver_to(&self, n: &Notification, recipients: &[String]) -> Result<DeliveryReceipt, DeliveryFailure> {
        self.deliver_among(n, self.to.iter().filter(|m| recipients.contains(&m.addr)).collect(), true).await
    }
}

impl SmtpChannel {
    /// Deliver to `open`. `others_have_it`: being refused is no failure of
    /// the message then.
    async fn deliver_among(
        &self,
        n: &Notification,
        mut open: Vec<&Mailbox>,
        others_have_it: bool,
    ) -> Result<DeliveryReceipt, DeliveryFailure> {
        let total = open.len();
        let receipt = |attempts: u32, reply: Option<String>, list: Vec<Refusal>| {
            let refusals = Refusals { total, list };
            let provider_message_id = reply.map(|r| self.redactor.redact(&truncate_chars(&r, 200)));
            DeliveryReceipt { attempts, detail: refusals.to_string(), refusals, provider_message_id }
        };
        if open.is_empty() {
            return Ok(receipt(0, None, Vec::new()));
        }
        let mut attempt = 1u32;
        // `open` holds the recipients that still need the message. One that was
        // accepted never returns to it: a repetition is for the others only.
        let mut delivered = 0usize;
        // the last attempt got as far as asking for the recipients
        let mut asked;
        let mut reply = None;
        // address and last answer of the recipients without the message
        let mut refused: BTreeMap<&str, String> = BTreeMap::new();
        loop {
            asked = false;
            let failure = match tokio::time::timeout(self.opts.timeout, self.deliver_once(n, &open)).await {
                Err(_) => Some(SmtpFailure::Retry(NotifyError::Timeout)),
                Ok(Err(f)) => Some(f),
                Ok(Ok(t)) => {
                    asked = true;
                    if let Some((mut session, text)) = t.accepted {
                        delivered += open.len() - t.refused.len();
                        open.iter().for_each(|m| drop(refused.remove(m.addr.as_str())));
                        reply.get_or_insert(text);
                        // The reply to the message decided; whatever happens to QUIT changes nothing.
                        let _ = tokio::time::timeout(QUIT_TIMEOUT, session.cmd("QUIT", &[221], Stage::Quit)).await;
                    }
                    let mut waiting = Vec::new();
                    let mut failure = None;
                    for r in t.refused {
                        let to = open[r.index];
                        refused.insert(&to.addr, self.redactor.redact(&r.reply));
                        let transient = matches!(r.failure, SmtpFailure::Retry(_));
                        if transient {
                            waiting.push(to);
                        }
                        if failure.is_none() || (transient && !matches!(failure, Some(SmtpFailure::Retry(_)))) {
                            failure = Some(r.failure);
                        }
                    }
                    open = waiting;
                    failure
                }
            };
            let (pause, err) = match failure {
                None => (None, None),
                Some(SmtpFailure::Fatal(e)) => (None, Some(self.redactor.redact_error(e))),
                Some(SmtpFailure::Retry(e)) => {
                    let err = self.redactor.redact_error(e);
                    // SMTP 4xx replies are transient by definition even though the shared
                    // HTTP-oriented classification would not retry a "4xx" status.
                    let probe = if err.is_transient() { err.clone() } else { NotifyError::Unreachable(String::new()) };
                    (self.opts.retry.delay_before(attempt + 1, &probe), Some(err))
                }
            };
            if let Some(d) = pause {
                tracing::debug!(attempt, error = ?err, "smtp delivery retry");
                tokio::time::sleep(d).await;
                attempt += 1;
                continue;
            }
            return match err {
                Some(error) if delivered == 0 && !(others_have_it && asked) => Err(DeliveryFailure { error, attempts: attempt }),
                _ => {
                    // Failing here would send the message again to those who have it.
                    let list = refused
                        .into_iter()
                        .map(|(a, reply)| Refusal { recipient: a.into(), reply, temporary: open.iter().any(|m| m.addr == a) })
                        .collect();
                    let r = receipt(attempt, reply, list);
                    if !r.refusals.list.is_empty() {
                        tracing::warn!(host = %self.host, "the mail server refused recipients of a notification: {}", r.detail);
                    }
                    Ok(r)
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_parsing() {
        assert_eq!(Mailbox::parse("a@b.c").unwrap().addr, "a@b.c");
        let m = Mailbox::parse("ILIOS Alerts <alerts@example.org>").unwrap();
        assert_eq!(m.name.as_deref(), Some("ILIOS Alerts"));
        assert_eq!(m.header(), "\"ILIOS Alerts\" <alerts@example.org>");
        assert!(Mailbox::parse("x\r\nBcc: evil@x.y").is_err());
        assert!(Mailbox::parse("no-at").is_err());
        assert!(Mailbox::parse("a b@c.d").is_err());
        assert!(Mailbox::parse("Zoë <z@x.y>").unwrap().header().starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn dot_stuffing() {
        assert_eq!(dot_stuff("a\n.b\r\n..c\n"), "a\r\n..b\r\n...c\r\n");
        assert_eq!(dot_stuff("."), "..\r\n");
    }
}
