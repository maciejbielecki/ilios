//! SMTP provider against an in-process mock SMTP server (plain, STARTTLS with
//! a test CA, implicit TLS): full dialogue, AUTH, MIME message, errors.

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use common::{fast_opts, sample};
use ilios_notify::{ChannelOptions, NotifyError, RetryPolicy, build_channel_with};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone, Default)]
struct Script {
    starttls: bool,
    implicit_tls: bool,
    /// Advertised AUTH mechanisms ("" = no AUTH extension).
    auth: &'static str,
    fail_auth: bool,
    /// Answer the first connection's RCPT with 451.
    transient_rcpt_first: bool,
    /// Replies to RCPT by connection (the last one stays) for addresses that contain the text.
    rcpt: &'static [(&'static str, &'static [&'static str])],
    /// Never answer QUIT.
    silent_quit: bool,
}

struct SmtpMock {
    port: u16,
    /// Client lines per connection (DATA content excluded).
    log: Arc<Mutex<Vec<Vec<String>>>>,
    messages: Arc<Mutex<Vec<String>>>,
    ca_pem: String,
}

fn tls_material() -> (String, Arc<rustls::ServerConfig>) {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap().signed_by(&leaf_key, &ca).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ilios_notify::http::ring_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    (ca.pem(), Arc::new(cfg))
}

impl SmtpMock {
    async fn start(script: Script) -> SmtpMock {
        let (ca_pem, tls) = tls_material();
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let messages = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicU32::new(0));
        let (l2, m2) = (log.clone(), messages.clone());
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else { return };
                let n = conns.fetch_add(1, Ordering::SeqCst) + 1;
                let (script, acceptor, log, messages) = (script.clone(), acceptor.clone(), l2.clone(), m2.clone());
                let idx = {
                    let mut g = log.lock().unwrap();
                    g.push(Vec::new());
                    g.len() - 1
                };
                tokio::spawn(async move {
                    let _ = session(sock, n, idx, script, acceptor, log, messages).await;
                });
            }
        });
        SmtpMock { port, log, messages, ca_pem }
    }

    fn conversation(&self, conn: usize) -> Vec<String> {
        self.log.lock().unwrap()[conn].clone()
    }
}

async fn session(
    sock: tokio::net::TcpStream,
    conn_no: u32,
    idx: usize,
    s: Script,
    acceptor: tokio_rustls::TlsAcceptor,
    log: Arc<Mutex<Vec<Vec<String>>>>,
    messages: Arc<Mutex<Vec<String>>>,
) -> std::io::Result<()> {
    let mut tls_active = s.implicit_tls;
    let io: Box<dyn Io> = if s.implicit_tls { Box::new(acceptor.accept(sock).await?) } else { Box::new(sock) };
    let mut r = BufReader::new(io);
    async fn say(r: &mut BufReader<Box<dyn Io>>, text: &str) -> std::io::Result<()> {
        r.get_mut().write_all(text.as_bytes()).await?;
        r.get_mut().flush().await
    }
    async fn line(r: &mut BufReader<Box<dyn Io>>) -> std::io::Result<Option<String>> {
        let mut l = String::new();
        if r.read_line(&mut l).await? == 0 {
            return Ok(None);
        }
        Ok(Some(l.trim_end_matches(['\r', '\n']).to_string()))
    }
    let push = |l: &str| log.lock().unwrap()[idx].push(l.to_string());
    say(&mut r, "220 mock.test ESMTP ready\r\n").await?;
    while let Some(cmd) = line(&mut r).await? {
        push(&cmd);
        let up = cmd.to_ascii_uppercase();
        if up.starts_with("EHLO") {
            let mut caps = vec!["mock.test greets you".to_string()];
            if s.starttls && !tls_active {
                caps.push("STARTTLS".into());
            }
            if !s.auth.is_empty() && (tls_active || !s.starttls) {
                caps.push(format!("AUTH {}", s.auth));
            }
            caps.push("8BITMIME".into());
            let n = caps.len();
            let text: String = caps.iter().enumerate().map(|(i, c)| format!("250{}{c}\r\n", if i + 1 == n { ' ' } else { '-' })).collect();
            say(&mut r, &text).await?;
        } else if up == "STARTTLS" {
            say(&mut r, "220 2.0.0 Ready to start TLS\r\n").await?;
            let plain = r.into_inner();
            r = BufReader::new(Box::new(acceptor.accept(plain).await?));
            tls_active = true;
        } else if up.starts_with("AUTH PLAIN") {
            say(
                &mut r,
                if s.fail_auth { "535 5.7.8 Authentication credentials invalid\r\n" } else { "235 2.7.0 Authentication successful\r\n" },
            )
            .await?;
        } else if up == "AUTH LOGIN" {
            say(&mut r, "334 VXNlcm5hbWU6\r\n").await?;
            let u = line(&mut r).await?.unwrap_or_default();
            push(&u);
            say(&mut r, "334 UGFzc3dvcmQ6\r\n").await?;
            let p = line(&mut r).await?.unwrap_or_default();
            push(&p);
            say(
                &mut r,
                if s.fail_auth { "535 5.7.8 Authentication credentials invalid\r\n" } else { "235 2.7.0 Authentication successful\r\n" },
            )
            .await?;
        } else if up.starts_with("MAIL FROM:") {
            say(&mut r, "250 2.1.0 Ok\r\n").await?;
        } else if up.starts_with("RCPT TO:") {
            if let Some((_, replies)) = s.rcpt.iter().find(|(who, _)| cmd.contains(who)) {
                say(&mut r, &format!("{}\r\n", replies[(conn_no as usize - 1).min(replies.len() - 1)])).await?;
            } else if s.transient_rcpt_first && conn_no == 1 {
                say(&mut r, "451 4.3.0 Temporary lookup failure\r\n").await?;
            } else {
                say(&mut r, "250 2.1.5 Ok\r\n").await?;
            }
        } else if up == "DATA" {
            say(&mut r, "354 End data with <CR><LF>.<CR><LF>\r\n").await?;
            let mut data = String::new();
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).await? == 0 {
                    return Ok(());
                }
                if l == ".\r\n" {
                    break;
                }
                data.push_str(&l);
            }
            messages.lock().unwrap().push(data);
            push("<DATA>");
            say(&mut r, "250 2.0.0 Ok: queued as MOCK123\r\n").await?;
        } else if up == "QUIT" {
            if s.silent_quit {
                std::future::pending::<()>().await;
            }
            say(&mut r, "221 2.0.0 Bye\r\n").await?;
            return Ok(());
        } else {
            say(&mut r, "500 5.5.2 unrecognized\r\n").await?;
        }
    }
    Ok(())
}

fn cfg(m: &SmtpMock, security: &str, extra: Value) -> Value {
    let mut c = json!({
        "host": "127.0.0.1",
        "port": m.port,
        "security": security,
        "from": "ILIOS Alerts <alerts@ilios.test>",
        "to": ["ops@ilios.test", "Zoë Admin <zoe@ilios.test>"],
        "reply_to": "noc@ilios.test",
        "helo_name": "ilios.test",
        "tls_ca_pem": m.ca_pem,
    });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

/// Split the MIME message and decode both base64 parts.
fn decode_parts(msg: &str) -> (String, String, String) {
    let (headers, body) = msg.split_once("\r\n\r\n").unwrap();
    let boundary = headers.split("boundary=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let parts: Vec<&str> = body.split(&format!("--{boundary}")).collect();
    let dec = |p: &str| {
        let (_, b64) = p.split_once("\r\n\r\n").unwrap();
        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(clean).unwrap()).unwrap()
    };
    assert!(parts[1].contains("Content-Type: text/plain; charset=utf-8"));
    assert!(parts[2].contains("Content-Type: text/html; charset=utf-8"));
    assert!(parts[3].starts_with("--"), "closing boundary");
    (headers.to_string(), dec(parts[1]), dec(parts[2]))
}

#[tokio::test]
async fn plain_session_with_auth_plain_full_dialogue_and_mime() {
    let m = SmtpMock::start(Script { auth: "PLAIN LOGIN", ..Script::default() }).await;
    let c = cfg(&m, "none", json!({"username": "ilios", "password": "smtp-pw-secret", "allow_insecure_auth": true}));
    let r = build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 1);
    assert_eq!(r.provider_message_id.as_deref(), Some("250 2.0.0 Ok: queued as MOCK123"));
    let plain = base64::engine::general_purpose::STANDARD.encode("\0ilios\0smtp-pw-secret");
    assert_eq!(
        m.conversation(0),
        vec![
            "EHLO ilios.test".to_string(),
            format!("AUTH PLAIN {plain}"),
            "MAIL FROM:<alerts@ilios.test>".into(),
            "RCPT TO:<ops@ilios.test>".into(),
            "RCPT TO:<zoe@ilios.test>".into(),
            "DATA".into(),
            "<DATA>".into(),
            "QUIT".into(),
        ]
    );
    let msg = m.messages.lock().unwrap()[0].clone();
    assert!(msg.lines().all(|l| l.len() <= 998), "line length limit");
    assert!(!msg.replace("\r\n", "").contains('\n'), "CRLF only");
    let (headers, text, html) = decode_parts(&msg);
    assert!(headers.contains("From: \"ILIOS Alerts\" <alerts@ilios.test>\r\n"), "{headers}");
    assert!(headers.contains("To: ops@ilios.test, =?UTF-8?B?"), "{headers}");
    assert!(headers.contains("Reply-To: noc@ilios.test\r\n"));
    assert!(headers.contains("Subject: =?UTF-8?B?"), "non-ASCII subject is encoded: {headers}");
    assert!(headers.contains("MIME-Version: 1.0\r\n"));
    assert!(headers.contains("Auto-Submitted: auto-generated\r\n"));
    assert!(headers.contains("X-Ilios-Severity: high\r\n"));
    assert!(headers.contains("Message-ID: <") && headers.contains("@ilios.test>"));
    assert!(headers.contains("Content-Type: multipart/alternative; boundary="));
    // Subject decodes to the expected text.
    let subj_line: String = headers
        .split("\r\n")
        .skip_while(|l| !l.starts_with("Subject:"))
        .take_while(|l| l.starts_with("Subject:") || l.starts_with(' '))
        .collect::<Vec<_>>()
        .join("");
    let decoded: String = subj_line
        .trim_start_matches("Subject: ")
        .split_whitespace()
        .map(|w| {
            let b = w.trim_start_matches("=?UTF-8?B?").trim_end_matches("?=");
            String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b).unwrap()).unwrap()
        })
        .collect();
    assert!(decoded.starts_with("[ILIOS] "), "{decoded}");
    assert!(decoded.ends_with("[HIGH] INC-000042 · SSH brute force <script>"), "{decoded}");
    assert!(text.contains("42 failed logins & <b>bold?</b>"), "plain part is verbatim: {text}");
    assert!(text.contains("Open in ILIOS: https://ilios.example.org/incidents/INC-000042"));
    assert!(html.contains("SSH brute force &lt;script&gt;"));
    assert!(html.contains("&lt;b&gt;bold?&lt;/b&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("<a href=\"https://ilios.example.org/incidents/INC-000042\">"));
}

#[tokio::test]
async fn starttls_then_auth_login() {
    ilios_notify::ensure_crypto_provider();
    let m = SmtpMock::start(Script { starttls: true, auth: "LOGIN", ..Script::default() }).await;
    let c = cfg(&m, "starttls", json!({"username": "ilios", "password": "smtp-pw-secret"}));
    build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    assert_eq!(
        m.conversation(0),
        vec![
            "EHLO ilios.test".to_string(),
            "STARTTLS".into(),
            "EHLO ilios.test".into(),
            "AUTH LOGIN".into(),
            b64("ilios"),
            b64("smtp-pw-secret"),
            "MAIL FROM:<alerts@ilios.test>".into(),
            "RCPT TO:<ops@ilios.test>".into(),
            "RCPT TO:<zoe@ilios.test>".into(),
            "DATA".into(),
            "<DATA>".into(),
            "QUIT".into(),
        ]
    );
    assert_eq!(m.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn implicit_tls_without_auth() {
    let m = SmtpMock::start(Script { implicit_tls: true, ..Script::default() }).await;
    let c = cfg(&m, "tls", json!({}));
    build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(m.conversation(0)[0], "EHLO ilios.test");
    assert_eq!(m.conversation(0)[1], "MAIL FROM:<alerts@ilios.test>");
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let m = SmtpMock::start(Script { implicit_tls: true, ..Script::default() }).await;
    let other = SmtpMock::start(Script::default()).await; // different CA
    let mut c = cfg(&m, "tls", json!({}));
    c["tls_ca_pem"] = json!(other.ca_pem);
    let opts = ChannelOptions { retry: RetryPolicy::none(), ..fast_opts() };
    let e = build_channel_with("smtp", &c, &opts).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Unreachable(ref s) if s.contains("TLS")), "{e:?}");
}

#[tokio::test]
async fn starttls_required_but_not_offered() {
    let m = SmtpMock::start(Script { starttls: false, auth: "PLAIN", ..Script::default() }).await;
    let c = cfg(&m, "starttls", json!({"username": "u", "password": "smtp-pw-secret"}));
    let f = build_channel_with("smtp", &c, &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert_eq!(f.attempts, 1, "not retried");
    assert!(f.to_string().contains("STARTTLS"), "{f}");
    assert_eq!(m.conversation(0), vec!["EHLO ilios.test".to_string()], "no AUTH/MAIL over plaintext");
}

#[tokio::test]
async fn auth_failure_is_auth_error_without_password() {
    let m = SmtpMock::start(Script { auth: "PLAIN", fail_auth: true, ..Script::default() }).await;
    let c = cfg(&m, "none", json!({"username": "ilios", "password": "smtp-pw-secret", "allow_insecure_auth": true}));
    let f = build_channel_with("smtp", &c, &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::Auth { .. }), "{:?}", f.error);
    assert_eq!(f.attempts, 1);
    let plain = base64::engine::general_purpose::STANDARD.encode("\0ilios\0smtp-pw-secret");
    for t in [f.to_string(), format!("{f:?}")] {
        assert!(!t.contains("smtp-pw-secret") && !t.contains(&plain), "{t}");
    }
}

#[tokio::test]
async fn transient_4xx_is_retried_on_a_new_connection() {
    let m = SmtpMock::start(Script { transient_rcpt_first: true, ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let r = build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 2);
    assert_eq!(m.messages.lock().unwrap().len(), 1);
    assert!(!m.conversation(0).contains(&"DATA".to_string()));
}

const UNKNOWN: &str = "550 5.1.1 No such user";
const LATER: &str = "451 4.7.1 Greylisted, try again later";

#[tokio::test]
async fn a_refused_recipient_does_not_stop_the_others() {
    let m = SmtpMock::start(Script { rcpt: &[("ops@", &[UNKNOWN])], ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let r = build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 1);
    assert_eq!(r.detail, "accepted for 1 of 2 recipient(s); refused: ops@ilios.test (550 5.1.1 No such user)");
    assert!(r.refusals.open().is_empty() && r.refusals.list.len() == 1, "for good: {r:?}");
    assert_eq!(m.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn it_fails_when_every_recipient_is_refused() {
    let m = SmtpMock::start(Script { rcpt: &[("@ilios.test", &[UNKNOWN])], ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let f = build_channel_with("smtp", &c, &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::Rejected { status: 550, .. }), "{:?}", f.error);
    assert_eq!(f.attempts, 1, "permanent");
    assert!(!m.conversation(0).contains(&"DATA".to_string()));
    // one for good and one for now: it is worth trying again, and the error says so
    let m = SmtpMock::start(Script { rcpt: &[("ops@", &[UNKNOWN]), ("zoe@", &[LATER])], ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let f = build_channel_with("smtp", &c, &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::Rejected { status: 451, .. }), "{:?}", f.error);
    assert!(f.attempts > 1);
    assert!(!m.conversation(1).iter().any(|l| l.contains("ops@")), "the answer for ops was final: {:?}", m.conversation(1));
}

#[tokio::test]
async fn a_postponed_recipient_is_tried_again_without_the_others() {
    let m = SmtpMock::start(Script { rcpt: &[("zoe@", &[LATER, "250 2.1.5 Ok"])], ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let r = build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!((r.attempts, r.detail.as_str()), (2, "accepted for 2 of 2 recipient(s)"));
    assert!(r.refusals.list.is_empty());
    let rcpt = |i: usize| m.conversation(i).into_iter().filter(|l| l.starts_with("RCPT")).collect::<Vec<_>>();
    assert_eq!(rcpt(0).len(), 2);
    assert_eq!(rcpt(1), vec!["RCPT TO:<zoe@ilios.test>".to_string()], "no second copy for ops");

    // still postponed at the end: not a failure, because that would send ops the message again
    let m = SmtpMock::start(Script { rcpt: &[("zoe@", &[LATER])], ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    let r = build_channel_with("smtp", &c, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert!(r.detail.starts_with("accepted for 1 of 2 recipient(s); refused: zoe@ilios.test (451"), "{}", r.detail);
    assert_eq!(m.messages.lock().unwrap().len(), 1);
    assert_eq!(r.refusals.open(), ["zoe@ilios.test"], "to be asked again later");
}

#[tokio::test]
async fn a_later_attempt_goes_to_the_refused_only() {
    let gone = "gone@ilios.test".to_string();
    let m = SmtpMock::start(Script { rcpt: &[("zoe@", &[LATER])], ..Script::default() }).await;
    let ch = build_channel_with("smtp", &cfg(&m, "none", json!({})), &fast_opts()).unwrap();
    let r = ch.deliver_to(&sample(), &["zoe@ilios.test".into(), gone.clone()]).await.expect("others have it: no failure");
    assert_eq!((r.refusals.total, r.refusals.open()), (1, vec!["zoe@ilios.test".to_string()]), "gone is no recipient any more");
    assert!(m.messages.lock().unwrap().is_empty());
    assert!(!m.conversation(0).iter().any(|l| l.contains("ops@") || l.contains("gone@")), "{:?}", m.conversation(0));
    let r = ch.deliver_to(&sample(), &[gone]).await.unwrap();
    assert_eq!((r.attempts, r.refusals.total), (0, 0), "nobody left to ask");

    let m = SmtpMock::start(Script::default()).await;
    let ch = build_channel_with("smtp", &cfg(&m, "none", json!({})), &fast_opts()).unwrap();
    let r = ch.deliver_to(&sample(), &["zoe@ilios.test".into()]).await.unwrap();
    assert!(r.refusals.list.is_empty());
    assert_eq!(m.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_unanswered_quit_does_not_repeat_an_accepted_message() {
    let m = SmtpMock::start(Script { silent_quit: true, ..Script::default() }).await;
    let c = cfg(&m, "none", json!({}));
    // shorter than the limit for QUIT: the time for the delivery must not include it
    let opts = ChannelOptions { timeout: std::time::Duration::from_millis(1500), ..fast_opts() };
    let r = build_channel_with("smtp", &c, &opts).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 1);
    assert_eq!(r.provider_message_id.as_deref(), Some("250 2.0.0 Ok: queued as MOCK123"));
    assert_eq!(m.messages.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unreachable_server() {
    let port = common::closed_port().await;
    let c = json!({"host": "127.0.0.1", "port": port, "security": "none", "from": "a@b.test", "to": ["c@d.test"]});
    let opts = ChannelOptions { retry: RetryPolicy::none(), ..fast_opts() };
    let e = build_channel_with("smtp", &c, &opts).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Unreachable(_)), "{e:?}");
}

#[tokio::test]
async fn timeout_when_server_is_silent() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut keep = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            keep.push(s); // never greet
        }
    });
    let c = json!({"host": "127.0.0.1", "port": port, "security": "none", "from": "a@b.test", "to": ["c@d.test"]});
    let opts = ChannelOptions { timeout: std::time::Duration::from_millis(300), retry: RetryPolicy::none(), ..fast_opts() };
    let e = build_channel_with("smtp", &c, &opts).unwrap().send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Timeout);
}
