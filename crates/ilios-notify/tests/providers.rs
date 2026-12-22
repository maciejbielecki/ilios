//! HTTP providers against in-process mock servers: exact requests, escaping,
//! error classification, retries, timeouts and secret redaction.

mod common;

use std::time::{Duration, Instant};

use common::{Mock, Resp, closed_port, fast_opts, sample};
use ilios_core::Severity;
use ilios_notify::{AddressPolicy, ChannelOptions, NotifyError, RetryPolicy, build_channel_with, providers::webhook::verify_signature};
use serde_json::{Value, json};

const TG_TOKEN: &str = "123456:AAH-secretTOKENvalue_xyz";

fn tg_cfg(base: &str) -> Value {
    json!({ "bot_token": TG_TOKEN, "chat_id": "-1001234567890", "message_thread_id": 7, "api_base_url": base })
}

// ---------------------------------------------------------------- Telegram

#[tokio::test]
async fn telegram_request_shape_and_escaping() {
    let m = Mock::ok_json(json!({"ok": true, "result": {"message_id": 99}})).await;
    let ch = build_channel_with("telegram", &tg_cfg(&m.base()), &fast_opts()).unwrap();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 1);
    assert_eq!(r.provider_message_id.as_deref(), Some("99"));
    let req = m.single();
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, format!("/bot{TG_TOKEN}/sendMessage"));
    assert!(req.header("content-type").unwrap().starts_with("application/json"));
    let b = req.json();
    assert_eq!(b["chat_id"], json!(-1001234567890i64));
    assert_eq!(b["message_thread_id"], 7);
    assert_eq!(b["parse_mode"], "HTML");
    assert_eq!(b["disable_notification"], false);
    assert_eq!(b["link_preview_options"]["is_disabled"], true);
    let text = b["text"].as_str().unwrap();
    assert!(text.contains("<b>[HIGH] INC-000042 · SSH brute force &lt;script&gt;</b>"), "{text}");
    assert!(text.contains("42 failed logins &amp; &lt;b&gt;bold?&lt;/b&gt;"), "{text}");
    assert!(text.contains("<b>Source &lt;IP&gt;:</b> 203.0.113.7 &amp; co"), "{text}");
    assert!(text.contains("<b>Host:</b> web-1"));
    assert!(text.contains("<a href=\"https://ilios.example.org/incidents/INC-000042\">Open in ILIOS</a>"));
    assert!(!text.contains("<script>"));
    assert!(text.chars().count() <= 4096);
}

#[tokio::test]
async fn telegram_silent_for_low_and_channel_username() {
    let m = Mock::ok_json(json!({"ok": true, "result": {"message_id": 1}})).await;
    let cfg = json!({ "bot_token": TG_TOKEN, "chat_id": "@ilios_alerts", "api_base_url": m.base() });
    let ch = build_channel_with("telegram", &cfg, &fast_opts()).unwrap();
    let mut n = sample();
    n.severity = Severity::Low;
    ch.send(&n).await.unwrap();
    let b = m.single().json();
    assert_eq!(b["chat_id"], "@ilios_alerts");
    assert_eq!(b["disable_notification"], true);
    assert!(b.get("message_thread_id").is_none());
}

#[tokio::test]
async fn telegram_auth_error_is_classified_and_redacted() {
    let m = Mock::start(
        vec![],
        Resp::json(401, json!({"ok": false, "error_code": 401, "description": format!("Unauthorized for bot{TG_TOKEN}")})),
    )
    .await;
    let ch = build_channel_with("telegram", &tg_cfg(&m.base()), &fast_opts()).unwrap();
    let e = ch.deliver(&sample()).await.unwrap_err();
    assert!(matches!(e.error, NotifyError::Auth { .. }), "{e:?}");
    assert_eq!(e.attempts, 1, "auth errors are not retried");
    assert!(!e.to_string().contains("AAH-secret"), "{e}");
    assert!(!format!("{e:?}").contains("AAH-secret"));
}

#[tokio::test]
async fn telegram_flood_control_retry_after_in_body() {
    let m = Mock::start(
        vec![Resp::json(
            429,
            json!({"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 0", "parameters": {"retry_after": 0}}),
        )],
        Resp::json(200, json!({"ok": true, "result": {"message_id": 5}})),
    )
    .await;
    let ch = build_channel_with("telegram", &tg_cfg(&m.base()), &fast_opts()).unwrap();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 2);
    assert_eq!(m.requests().len(), 2);
}

#[tokio::test]
async fn telegram_ok_false_is_rejected() {
    let m = Mock::ok_json(json!({"ok": false, "description": "weird"})).await;
    let ch = build_channel_with("telegram", &tg_cfg(&m.base()), &fast_opts()).unwrap();
    let e = ch.send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Rejected { status: 200, body_snippet: "weird".into() });
}

// ---------------------------------------------------------------- Discord

#[tokio::test]
async fn discord_webhook_embed() {
    let m = Mock::ok_json(json!({"id": "1234567890"})).await;
    let url = format!("{}/api/webhooks/111222333/disc0rd-T0KEN-secret", m.base());
    let cfg = json!({ "webhook_url": url, "username": "ILIOS", "thread_id": "987" });
    let ch = build_channel_with("discord", &cfg, &fast_opts()).unwrap();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.provider_message_id.as_deref(), Some("1234567890"));
    let req = m.single();
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, "/api/webhooks/111222333/disc0rd-T0KEN-secret?wait=true&thread_id=987");
    let b = req.json();
    assert_eq!(b["username"], "ILIOS");
    assert_eq!(b["allowed_mentions"], json!({"parse": []}));
    let e = &b["embeds"][0];
    assert_eq!(e["color"], 0xEA580C);
    assert_eq!(e["url"], "https://ilios.example.org/incidents/INC-000042");
    assert!(e["title"].as_str().unwrap().contains("[HIGH] INC-000042"));
    let d = e["description"].as_str().unwrap();
    assert!(d.starts_with("**New incident**"));
    assert!(d.contains("\\*star\\* \\_u\\_ \\`tick\\` \\@everyone \\[x\\]\\(http\\:"), "{d}");
    assert_eq!(e["fields"].as_array().unwrap().len(), 5);
    assert_eq!(e["fields"][0]["name"], "Rule");
    assert_eq!(e["fields"][0]["value"], "ssh\\-bruteforce");
    assert!(e["timestamp"].as_str().unwrap().ends_with('Z'));
}

#[tokio::test]
async fn discord_errors_never_leak_webhook_token() {
    let token = "disc0rd-T0KEN-secret";
    let m = Mock::start(vec![], Resp::json(404, json!({"message": format!("Unknown Webhook {token}"), "code": 10015}))).await;
    let cfg = json!({ "webhook_url": format!("{}/api/webhooks/1/{token}", m.base()) });
    let e = build_channel_with("discord", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Rejected { status: 404, .. }), "{e:?}");
    assert!(!e.to_string().contains(token), "{e}");
    // unreachable
    let cfg = json!({ "webhook_url": format!("http://127.0.0.1:{}/api/webhooks/1/{token}", closed_port().await) });
    let e = build_channel_with("discord", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Unreachable(_)), "{e:?}");
    assert!(!e.to_string().contains(token), "{e}");
    // invalid URL shape: still no token in the message
    let e = build_channel_with("discord", &json!({"webhook_url": format!("https://x/{token}")}), &fast_opts()).err().unwrap();
    assert!(!e.to_string().contains(token));
}

// ---------------------------------------------------------------- Slack

#[tokio::test]
async fn slack_incoming_webhook_blocks() {
    let m = Mock::start(vec![], Resp::new(200, "ok")).await;
    let cfg = json!({ "webhook_url": format!("{}/services/T000/B000/sl4ckS3cret", m.base()) });
    let ch = build_channel_with("slack", &cfg, &fast_opts()).unwrap();
    ch.send(&sample()).await.unwrap();
    let req = m.single();
    assert_eq!(req.uri, "/services/T000/B000/sl4ckS3cret");
    let b = req.json();
    assert!(b["text"].as_str().unwrap().contains("[HIGH] INC-000042 · SSH brute force &lt;script&gt;"));
    assert!(b.get("channel").is_none());
    let blocks = b["blocks"].as_array().unwrap();
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[0]["text"]["type"], "plain_text");
    assert_eq!(blocks[1]["text"]["type"], "mrkdwn");
    let body = blocks[1]["text"]["text"].as_str().unwrap();
    assert!(body.contains("42 failed logins &amp; &lt;b&gt;bold?&lt;/b&gt;"), "{body}");
    assert_eq!(blocks[2]["fields"][1]["text"], "*Source &lt;IP&gt;*\n203.0.113.7 &amp; co");
    assert_eq!(blocks[3]["elements"][0]["url"], "https://ilios.example.org/incidents/INC-000042");
    assert_eq!(blocks[4]["type"], "context");
}

#[tokio::test]
async fn slack_webhook_invalid_token_is_auth_and_redacted() {
    let m = Mock::start(vec![], Resp::new(403, "invalid_token")).await;
    let cfg = json!({ "webhook_url": format!("{}/services/T000/B000/sl4ckS3cret", m.base()) });
    let e = build_channel_with("slack", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Auth { detail: "Slack: invalid_token".into() });
    let cfg = json!({ "webhook_url": format!("http://127.0.0.1:{}/services/T000/B000/sl4ckS3cret", closed_port().await) });
    let e = build_channel_with("slack", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(!e.to_string().contains("sl4ckS3cret"), "{e}");
}

#[tokio::test]
async fn slack_bot_post_message() {
    let m = Mock::ok_json(json!({"ok": true, "channel": "C123", "ts": "1700000000.000100"})).await;
    let cfg = json!({ "mode": "bot", "bot_token": "xoxb-bot-secret", "channel": "C123", "api_base_url": format!("{}/api", m.base()) });
    let ch = build_channel_with("slack", &cfg, &fast_opts()).unwrap();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.provider_message_id.as_deref(), Some("1700000000.000100"));
    let req = m.single();
    assert_eq!(req.uri, "/api/chat.postMessage");
    assert_eq!(req.header("authorization").unwrap(), "Bearer xoxb-bot-secret");
    let b = req.json();
    assert_eq!(b["channel"], "C123");
    assert_eq!(b["unfurl_links"], false);
    assert!(b["blocks"].is_array());
}

#[tokio::test]
async fn slack_bot_errors() {
    let m = Mock::ok_json(json!({"ok": false, "error": "invalid_auth"})).await;
    let cfg = json!({ "mode": "bot", "bot_token": "xoxb-bot-secret", "channel": "C1", "api_base_url": m.base() });
    let e = build_channel_with("slack", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Auth { .. }));
    let m = Mock::ok_json(json!({"ok": false, "error": "channel_not_found"})).await;
    let cfg = json!({ "mode": "bot", "bot_token": "xoxb-bot-secret", "channel": "C1", "api_base_url": m.base() });
    let e = build_channel_with("slack", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Rejected { status: 200, body_snippet: "channel_not_found".into() });
    // bot mode requires token + channel
    assert!(build_channel_with("slack", &json!({"mode": "bot", "bot_token": "x"}), &fast_opts()).is_err());
}

#[tokio::test]
async fn slack_429_waits_for_retry_after_header() {
    let m = Mock::start(vec![Resp::new(429, "").header("Retry-After", "1")], Resp::json(200, json!({"ok": true, "ts": "1.2"}))).await;
    let cfg = json!({ "mode": "bot", "bot_token": "xoxb-bot-secret", "channel": "C1", "api_base_url": m.base() });
    let ch = build_channel_with("slack", &cfg, &fast_opts()).unwrap();
    let t = Instant::now();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 2);
    assert!(t.elapsed() >= Duration::from_millis(950), "{:?}", t.elapsed());
}

// ---------------------------------------------------------------- Matrix

#[tokio::test]
async fn matrix_put_event() {
    let m = Mock::ok_json(json!({"event_id": "$ev1"})).await;
    let cfg = json!({ "homeserver_url": format!("{}/", m.base()), "access_token": "syt_matrix_secret", "room_id": "!abcDEF:example.org" });
    let ch = build_channel_with("matrix", &cfg, &fast_opts()).unwrap();
    let r = ch.send(&sample()).await.unwrap();
    assert_eq!(r.provider_message_id.as_deref(), Some("$ev1"));
    let req = m.single();
    assert_eq!(req.method, "PUT");
    assert!(req.uri.starts_with("/_matrix/client/v3/rooms/!abcDEF:example.org/send/m.room.message/ilios-"), "{}", req.uri);
    assert_eq!(req.header("authorization").unwrap(), "Bearer syt_matrix_secret");
    let b = req.json();
    assert_eq!(b["msgtype"], "m.text");
    assert_eq!(b["format"], "org.matrix.custom.html");
    assert!(b["body"].as_str().unwrap().contains("SSH brute force <script>"));
    let h = b["formatted_body"].as_str().unwrap();
    assert!(h.contains("data-mx-color=\"#ea580c\""));
    assert!(h.contains("SSH brute force &lt;script&gt;"));
    assert!(h.contains("<li><strong>Source &lt;IP&gt;:</strong> 203.0.113.7 &amp; co</li>"), "{h}");
    assert!(!h.contains("<script>"));
}

#[tokio::test]
async fn matrix_txn_id_is_stable_across_retries_and_token_errors_are_auth() {
    let m = Mock::start(vec![Resp::new(502, "bad gateway")], Resp::json(200, json!({"event_id": "$e"}))).await;
    let cfg = json!({ "homeserver_url": m.base(), "access_token": "syt_matrix_secret", "room_id": "!r:x" });
    let r = build_channel_with("matrix", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 2);
    let reqs = m.requests();
    assert_eq!(reqs[0].uri, reqs[1].uri, "same txnId on retry");

    let m = Mock::start(vec![], Resp::json(401, json!({"errcode": "M_UNKNOWN_TOKEN", "error": "Invalid access token passed."}))).await;
    let cfg = json!({ "homeserver_url": m.base(), "access_token": "syt_matrix_secret", "room_id": "!r:x" });
    let e = build_channel_with("matrix", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Auth { detail: "Matrix: M_UNKNOWN_TOKEN: Invalid access token passed.".into() });
    assert!(
        build_channel_with("matrix", &json!({"homeserver_url": m.base(), "access_token": "t", "room_id": "#alias:x"}), &fast_opts())
            .is_err()
    );
}

// ---------------------------------------------------------------- Gotify

#[tokio::test]
async fn gotify_message() {
    let m = Mock::ok_json(json!({"id": 17, "appid": 1})).await;
    let cfg = json!({ "server_url": format!("{}/gotify", m.base()), "app_token": "AgotifyTokenX" });
    let r = build_channel_with("gotify", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.provider_message_id.as_deref(), Some("17"));
    let req = m.single();
    assert_eq!(req.uri, "/gotify/message");
    assert_eq!(req.header("x-gotify-key").unwrap(), "AgotifyTokenX");
    let b = req.json();
    assert_eq!(b["priority"], 8);
    assert!(b["title"].as_str().unwrap().contains("[HIGH] INC-000042"));
    assert_eq!(b["extras"]["client::display"]["contentType"], "text/markdown");
    assert_eq!(b["extras"]["client::notification"]["click"]["url"], "https://ilios.example.org/incidents/INC-000042");
    let msg = b["message"].as_str().unwrap();
    assert!(msg.contains("\\*star\\*"), "{msg}");
    assert!(msg.contains("- **Rule:** ssh\\-bruteforce"), "{msg}");
}

#[tokio::test]
async fn gotify_unauthorized() {
    let m = Mock::start(vec![], Resp::json(401, json!({"error": "Unauthorized", "errorCode": 401, "errorDescription": "you need to provide a valid access token or user credentials to access this api"}))).await;
    let cfg = json!({ "server_url": m.base(), "app_token": "AgotifyTokenX" });
    let e = build_channel_with("gotify", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Auth { ref detail } if detail.contains("valid access token")), "{e:?}");
}

// ---------------------------------------------------------------- ntfy

#[tokio::test]
async fn ntfy_publish_headers() {
    let m = Mock::ok_json(json!({"id": "abc123", "event": "message"})).await;
    let cfg = json!({ "server_url": m.base(), "topic": "ilios-alerts", "access_token": "tk_ntfysecret" });
    let r = build_channel_with("ntfy", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.provider_message_id.as_deref(), Some("abc123"));
    let req = m.single();
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, "/ilios-alerts");
    assert_eq!(req.header("authorization").unwrap(), "Bearer tk_ntfysecret");
    assert_eq!(req.header("x-priority").unwrap(), "4");
    assert_eq!(req.header("x-tags").unwrap(), "warning,ilios,incident_created");
    assert_eq!(req.header("x-click").unwrap(), "https://ilios.example.org/incidents/INC-000042");
    // The subject contains "·" (non-ASCII) -> RFC 2047 encoded-word.
    let title = req.header("x-title").unwrap();
    assert!(title.starts_with("=?UTF-8?B?"), "{title}");
    let body = req.text();
    assert!(body.contains("42 failed logins & <b>bold?</b>"), "plain text is sent verbatim: {body}");
    assert!(body.contains("Source <IP>: 203.0.113.7 & co"));
    assert!(req.header("content-type").unwrap().starts_with("text/plain"));
}

#[tokio::test]
async fn ntfy_basic_auth_and_config_rules() {
    let m = Mock::ok_json(json!({"id": "x"})).await;
    let cfg = json!({ "server_url": m.base(), "topic": "t", "username": "alice", "password": "pw-secret" });
    build_channel_with("ntfy", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    // base64("alice:pw-secret")
    assert_eq!(m.single().header("authorization").unwrap(), "Basic YWxpY2U6cHctc2VjcmV0");
    for bad in [
        json!({"topic": "bad topic"}),
        json!({"topic": "t", "access_token": "a", "username": "u", "password": "p"}),
        json!({"topic": "t", "username": "u"}),
        json!({"topic": "t", "server_url": "ftp://x"}),
    ] {
        assert!(matches!(build_channel_with("ntfy", &bad, &fast_opts()), Err(NotifyError::InvalidConfig(_))), "{bad}");
    }
}

// ---------------------------------------------------------------- Webhook

#[tokio::test]
async fn webhook_default_payload_signature_and_headers() {
    let m = Mock::start(vec![], Resp::new(204, "")).await;
    let cfg = json!({
        "url": format!("{}/hook?x=1", m.base()),
        "headers": { "Authorization": "Bearer hook-secret", "X-Custom": "v" },
        "secret": "shared-hmac-secret",
    });
    let n = sample();
    let r = build_channel_with("webhook", &cfg, &fast_opts()).unwrap().send(&n).await.unwrap();
    assert_eq!(r.detail, "HTTP 204");
    let req = m.single();
    assert_eq!(req.method, "POST");
    assert_eq!(req.uri, "/hook?x=1");
    assert_eq!(req.header("authorization").unwrap(), "Bearer hook-secret");
    assert_eq!(req.header("x-custom").unwrap(), "v");
    assert_eq!(req.header("content-type").unwrap(), "application/json");
    let ts: i64 = req.header("x-ilios-timestamp").unwrap().parse().unwrap();
    assert!((chrono::Utc::now().timestamp() - ts).abs() < 60);
    let sig = req.header("x-ilios-signature").unwrap();
    assert!(verify_signature(b"shared-hmac-secret", &req.body, &sig), "signature must verify over the exact body");
    let b = req.json();
    assert_eq!(b["event"], "notification");
    assert_eq!(b["version"], 1);
    let back: ilios_notify::Notification = serde_json::from_value(b["notification"].clone()).unwrap();
    assert_eq!(back, n);
}

#[tokio::test]
async fn webhook_template_put_and_no_signature_without_secret() {
    let m = Mock::start(vec![], Resp::new(200, "ok")).await;
    let cfg = json!({
        "url": m.base(),
        "method": "PUT",
        "body_template": "{\"text\": \"{{subject}}\", \"sev\": \"{{severity}}\", \"raw\": {{notification_json}}}",
    });
    build_channel_with("webhook", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    let req = m.single();
    assert_eq!(req.method, "PUT");
    assert!(req.header("x-ilios-signature").is_none());
    let b = req.json();
    assert_eq!(b["text"], "[HIGH] INC-000042 · SSH brute force <script>");
    assert_eq!(b["sev"], "high");
    assert_eq!(b["raw"]["incident_ref"], "INC-000042");
    // invalid templates are rejected at configuration time
    for t in ["{{nope}}", "{\"a\": {{title}}}", "{{title"] {
        let cfg = json!({ "url": m.base(), "body_template": t });
        assert!(matches!(build_channel_with("webhook", &cfg, &fast_opts()), Err(NotifyError::InvalidConfig(_))), "{t}");
    }
    // plain-text template with non-JSON content type
    let m2 = Mock::start(vec![], Resp::new(200, "")).await;
    let cfg = json!({ "url": m2.base(), "content_type": "text/plain", "body_template": "{{severity}}: {{title}}" });
    build_channel_with("webhook", &cfg, &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(m2.single().text(), "high: SSH brute force <script>");
}

#[tokio::test]
async fn webhook_header_rules() {
    for h in ["Host", "Content-Length", "Bad Header"] {
        let cfg = json!({ "url": "http://127.0.0.1/", "headers": { h: "x" } });
        assert!(build_channel_with("webhook", &cfg, &fast_opts()).is_err(), "{h}");
    }
    let cfg = json!({ "url": "http://127.0.0.1/", "headers": { "X-A": "line\r\nbreak" } });
    assert!(build_channel_with("webhook", &cfg, &fast_opts()).is_err());
}

// ---------------------------------------------------------------- Robustness

fn webhook(base: &str) -> Value {
    json!({ "url": base, "headers": { "Authorization": "Bearer hook-secret" } })
}

#[tokio::test]
async fn retries_transient_5xx_then_succeeds() {
    let m = Mock::start(vec![Resp::new(503, "down"), Resp::new(500, "oops")], Resp::new(200, "")).await;
    let r = build_channel_with("webhook", &webhook(&m.base()), &fast_opts()).unwrap().send(&sample()).await.unwrap();
    assert_eq!(r.attempts, 3);
    let reqs = m.requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].body, reqs[2].body, "identical body on retry");
}

#[tokio::test]
async fn retries_are_bounded() {
    let m = Mock::start(vec![], Resp::new(503, "still down")).await;
    let f = build_channel_with("webhook", &webhook(&m.base()), &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert_eq!(f.attempts, 3);
    assert_eq!(f.error, NotifyError::Rejected { status: 503, body_snippet: "still down".into() });
    assert_eq!(m.requests().len(), 3);
}

#[tokio::test]
async fn client_errors_are_not_retried() {
    let m = Mock::start(vec![], Resp::new(400, "bad payload")).await;
    let f = build_channel_with("webhook", &webhook(&m.base()), &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert_eq!(f.attempts, 1);
    assert_eq!(m.requests().len(), 1);
    // redirects are not followed
    let m = Mock::start(vec![], Resp::new(302, "").header("Location", "http://127.0.0.1:1/elsewhere")).await;
    let e = build_channel_with("webhook", &webhook(&m.base()), &fast_opts()).unwrap().send(&sample()).await.unwrap_err();
    assert!(matches!(e, NotifyError::Rejected { status: 302, .. }));
}

#[tokio::test]
async fn retry_after_beyond_limit_fails_fast() {
    let m = Mock::start(vec![], Resp::new(429, "slow down").header("Retry-After", "120")).await;
    let f = build_channel_with("webhook", &webhook(&m.base()), &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert_eq!(f.attempts, 1);
    assert_eq!(f.error, NotifyError::RateLimited { retry_after: Some(Duration::from_secs(120)), detail: "slow down".into() });
}

#[tokio::test]
async fn request_timeout() {
    let m = Mock::start(vec![], Resp::new(200, "").delay(Duration::from_secs(3))).await;
    let opts = ChannelOptions { timeout: Duration::from_millis(300), retry: RetryPolicy::none(), ..fast_opts() };
    let t = Instant::now();
    let e = build_channel_with("webhook", &webhook(&m.base()), &opts).unwrap().send(&sample()).await.unwrap_err();
    assert_eq!(e, NotifyError::Timeout);
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn unreachable_is_retried_and_classified() {
    let url = format!("http://127.0.0.1:{}/x", closed_port().await);
    let f = build_channel_with("webhook", &webhook(&url), &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::Unreachable(_)), "{:?}", f.error);
    assert_eq!(f.attempts, 3);
    assert!(!f.to_string().contains("hook-secret"));
}

#[tokio::test]
async fn private_address_policy_blocks_before_any_request() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let opts = ChannelOptions { address_policy: AddressPolicy { allow_private_addresses: false }, ..fast_opts() };
    let f = build_channel_with("webhook", &webhook(&m.base()), &opts).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::InvalidConfig(_)), "{:?}", f.error);
    assert_eq!(f.attempts, 0);
    assert!(m.requests().is_empty());
}

#[tokio::test]
async fn metadata_and_link_local_are_refused_by_the_default_policy() {
    for url in ["http://169.254.169.254/latest/meta-data", "http://[fe80::1]/x", "http://[::ffff:169.254.169.254]/x"] {
        let f = build_channel_with("webhook", &webhook(url), &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
        assert!(matches!(f.error, NotifyError::InvalidConfig(_)), "{url}: {:?}", f.error);
        assert_eq!(f.attempts, 0);
    }
    let smtp = json!({"host": "169.254.169.254", "from": "a@b.c", "to": ["d@e.f"], "security": "none"});
    let f = build_channel_with("smtp", &smtp, &fast_opts()).unwrap().deliver(&sample()).await.unwrap_err();
    assert!(matches!(f.error, NotifyError::InvalidConfig(_)), "{:?}", f.error);
}

/// Every HTTP provider, pointed at a server that echoes the secret back in an
/// error body and at a closed port: no error text may contain the secret.
#[tokio::test]
async fn no_provider_error_contains_its_secret() {
    const S: &str = "SuperSecretValue123";
    let echo = Mock::start(vec![], Resp::new(400, format!("bad request, you sent {S} and %2F{S}"))).await;
    let auth = Mock::start(vec![], Resp::new(401, format!("token {S} rejected"))).await;
    let closed = format!("http://127.0.0.1:{}", closed_port().await);
    let opts = ChannelOptions { retry: RetryPolicy::none(), ..fast_opts() };
    for base in [echo.base(), auth.base(), closed] {
        let cases = vec![
            ("telegram", json!({"bot_token": format!("1:{S}"), "chat_id": "1", "api_base_url": base})),
            ("discord", json!({"webhook_url": format!("{base}/api/webhooks/1/{S}")})),
            ("slack", json!({"webhook_url": format!("{base}/services/T/B/{S}")})),
            ("slack", json!({"mode": "bot", "bot_token": S, "channel": "C1", "api_base_url": base})),
            ("matrix", json!({"homeserver_url": base, "access_token": S, "room_id": "!r:x"})),
            ("gotify", json!({"server_url": base, "app_token": S})),
            ("ntfy", json!({"server_url": base, "topic": "t", "access_token": S})),
            ("ntfy", json!({"server_url": base, "topic": "t", "username": "u", "password": S})),
            ("webhook", json!({"url": base, "headers": {"Authorization": S}, "secret": S})),
        ];
        for (kind, cfg) in cases {
            let ch = build_channel_with(kind, &cfg, &opts).unwrap();
            let f = ch.deliver(&sample()).await.unwrap_err();
            for text in [f.to_string(), format!("{f:?}"), f.error.to_string()] {
                assert!(!text.contains(S), "{kind} leaked its secret: {text}");
            }
        }
    }
}
