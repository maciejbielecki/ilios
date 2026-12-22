//! Configuration contract (schema / validate / mask / merge) and policy +
//! dispatcher behaviour.

mod common;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{Mock, Resp, fast_opts, sample};
use ilios_core::Severity;
use ilios_notify::{
    ChannelHandle, DeliveryStatus, Dispatcher, KINDS, MASK, ManualClock, NotificationContext, NotifyError, PlanDecision, Policy, Trigger,
    build_channel_with, channel_kinds, mask_secrets, merge_secrets, secret_fields, validate_config,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn valid_configs() -> Vec<(&'static str, Value)> {
    vec![
        ("telegram", json!({"bot_token": "1:abc", "chat_id": "42"})),
        ("discord", json!({"webhook_url": "https://discord.com/api/webhooks/1/tok"})),
        ("slack", json!({"webhook_url": "https://hooks.slack.com/services/T/B/x"})),
        ("matrix", json!({"homeserver_url": "https://m.example.org", "access_token": "syt", "room_id": "!r:example.org"})),
        (
            "smtp",
            json!({"host": "mail.example.org", "username": "u", "password": "p", "from": "ILIOS <a@example.org>", "to": ["b@example.org"]}),
        ),
        ("gotify", json!({"server_url": "https://g.example.org", "app_token": "tok"})),
        ("ntfy", json!({"topic": "ilios", "access_token": "tk_x"})),
        ("webhook", json!({"url": "https://h.example.org/x", "headers": {"Authorization": "Bearer y"}, "secret": "s3cret"})),
    ]
}

#[test]
fn catalog_covers_all_kinds_with_schemas() {
    let kinds = channel_kinds();
    assert_eq!(kinds.iter().map(|k| k.kind.as_str()).collect::<Vec<_>>(), KINDS.to_vec());
    for k in &kinds {
        let s = &k.config_schema;
        assert_eq!(s["type"], "object");
        assert_eq!(s["additionalProperties"], false);
        assert!(!k.label.is_empty() && !k.description.is_empty());
        for (name, prop) in s["properties"].as_object().unwrap() {
            assert!(prop["title"].is_string() && prop["description"].is_string(), "{}.{name}", k.kind);
        }
        for sf in secret_fields(&k.kind).unwrap() {
            let p = &s["properties"][sf];
            assert_eq!(p["x-secret"], true, "{}.{sf}", k.kind);
            if p["type"] == "string" {
                assert_eq!(p["format"], "password");
            }
        }
    }
    let tg = &kinds[0].config_schema;
    assert_eq!(tg["required"], json!(["bot_token", "chat_id"]));
    assert_eq!(tg["properties"]["api_base_url"]["default"], "https://api.telegram.org");
    assert!(kinds[2].config_schema["allOf"].is_array(), "slack mode-dependent requirements");
}

#[test]
fn validation_accepts_valid_and_rejects_invalid() {
    for (kind, cfg) in valid_configs() {
        validate_config(kind, &cfg).unwrap_or_else(|e| panic!("{kind}: {e}"));
    }
    let bad: Vec<(&str, Value)> = vec![
        ("telegram", json!({"chat_id": "42"})),
        ("telegram", json!({"bot_token": "1:a", "chat_id": "not a chat"})),
        ("telegram", json!({"bot_token": "1:a", "chat_id": "1", "extra": 1})),
        ("telegram", json!({"bot_token": "1:a", "chat_id": "1", "api_base_url": "file:///etc"})),
        ("telegram", json!({"bot_token": "1:a", "chat_id": "1", "api_base_url": "https://u:p@x"})),
        ("discord", json!({"webhook_url": "https://discord.com/not-a-webhook"})),
        ("slack", json!({"mode": "bot", "channel": "C1"})),
        ("slack", json!({"mode": "nope", "webhook_url": "https://x/y"})),
        ("matrix", json!({"homeserver_url": "https://m", "access_token": "t", "room_id": "#alias:m"})),
        ("smtp", json!({"host": "h", "from": "a@b.c", "to": []})),
        ("smtp", json!({"host": "h", "from": "a@b.c", "to": ["x\r\nBcc: y@z"]})),
        ("smtp", json!({"host": "h", "port": 70000, "from": "a@b.c", "to": ["d@e.f"]})),
        ("smtp", json!({"host": "h", "security": "none", "username": "u", "password": "p", "from": "a@b.c", "to": ["d@e.f"]})),
        ("gotify", json!({"server_url": "https://g"})),
        ("ntfy", json!({"topic": "a/b"})),
        ("webhook", json!({"url": "https://h/x", "method": "DELETE"})),
        ("webhook", json!({"url": "https://h/x", "headers": {"A": 1}})),
        ("nope", json!({})),
        ("telegram", json!("string")),
        ("telegram", json!({"bot_token": MASK, "chat_id": "1"})),
    ];
    for (kind, cfg) in bad {
        assert!(matches!(validate_config(kind, &cfg), Err(NotifyError::InvalidConfig(_))), "{kind} {cfg} should be invalid");
    }
    // Explicit insecure opt-in for local relays.
    let ok = json!({"host": "h", "security": "none", "username": "u", "password": "p", "allow_insecure_auth": true, "from": "a@b.c", "to": ["d@e.f"]});
    validate_config("smtp", &ok).unwrap();
}

#[test]
fn mask_and_merge_round_trip() {
    for (kind, full) in valid_configs() {
        let masked = mask_secrets(kind, &full).unwrap();
        // No secret value survives masking.
        for f in secret_fields(kind).unwrap() {
            if let Some(v) = full.get(f) {
                let orig = serde_json::to_string(v).unwrap();
                let m = serde_json::to_string(&masked[f]).unwrap();
                assert_ne!(orig, m, "{kind}.{f} not masked");
                assert!(m.contains(MASK));
            }
        }
        // Sending the masked config back unchanged restores the full config.
        let merged = merge_secrets(kind, &full, &masked).unwrap();
        assert_eq!(merged, full, "{kind}");
        // Omitting everything keeps everything.
        assert_eq!(merge_secrets(kind, &full, &json!({})).unwrap(), full);
        validate_config(kind, &merged).unwrap();
    }
}

#[test]
fn merge_semantics() {
    let old = json!({"bot_token": "1:old", "chat_id": "1", "message_thread_id": 5});
    // Non-secret change, secret masked -> kept.
    let m = merge_secrets("telegram", &old, &json!({"bot_token": MASK, "chat_id": "2"})).unwrap();
    assert_eq!(m, json!({"bot_token": "1:old", "chat_id": "2", "message_thread_id": 5}));
    // New secret replaces; null removes an optional field.
    let m = merge_secrets("telegram", &old, &json!({"bot_token": "1:new", "message_thread_id": null})).unwrap();
    assert_eq!(m, json!({"bot_token": "1:new", "chat_id": "1"}));
    // Masked value with nothing stored is an error.
    assert!(merge_secrets("telegram", &json!({}), &json!({"bot_token": MASK})).is_err());
    // a stored secret does not move to another server
    for (kind, old, dest, secret, elsewhere) in [
        ("gotify", json!({"server_url": "https://g.example", "app_token": "T"}), "server_url", "app_token", "https://evil.example"),
        (
            "matrix",
            json!({"homeserver_url": "https://m.example", "room_id": "!r", "access_token": "T"}),
            "homeserver_url",
            "access_token",
            "https://evil.example",
        ),
        ("ntfy", json!({"topic": "t", "access_token": "T"}), "server_url", "access_token", "https://evil.example"),
        ("telegram", json!({"chat_id": "1", "bot_token": "T"}), "api_base_url", "bot_token", "https://evil.example"),
        ("slack", json!({"mode": "bot", "bot_token": "T"}), "api_base_url", "bot_token", "https://evil.example"),
        ("smtp", json!({"host": "mail.example", "password": "T"}), "host", "password", "evil.example"),
        ("webhook", json!({"url": "https://w.example/a", "secret": "T"}), "url", "secret", "https://evil.example"),
        ("webhook", json!({"url": "https://w.example/a", "headers": {"X": "T"}}), "url", "headers", "https://evil.example"),
    ] {
        assert!(merge_secrets(kind, &old, &json!({dest: elsewhere})).is_err(), "{kind}");
        assert!(merge_secrets(kind, &old, &json!({dest: elsewhere, secret: MASK})).is_err(), "{kind}");
        let new = if secret == "headers" { json!({"X": "N"}) } else { json!("N") };
        assert!(merge_secrets(kind, &old, &json!({dest: elsewhere, secret: new})).is_ok(), "{kind}");
        assert!(merge_secrets(kind, &old, &json!({dest: elsewhere, secret: null})).is_ok(), "{kind}");
    }
    // the SMTP password also stays with its port and connection security
    let old = json!({"host": "mail.example", "username": "u", "password": "T"});
    for change in [json!({"port": 2525}), json!({"security": "none", "allow_insecure_auth": true}), json!({"security": "tls", "port": 465})]
    {
        let e = merge_secrets("smtp", &old, &change).unwrap_err().to_string();
        assert!(e.contains("enter password again"), "{change}: {e}");
        let mut with_password = change.clone();
        with_password["password"] = json!("N");
        assert!(merge_secrets("smtp", &old, &with_password).is_ok(), "{change}");
    }
    let same = json!({"port": 587, "security": "starttls", "subject_prefix": "[x]"});
    assert_eq!(merge_secrets("smtp", &old, &same).unwrap()["password"], "T", "the defaults written out are the same endpoint");
    let old = json!({"url": "https://w.example/a", "secret": "T"});
    assert_eq!(merge_secrets("webhook", &old, &json!({"url": "https://w.example/b"})).unwrap()["secret"], "T", "same server");
    // Secret maps merge per entry.
    let old = json!({"url": "https://h/", "headers": {"Authorization": "Bearer a", "X-Old": "o"}});
    let patch = json!({"headers": {"Authorization": MASK, "X-New": "n"}});
    let m = merge_secrets("webhook", &old, &patch).unwrap();
    assert_eq!(m["headers"], json!({"Authorization": "Bearer a", "X-New": "n"}));
    assert_eq!(mask_secrets("webhook", &m).unwrap()["headers"], json!({"Authorization": MASK, "X-New": MASK}));
    // Empty secrets stay empty (UI can show "not set").
    assert_eq!(mask_secrets("ntfy", &json!({"topic": "t", "access_token": ""})).unwrap()["access_token"], "");
}

// ------------------------------------------------------------------ policies

fn ctx(trigger: Trigger, sev: Severity) -> NotificationContext {
    let mut n = sample();
    n.trigger = trigger;
    n.severity = sev;
    let mut c = NotificationContext::new(n);
    c.incident_id = Some(Uuid::from_u128(42));
    c.system_id = Some(Uuid::from_u128(7));
    c.category = Some("Authentication".into());
    c
}

#[test]
fn policy_matching() {
    let mut p = Policy::new(Uuid::from_u128(1), vec![]);
    p.triggers = vec![Trigger::IncidentCreated, Trigger::IncidentEscalated];
    p.min_severity = Severity::Medium;
    assert!(p.matches(&ctx(Trigger::IncidentCreated, Severity::Medium)));
    assert!(p.matches(&ctx(Trigger::IncidentEscalated, Severity::Critical)));
    assert!(!p.matches(&ctx(Trigger::IncidentCreated, Severity::Low)));
    assert!(!p.matches(&ctx(Trigger::AgentOffline, Severity::Critical)));
    assert!(!p.matches(&ctx(Trigger::Test, Severity::Critical)));
    p.system_ids = vec![Uuid::from_u128(7)];
    assert!(p.matches(&ctx(Trigger::IncidentCreated, Severity::High)));
    p.system_ids = vec![Uuid::from_u128(8)];
    assert!(!p.matches(&ctx(Trigger::IncidentCreated, Severity::High)));
    p.system_ids.clear();
    p.categories = vec!["authentication".into()];
    assert!(p.matches(&ctx(Trigger::IncidentCreated, Severity::High)), "case-insensitive category");
    let mut no_cat = ctx(Trigger::IncidentCreated, Severity::High);
    no_cat.category = None;
    assert!(!p.matches(&no_cat));
    p.categories.clear();
    p.enabled = false;
    assert!(!p.matches(&ctx(Trigger::IncidentCreated, Severity::High)));
    // serde shape used by the server
    let j = serde_json::to_value(Policy::new(Uuid::nil(), vec![])).unwrap();
    assert_eq!(j["triggers"], json!(["incident_created"]));
    assert_eq!(j["min_severity"], "medium");
}

fn t0() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-03-01T12:00:00Z").unwrap().with_timezone(&Utc)
}

async fn webhook_channel(name: &str, m: &Mock) -> ChannelHandle {
    ChannelHandle {
        id: Uuid::new_v4(),
        name: name.into(),
        kind: "webhook".into(),
        enabled: true,
        channel: Arc::from(build_channel_with("webhook", &json!({"url": m.base()}), &fast_opts()).unwrap()),
    }
}

#[tokio::test]
async fn dispatcher_sends_dedups_and_records() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let ch = webhook_channel("hook", &m).await;
    let mut p = Policy::new(Uuid::from_u128(1), vec![ch.id]);
    p.min_severity = Severity::Low;
    p.triggers = vec![Trigger::IncidentCreated, Trigger::IncidentEscalated];
    // A second policy listing the same channel must not cause a second delivery.
    let mut p2 = p.clone();
    p2.id = Uuid::from_u128(2);
    let clock = Arc::new(ManualClock::new(t0()));
    let d = Dispatcher::with_clock(clock.clone());
    let chans = vec![ch.clone()];

    let recs = d.dispatch(&[p.clone(), p2.clone()], &chans, &ctx(Trigger::IncidentCreated, Severity::Medium)).await;
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    assert_eq!(r.status, DeliveryStatus::Sent);
    assert_eq!(r.policy_id, Some(p.id));
    assert_eq!(r.channel_id, ch.id);
    assert_eq!(r.channel_kind, "webhook");
    assert_eq!(r.trigger, "incident_created");
    assert_eq!(r.incident_id, Some(Uuid::from_u128(42)));
    assert_eq!(r.attempts, 1);
    assert!(r.sent_at.is_some() && r.error.is_empty());
    assert_eq!(r.subject, "[MEDIUM] INC-000042 · SSH brute force <script>");

    // Same incident + trigger within the window: deduplicated.
    clock.advance(Duration::from_secs(60));
    let recs = d.dispatch(&[p.clone()], &chans, &ctx(Trigger::IncidentCreated, Severity::Medium)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Deduplicated);
    assert_eq!(recs[0].attempts, 0);
    // ...unless the severity escalated.
    let recs = d.dispatch(&[p.clone()], &chans, &ctx(Trigger::IncidentCreated, Severity::Critical)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Sent);
    // A different trigger for the same incident is independent.
    let recs = d.dispatch(&[p.clone()], &chans, &ctx(Trigger::IncidentEscalated, Severity::Critical)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Sent);
    // After the dedup window it is sent again.
    clock.advance(Duration::from_secs(901));
    let recs = d.dispatch(&[p.clone()], &chans, &ctx(Trigger::IncidentCreated, Severity::Critical)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Sent);
    assert_eq!(m.requests().len(), 4);
    let st = d.dedup_state(ch.id, Uuid::from_u128(42), Trigger::IncidentCreated, None).unwrap();
    assert_eq!(st.severity, Severity::Critical);

    // Non-matching notification: nothing planned.
    assert!(d.dispatch(&[p.clone()], &chans, &ctx(Trigger::AgentOffline, Severity::Critical)).await.is_empty());
}

#[tokio::test]
async fn dispatcher_throttles_and_emits_digest() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let ch = webhook_channel("hook", &m).await;
    let mut p = Policy::new(Uuid::from_u128(1), vec![ch.id]);
    p.throttle_max = 2;
    p.throttle_window_secs = 300;
    p.dedup_window_secs = 0;
    let clock = Arc::new(ManualClock::new(t0()));
    let d = Dispatcher::with_clock(clock.clone());
    let chans = vec![ch.clone()];
    let mut statuses = Vec::new();
    for i in 0..5u128 {
        let mut c = ctx(Trigger::IncidentCreated, if i == 4 { Severity::Critical } else { Severity::High });
        c.incident_id = Some(Uuid::from_u128(100 + i));
        statuses.push(d.dispatch(&[p.clone()], &chans, &c).await[0].status);
        clock.advance(Duration::from_secs(1));
    }
    use DeliveryStatus::*;
    assert_eq!(statuses, vec![Sent, Sent, Throttled, Throttled, Throttled]);
    let st = d.throttle_state(ch.id).unwrap();
    assert_eq!((st.sent_in_window, st.suppressed_pending), (2, 3));
    assert!(d.flush_digests(&chans).await.is_empty(), "window still closed");
    clock.advance(Duration::from_secs(300));
    let recs = d.flush_digests(&chans).await;
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].status, Sent);
    assert_eq!(recs[0].trigger, "throttle_digest");
    assert_eq!(recs[0].policy_id, None);
    assert_eq!(recs[0].subject, "[CRITICAL] 3 further alerts suppressed in the last 6 minutes");
    let reqs = m.requests();
    assert_eq!(reqs.len(), 3);
    let digest = reqs[2].json();
    assert_eq!(digest["notification"]["trigger"], "throttle_digest");
    assert!(digest["notification"]["body"].as_str().unwrap().contains("critical 1, high 2"));
}

#[tokio::test]
async fn dispatcher_failure_is_recorded_and_not_deduplicated() {
    let m = Mock::start(vec![Resp::new(400, "nope")], Resp::new(200, "")).await;
    let ch = webhook_channel("hook", &m).await;
    let p = Policy::new(Uuid::from_u128(1), vec![ch.id]);
    let d = Dispatcher::new();
    let chans = vec![ch.clone()];
    let recs = d.dispatch(std::slice::from_ref(&p), &chans, &ctx(Trigger::IncidentCreated, Severity::High)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Failed);
    assert_eq!(recs[0].error_code, Some("rejected"));
    assert_eq!(recs[0].attempts, 1);
    assert!(recs[0].error.contains("400"));
    // The failed delivery did not create a dedup entry: the retry goes out.
    let recs = d.dispatch(std::slice::from_ref(&p), &chans, &ctx(Trigger::IncidentCreated, Severity::High)).await;
    assert_eq!(recs[0].status, DeliveryStatus::Sent);
}

#[tokio::test]
async fn dispatcher_skips_disabled_and_unknown_channels_and_plans_without_sending() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let mut ch = webhook_channel("hook", &m).await;
    ch.enabled = false;
    let p = Policy::new(Uuid::from_u128(1), vec![ch.id, Uuid::from_u128(999)]);
    let d = Dispatcher::new();
    assert!(d.plan(std::slice::from_ref(&p), &[ch.clone()], &ctx(Trigger::IncidentCreated, Severity::High)).is_empty());
    ch.enabled = true;
    let plan = d.plan(&[p], &[ch], &ctx(Trigger::IncidentCreated, Severity::High));
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].decision, PlanDecision::Send);
    assert!(m.requests().is_empty(), "plan() performs no I/O");
}

#[tokio::test]
async fn status_change_discriminator_prevents_merging_transitions() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let ch = webhook_channel("hook", &m).await;
    let mut p = Policy::new(Uuid::from_u128(1), vec![ch.id]);
    p.triggers = vec![Trigger::IncidentStatusChanged];
    let d = Dispatcher::new();
    let mut c = ctx(Trigger::IncidentStatusChanged, Severity::High);
    c.dedup_discriminator = Some("acknowledged".into());
    assert_eq!(d.dispatch(&[p.clone()], std::slice::from_ref(&ch), &c).await[0].status, DeliveryStatus::Sent);
    c.dedup_discriminator = Some("resolved".into());
    assert_eq!(d.dispatch(&[p.clone()], std::slice::from_ref(&ch), &c).await[0].status, DeliveryStatus::Sent);
    assert_eq!(d.dispatch(&[p], &[ch], &c).await[0].status, DeliveryStatus::Deduplicated);
}

#[test]
fn naming_the_offline_trigger_is_enough() {
    // a computer has no severity: the filter for incidents must not hide it
    let mut p = Policy::new(Uuid::from_u128(1), vec![Uuid::from_u128(2)]);
    p.min_severity = Severity::High;
    p.triggers = vec![Trigger::IncidentCreated, Trigger::AgentOffline, Trigger::SystemHealth];
    assert!(p.matches(&ctx(Trigger::AgentOffline, Severity::Medium)));
    assert!(p.matches(&ctx(Trigger::SystemHealth, Severity::Low)));
    assert!(!p.matches(&ctx(Trigger::IncidentCreated, Severity::Medium)));
    p.triggers = vec![Trigger::IncidentCreated];
    assert!(!p.matches(&ctx(Trigger::AgentOffline, Severity::Critical)));
}

#[tokio::test]
async fn flood_protection_survives_a_restart() {
    let m = Mock::start(vec![], Resp::new(200, "")).await;
    let ch = webhook_channel("hook", &m).await;
    let mut p = Policy::new(Uuid::from_u128(1), vec![ch.id]);
    p.throttle_max = 1;
    p.throttle_window_secs = 300;
    p.dedup_window_secs = 3600;
    let clock = Arc::new(ManualClock::new(t0()));
    let chans = vec![ch.clone()];
    let of = |i: u128| {
        let mut c = ctx(Trigger::IncidentCreated, Severity::High);
        c.incident_id = Some(Uuid::from_u128(i));
        c
    };
    let before = Dispatcher::with_clock(clock.clone());
    assert_eq!(before.plan(&[p.clone()], &chans, &of(1))[0].decision, PlanDecision::Send);
    assert_eq!(before.plan(&[p.clone()], &chans, &of(2))[0].decision, PlanDecision::Throttled);

    let after = Dispatcher::with_clock(clock.clone());
    after.import_state(before.export_state()).expect("state is readable");
    assert_eq!(after.plan(&[p.clone()], &chans, &of(3))[0].decision, PlanDecision::Throttled, "the slot is still used");
    clock.advance(Duration::from_secs(301));
    assert_eq!(after.plan_due_digests(&chans).len(), 1, "the digest of both throttled alerts is not forgotten");
    clock.advance(Duration::from_secs(301));
    let again = after.plan(&[p.clone()], &chans, &of(1));
    assert_eq!(again[0].decision, PlanDecision::Deduplicated, "neither is what was sent");
}
