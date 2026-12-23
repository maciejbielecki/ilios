//! Notifications through the real stack: channel CRUD with masked secrets and
//! secret-preserving PATCH, test delivery, policy matching by severity /
//! system / category, throttling with digest, deduplication and failures
//! (with attempts) against in-process webhook and ntfy-style receivers.

mod ainotify_common;
#[path = "integration/common.rs"]
mod common;

use std::time::Duration;

use ainotify_common::*;
use ilios_server::bus::DomainEvent;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

async fn webhook(c: &common::Client, name: &str, url: &str) -> String {
    let (s, b) = c.post("/notifications/channels", json!({ "name": name, "kind": "webhook", "config": { "url": url } })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

async fn policy(c: &common::Client, body: Value) -> String {
    let (s, b) = c.post("/notifications/policies", body).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

/// A delivery is stored before it is sent: `queued` until the first attempt.
fn settled(row: &Value) -> bool {
    row["status"] != "queued"
}

async fn deliveries(srv: &common::TestServer, q: &str) -> Vec<Value> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT jsonb_build_object('status', status, 'trigger', trigger, 'policy_id', policy_id, 'incident_id', incident_id,
            'channel_id', channel_id, 'attempts', attempts, 'error', error, 'subject', subject)
         FROM notification_deliveries WHERE {q} ORDER BY ts"
    )))
    .fetch_all(&srv.state.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn channel_crud_masks_and_preserves_secrets() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;

    let (s, kinds) = admin.get("/notifications/channel-kinds").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(kinds.as_array().unwrap().len(), 8);

    let (s, b) = admin.post("/notifications/channels", json!({ "name": "bad", "kind": "webhook", "config": { "url": "ftp://x" } })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, _) = admin.post("/notifications/channels", json!({ "name": "bad", "kind": "pager", "config": {} })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, ch) = admin
        .post(
            "/notifications/channels",
            json!({ "name": "hook", "kind": "webhook", "config": {
                "url": format!("{}/hook", rx.url), "headers": { "Authorization": "Bearer whsec-VERYSECRET" }, "secret": "sign-VERYSECRET" } }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["config"]["secret"], "********");
    assert_eq!(ch["config"]["headers"]["Authorization"], "********");
    assert!(!ch.to_string().contains("VERYSECRET"));
    let id = ch["id"].as_str().unwrap().to_string();

    // PATCH: change the URL, send the masked values back and an empty secret: all kept
    let (s, ch2) = admin
        .patch(
            &format!("/notifications/channels/{id}"),
            json!({ "config": { "url": format!("{}/hook2", rx.url), "headers": { "Authorization": "********" }, "secret": "" } }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{ch2}");
    assert_eq!(ch2["config"]["url"], format!("{}/hook2", rx.url));
    assert_eq!(ch2["config"]["secret"], "********");

    let (s, t) = admin.post(&format!("/notifications/channels/{id}/test"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["ok"], true, "{t}");
    let req = rx.requests().last().cloned().unwrap();
    assert_eq!(req.path, "/hook2");
    assert_eq!(req.headers.get("authorization").unwrap(), "Bearer whsec-VERYSECRET");
    assert!(req.headers.get("x-ilios-signature").unwrap().to_str().unwrap().starts_with("sha256="));
    assert_eq!(req.body["notification"]["trigger"], "test");
    let rows = deliveries(&srv, "status = 'test'").await;
    assert_eq!(rows.len(), 1);
    let (_, ch3) = admin.get(&format!("/notifications/channels/{id}")).await;
    assert_eq!(ch3["last_test_ok"], true);

    // null removes the signing secret
    let (_, _) = admin.patch(&format!("/notifications/channels/{id}"), json!({ "config": { "secret": null } })).await;
    admin.post(&format!("/notifications/channels/{id}/test"), json!({})).await;
    let req = rx.requests().last().cloned().unwrap();
    assert!(req.headers.get("x-ilios-signature").is_none());

    // nothing secret in the audit log
    let rows: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(a) FROM audit_log a").fetch_all(&srv.state.db).await.unwrap();
    let audit = Value::Array(rows).to_string();
    assert!(audit.contains("notification.channel.update"));
    assert!(!audit.contains("VERYSECRET"));
    let (_, list) = admin.get("/notifications/channels").await;
    assert!(!list.to_string().contains("VERYSECRET"));

    let (s, _) = admin.delete(&format!("/notifications/channels/{id}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    srv.stop().await;
}

#[tokio::test]
async fn policies_match_by_severity_system_and_category() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let hook = MockReceiver::start().await;
    let ntfy = MockReceiver::start().await;
    let (s, b) = admin.put("/settings/notifications.public_base_url", json!({ "value": "https://ilios.example.org" })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let w = webhook(&admin, "hook", &format!("{}/in", hook.url)).await;
    let (s, n) = admin
        .post(
            "/notifications/channels",
            json!({ "name": "push", "kind": "ntfy", "config": { "server_url": ntfy.url, "topic": "ilios-alerts" } }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{n}");
    let n = n["id"].as_str().unwrap().to_string();
    let sys_a = create_system(&srv, "sys-a", 2).await;
    let sys_b = create_system(&srv, "sys-b", 2).await;

    let (s, b) = admin.post("/notifications/policies", json!({ "name": "x", "triggers": ["system_health"], "channel_ids": [w] })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, _) = admin.post("/notifications/policies", json!({ "name": "x", "channel_ids": [Uuid::now_v7()] })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let p1 = policy(
        &admin,
        json!({ "name": "high on A", "triggers": ["incident_created"], "min_severity": "high", "system_ids": [sys_a], "channel_ids": [w] }),
    )
    .await;
    policy(&admin, json!({ "name": "malware anywhere", "min_severity": "low", "categories": ["malware"], "channel_ids": [n] })).await;

    let mut bus = srv.state.bus.subscribe();
    let i1 = seed_incident(&srv, sys_a, 3, "High on A", "credential_access", &["m"]).await;
    let i2 = seed_incident(&srv, sys_b, 3, "High on B", "credential_access", &["m"]).await;
    let i3 = seed_incident(&srv, sys_a, 2, "Medium on A", "credential_access", &["m"]).await;
    let i4 = seed_incident(&srv, sys_b, 1, "Malware on B", "malware", &["m"]).await;
    for i in [i1, i2, i3, i4] {
        announce(&srv, i).await;
    }
    wait(15, "deliveries", || async { (hook.count() >= 1 && ntfy.count() >= 1).then_some(()) }).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(hook.count(), 1, "only the high incident on A");
    assert_eq!(ntfy.count(), 1, "only the malware incident");
    let body = &hook.requests()[0].body["notification"];
    assert_eq!(body["title"], "High on A");
    assert_eq!(body["severity"], "high");
    assert_eq!(body["url"], format!("https://ilios.example.org/incidents/{i1}"));
    assert!(body["incident_ref"].as_str().unwrap().starts_with("INC-"));
    let np = &ntfy.requests()[0];
    assert_eq!(np.path, "/ilios-alerts");
    // the title travels RFC 2047-encoded in X-Title
    let enc = np.headers.get("x-title").unwrap().to_str().unwrap().to_string();
    let b64 = enc.trim_start_matches("=?UTF-8?B?").trim_end_matches("?=");
    use base64::Engine as _;
    let title = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b64).unwrap()).unwrap();
    assert!(title.contains("Malware on B"), "{title}");
    assert!(ntfy.raw()[0].contains("Seeded by the test"), "{}", ntfy.raw()[0]);

    let rows = deliveries(&srv, &format!("incident_id = '{i1}'")).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["status"], "sent");
    assert_eq!(rows[0]["policy_id"], p1);
    assert_eq!(rows[0]["attempts"], 1);
    assert!(timeline_kinds(&srv, i1).await.contains(&"notification".to_string()));
    assert!(deliveries(&srv, &format!("incident_id IN ('{i2}', '{i3}')")).await.is_empty());
    let mut published = 0;
    while let Ok(ev) = bus.try_recv() {
        if matches!(ev, DomainEvent::NotificationDelivery { .. }) {
            published += 1;
        }
    }
    assert!(published >= 2, "NotificationDelivery published");
    let (s, log) = admin.get(&format!("/notifications/deliveries?incident_id={i4}")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(log["total"], 1);
    assert_eq!(log["items"][0]["channel_kind"], "ntfy");
    srv.stop().await;
}

#[tokio::test]
async fn burst_is_throttled_with_one_digest_and_duplicates_are_suppressed() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let w = webhook(&admin, "hook", &format!("{}/in", rx.url)).await;
    policy(
        &admin,
        json!({ "name": "flood", "min_severity": "info", "channel_ids": [w], "throttle_window_secs": 3, "throttle_max": 2, "dedup_window_secs": 600 }),
    )
    .await;
    let sys = create_system(&srv, "sys", 2).await;
    let mut ids = Vec::new();
    for i in 0..5 {
        ids.push(seed_incident(&srv, sys, 2, &format!("burst {i}"), "x", &["m"]).await);
    }
    for i in &ids {
        announce(&srv, *i).await;
    }
    let all = wait(10, "burst outcomes", || async {
        let r = deliveries(&srv, "trigger = 'incident_created'").await;
        (r.len() == 5 && r.iter().all(settled)).then_some(r)
    })
    .await;
    let sent = all.iter().filter(|r| r["status"] == "sent").count();
    let throttled = all.iter().filter(|r| r["status"] == "throttled").count();
    assert_eq!((sent, throttled), (2, 3), "{all:?}");
    let digest = wait(15, "digest", || async {
        let r = deliveries(&srv, "trigger = 'throttle_digest'").await;
        (!r.is_empty() && r.iter().all(settled)).then_some(r)
    })
    .await;
    assert_eq!(digest.len(), 1, "exactly one digest: {digest:?}");
    assert_eq!(digest[0]["status"], "sent");
    assert!(digest[0]["policy_id"].is_null() && digest[0]["incident_id"].is_null());
    assert_eq!(rx.count(), 3, "2 alerts + 1 digest");
    assert!(rx.requests()[2].body["notification"]["title"].as_str().unwrap().contains("3 further alerts"));

    // duplicate of an already notified incident (window passed, so not throttled);
    // events are handled concurrently, so any two of the five can be the delivered ones
    let notified = all.iter().find(|r| r["status"] == "sent").unwrap()["incident_id"].as_str().unwrap().parse::<Uuid>().unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    announce(&srv, notified).await;
    let dup = wait(10, "dedup", || async {
        let r = deliveries(&srv, &format!("incident_id = '{notified}' AND status = 'deduplicated'")).await;
        (!r.is_empty()).then_some(r)
    })
    .await;
    assert_eq!(dup.len(), 1);
    assert_eq!(rx.count(), 3, "duplicate not delivered");
    srv.stop().await;
}

#[tokio::test]
async fn failures_are_recorded_with_attempts_and_degrade_health() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    rx.set_status(500);
    let w = webhook(&admin, "broken", &format!("{}/in", rx.url)).await;
    policy(&admin, json!({ "name": "all", "min_severity": "info", "channel_ids": [w] })).await;
    let sys = create_system(&srv, "sys", 2).await;
    let inc = seed_incident(&srv, sys, 3, "will fail", "x", &["m"]).await;
    announce(&srv, inc).await;
    let rows = wait(20, "failed delivery", || async {
        let r = deliveries(&srv, &format!("incident_id = '{inc}' AND attempts > 0")).await;
        (!r.is_empty()).then_some(r)
    })
    .await;
    // the server may recover from a 500: the delivery stays queued for later attempts
    assert_eq!(rows[0]["status"], "queued");
    assert_eq!(rows[0]["attempts"], 3, "{rows:?}");
    assert!(rows[0]["error"].as_str().unwrap().contains("500"), "{rows:?}");
    assert_eq!(rx.count(), 3);
    let (s, m) = admin.get("/modules/notify.webhook").await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["health"]["state"], "degraded", "{m}");
    srv.stop().await;
}

/// Whether addresses that begin with "later" are accepted, and who got a message.
#[derive(Default)]
struct Mailboxes {
    later: std::sync::atomic::AtomicBool,
    got: std::sync::Mutex<Vec<String>>,
}

/// A mail server that accepts every message, but not for addresses that begin
/// with "gone", and for those with "later" only when it is told to.
async fn mail_server(boxes: std::sync::Arc<Mailboxes>) -> u16 {
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let boxes = boxes.clone();
            tokio::spawn(async move {
                let mut to = Vec::new();
                let (r, mut w) = s.into_split();
                let mut lines = BufReader::new(r).lines();
                let mut data = false;
                w.write_all(b"220 mail\r\n").await.ok()?;
                while let Some(line) = lines.next_line().await.ok()? {
                    let reply = match line.as_str() {
                        "." => {
                            boxes.got.lock().unwrap().append(&mut to);
                            "250 queued"
                        }
                        _ if data => continue,
                        "DATA" => "354 go on",
                        l if l.starts_with("RCPT TO:<gone") => "550 No such user",
                        l if l.starts_with("RCPT TO:<later") && !boxes.later.load(Relaxed) => "451 Try again later",
                        l if l.starts_with("RCPT TO:<") => {
                            to.push(l["RCPT TO:<".len()..].trim_end_matches('>').to_string());
                            "250 ok"
                        }
                        _ => "250 ok",
                    };
                    data = line == "DATA";
                    w.write_all(format!("{reply}\r\n").as_bytes()).await.ok()?;
                }
                Some(())
            });
        }
    });
    port
}

#[tokio::test]
async fn a_refused_recipient_is_in_the_log_of_a_sent_message() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let config = json!({ "host": "127.0.0.1", "port": mail_server(Default::default()).await, "security": "none", "from": "a@ilios.test",
        "to": ["here@ilios.test", "gone@ilios.test"] });
    let (s, b) = admin.post("/notifications/channels", json!({ "name": "mail", "kind": "smtp", "config": config })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    policy(&admin, json!({ "name": "all", "min_severity": "info", "channel_ids": [b["id"]] })).await;
    let sys = create_system(&srv, "sys", 2).await;
    let inc = seed_incident(&srv, sys, 3, "partly", "x", &["m"]).await;
    announce(&srv, inc).await;
    let rows = wait(20, "the message", || async {
        let r = deliveries(&srv, &format!("incident_id = '{inc}'")).await;
        r.first().is_some_and(settled).then_some(r)
    })
    .await;
    assert_eq!((&rows[0]["status"], &rows[0]["attempts"]), (&json!("sent"), &json!(1)), "{rows:?}");
    assert!(rows[0]["error"].as_str().unwrap().contains("refused: gone@ilios.test (550"), "{rows:?}");
    let failing: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT failing_since FROM notification_channels").fetch_one(&srv.state.db).await.unwrap();
    assert!(failing.is_none(), "the channel works");

    // whoever does not look into the log is told as well, without the address
    let detail = || async {
        let (_, b) = admin.get("/system/status").await;
        let c = b["components"].as_array()?.iter().find(|c| c["id"] == "notifications")?.clone();
        Some(c["detail"].as_str()?.to_string())
    };
    let said = "The mail server refuses some of the recipients of these channels: mail.";
    let text = wait(45, "the status", || async { detail().await.filter(|d| d.starts_with(said)) }).await;
    assert!(!text.contains("gone@"), "{text}");
    let path = format!("/notifications/channels/{}", b["id"].as_str().unwrap());
    assert_eq!(admin.patch(&path, json!({ "config": { "to": ["here@ilios.test"] } })).await.0, StatusCode::OK);
    wait(45, "the end of it", || async { detail().await.filter(|d| d == "Notifications are delivered.") }).await;
    srv.stop().await;
}

#[tokio::test]
async fn a_postponed_recipient_gets_the_message_later_and_the_others_only_once() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let boxes = std::sync::Arc::new(Mailboxes::default());
    let config = json!({ "host": "127.0.0.1", "port": mail_server(boxes.clone()).await, "security": "none", "from": "a@ilios.test",
        "to": ["here@ilios.test", "gone@ilios.test", "later@ilios.test"] });
    let (s, b) = admin.post("/notifications/channels", json!({ "name": "mail", "kind": "smtp", "config": config })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    policy(&admin, json!({ "name": "all", "triggers": ["incident_created"], "min_severity": "info", "channel_ids": [b["id"]] })).await;
    let sys = create_system(&srv, "sys", 2).await;
    let inc = seed_incident(&srv, sys, 3, "partly", "x", &["m"]).await;
    announce(&srv, inc).await;
    let refused = |d: &Value, who: &str| d["error"].as_str().unwrap().contains(who);
    let row = |srv: &common::TestServer| {
        let db = srv.state.db.clone();
        async move {
            let q = "SELECT to_jsonb(d) FROM notification_deliveries d WHERE trigger = 'incident_created'";
            sqlx::query_scalar::<_, Value>(q).fetch_one(&db).await.ok()
        }
    };
    let first = wait(30, "the first attempt", || async { row(&srv).await.filter(|d| d["attempts"] != json!(0)) }).await;
    assert_eq!(first["status"], "sent", "it is no failure: {first}");
    assert!(refused(&first, "gone@") && refused(&first, "later@") && !first["next_attempt_at"].is_null(), "{first}");
    assert_eq!(*boxes.got.lock().unwrap(), ["here@ilios.test"]);

    // refused again, then accepted; the server was restarted in between
    let due = "UPDATE notification_deliveries SET next_attempt_at = now() WHERE next_attempt_at IS NOT NULL";
    sqlx::query(due).execute(&srv.state.db).await.unwrap();
    let again = |d: &Value| d["attempts"].as_i64() > first["attempts"].as_i64() && d["claimed_at"].is_null();
    let second = wait(30, "another attempt", || async { row(&srv).await.filter(again) }).await;
    assert!(refused(&second, "later@") && !second["next_attempt_at"].is_null(), "{second}");
    boxes.later.store(true, std::sync::atomic::Ordering::Relaxed);
    let srv = srv.restart().await;
    sqlx::query(due).execute(&srv.state.db).await.unwrap();
    let last = wait(30, "the last attempt", || async { row(&srv).await.filter(|d| d["next_attempt_at"].is_null()) }).await;
    assert_eq!((last["status"].clone(), last["payload"].clone()), (json!("sent"), Value::Null), "{last}");
    assert!(refused(&last, "accepted for 2 of 3") && refused(&last, "gone@") && !refused(&last, "later@"), "{last}");
    assert_eq!(*boxes.got.lock().unwrap(), ["here@ilios.test", "later@ilios.test"], "one copy for everybody");
    let list: Vec<String> =
        sqlx::query_scalar("SELECT unnest(refused_recipients) FROM notification_channels").fetch_all(&srv.state.db).await.unwrap();
    assert_eq!(list, ["gone@ilios.test"]);
    let n = timeline_kinds(&srv, inc).await.into_iter().filter(|k| k == "notification").count();
    assert_eq!(n, 1, "the timeline says it once");
    srv.stop().await;
}

/// Migration 0073 fills the state of the channels from the log. The database
/// of the test is new, so its last statement runs again on made up entries.
#[tokio::test]
async fn a_channel_that_was_switched_off_is_not_taken_for_a_dead_one() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let sql = include_str!("../migrations/0073_channel_outcomes.sql");
    let fill = &sql[sql.find("UPDATE notification_channels").unwrap()..];
    let log = [
        ("off", vec![("sent", ""), ("failed", "[invalid_config] invalid channel configuration: the channel is disabled")]),
        ("dead", vec![("sent", ""), ("failed", "[rejected] 400")]),
        (
            "dead and off",
            vec![("failed", "[rejected] 400"), ("failed", "[invalid_config] invalid channel configuration: the channel is disabled")],
        ),
        ("fine", vec![("failed", "[rejected] 400"), ("sent", "")]),
    ];
    for (name, entries) in &log {
        let id: Uuid = webhook(&admin, name, "http://127.0.0.1:9/").await.parse().unwrap();
        for (i, (status, error)) in entries.iter().enumerate() {
            sqlx::query(
                "INSERT INTO notification_deliveries (id, ts, channel_id, channel_name, channel_kind, trigger, status, subject, error)
                 VALUES ($1, now() - interval '1 day' + make_interval(hours => $2), $3, $4, 'webhook', 'test', $5, '', $6)",
            )
            .bind(Uuid::now_v7())
            .bind(i as i32)
            .bind(id)
            .bind(name)
            .bind(status)
            .bind(error)
            .execute(&srv.state.db)
            .await
            .unwrap();
        }
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(fill.to_string())).execute(&srv.state.db).await.unwrap();
    let failing: Vec<String> = sqlx::query_scalar("SELECT name FROM notification_channels WHERE failing_since IS NOT NULL ORDER BY name")
        .fetch_all(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(failing, ["dead", "dead and off"]);
    srv.stop().await;
}

#[tokio::test]
async fn a_dead_channel_is_a_problem_until_something_arrives() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    rx.set_status(400);
    let w = webhook(&admin, "broken", &format!("{}/in", rx.url)).await;
    policy(&admin, json!({ "name": "all", "triggers": ["incident_created"], "min_severity": "info", "channel_ids": [w] })).await;
    let sys = create_system(&srv, "sys", 2).await;
    // the state of the component as of a collection that began after now
    let state = || async {
        let from = chrono::Utc::now();
        wait(45, "a new status", || async {
            let (_, b) = admin.get("/system/status").await;
            let at = b["collected_at"].as_str()?.parse::<chrono::DateTime<chrono::Utc>>().ok()?;
            let c = b["components"].as_array()?.iter().find(|c| c["id"] == "notifications")?.clone();
            // `collected_at` is the end of the collection, which takes well under 5 seconds
            (at > from + chrono::Duration::seconds(5)).then_some(c)
        })
        .await
    };
    assert_eq!(state().await["state"], "ok");

    // given up a day after it was created
    let inc = seed_incident(&srv, sys, 3, "will fail", "x", &["m"]).await;
    announce(&srv, inc).await;
    wait(20, "failed delivery", || async { (!deliveries(&srv, "status = 'failed'").await.is_empty()).then_some(()) }).await;
    for q in [
        "UPDATE notification_deliveries SET ts = now() - interval '25 hours'",
        "UPDATE notification_channels SET failing_since = failing_since - interval '3 hours', last_failure_at = last_failure_at - interval '3 hours'",
    ] {
        sqlx::query(q).execute(&srv.state.db).await.unwrap();
    }
    let c = state().await;
    assert_eq!(c["state"], "warning", "nothing was sent since the failure: {c}");
    assert!(c["detail"].as_str().unwrap().contains("broken"), "{c}");
    assert_eq!((c["data"]["failing_channels"][0]["id"].clone(), c["data"]["failed_last_hour"].clone()), (json!(w), json!(1)), "{c}");

    // a channel that is not in use is no problem, and switching it on again does not repair it
    let path = format!("/notifications/channels/{w}");
    assert_eq!(admin.patch(&path, json!({ "enabled": false })).await.0, StatusCode::OK);
    assert_eq!(state().await["state"], "ok");
    assert_eq!(admin.patch(&path, json!({ "enabled": true })).await.0, StatusCode::OK);
    assert_eq!(state().await["state"], "warning");
    rx.set_status(200);
    let (s, b) = admin.post(&format!("{path}/test"), json!({})).await;
    assert_eq!((s, b["ok"].clone()), (StatusCode::OK, json!(true)), "{b}");
    assert_eq!(state().await["state"], "ok");
    srv.stop().await;
}
