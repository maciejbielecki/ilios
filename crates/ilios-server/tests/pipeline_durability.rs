//! Nothing that was acknowledged gets lost: the server is killed or restarted
//! between storing events and evaluating them, between an incident and its
//! notification, and while the database is away. Plus the parts that watch
//! over it: offline agents, system status, retention.

#[path = "ainotify_common/mod.rs"]
mod ainotify_common;
mod pipeline_common;

use std::time::Duration;

use ainotify_common::MockReceiver;
use ilios_server::pipeline::incidents::{Incoming, handle};
use pipeline_common::common::Halted;
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{Connection as _, PgConnection};
use uuid::Uuid;

use pipeline_common::common;

/// End the server as a crash would: no drain, no goodbye.
async fn kill(srv: TestServer) -> Halted {
    let TestServer { handle, dir, db, tls, .. } = srv;
    if let Some(h) = handle {
        h.abort();
        let _ = h.await;
    }
    Halted { dir, db, tls }
}

async fn count(url: &str, sql: &str) -> i64 {
    let mut c = PgConnection::connect(url).await.unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string())).fetch_one(&mut c).await.unwrap()
}

/// Holds a lock on `table`, so that whoever writes to it has to wait.
struct Held(PgConnection);

impl Held {
    async fn table(url: &str, table: &str) -> Held {
        let mut c = PgConnection::connect(url).await.unwrap();
        for sql in ["BEGIN".to_string(), format!("LOCK TABLE {table} IN EXCLUSIVE MODE")] {
            sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut c).await.unwrap();
        }
        Held(c)
    }

    async fn release(mut self) {
        sqlx::query("ROLLBACK").execute(&mut self.0).await.unwrap();
    }
}

async fn alerts_to(c: &Client, rx: &MockReceiver, body: Value) {
    let (s, ch) = c
        .post("/notifications/channels", json!({ "name": "hook", "kind": "webhook", "config": { "url": format!("{}/in", rx.url) } }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    let mut p = json!({ "name": "alerts", "min_severity": "info", "channel_ids": [ch["id"]] });
    p.as_object_mut().unwrap().extend(body.as_object().cloned().unwrap());
    let (s, b) = c.post("/notifications/policies", p).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

async fn login(srv: &TestServer) -> Client {
    let c = srv.client();
    c.login(common::ADMIN_USER, common::ADMIN_PASS).await;
    c
}

const BRUTE: &str = "rule_id=auth-bruteforce-source";

#[tokio::test]
async fn events_acknowledged_before_a_crash_are_evaluated_after_it() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();

    // detections cannot be stored: the batch is acknowledged, but not done
    let held = Held::table(&url, "detections").await;
    a.send(&failures(12, "root", "203.0.113.60")).await;
    assert_eq!(count(&url, "SELECT count(*) FROM detection_queue").await, 1, "a row stands for the batch");
    let down = kill(srv).await;
    held.release().await;
    assert_eq!(count(&url, "SELECT count(*) FROM incidents").await, 0);

    let srv = down.start().await;
    let admin = login(&srv).await;
    let inc = wait_for(30, "incident after the crash", || async { incidents(&admin, BRUTE).await.into_iter().next() }).await;
    assert_eq!(inc["host"], "web-01");
    assert!(inc["event_count"].as_i64().unwrap() >= 10, "{inc}");
    wait_for(20, "empty queue", || async { (count(&url, "SELECT count(*) FROM detection_queue").await == 0).then_some(()) }).await;

    // evaluated once: nothing is repeated by another start
    let srv = srv.restart().await;
    let admin = login(&srv).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let l = incidents(&admin, BRUTE).await;
    assert_eq!((l.len(), l[0]["detection_count"].clone()), (1, json!(1)));
    srv.stop().await;
}

#[tokio::test]
async fn a_lost_database_connection_loses_no_detection() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();
    let mut evs = failures(12, "root", "203.0.113.61");
    evs.extend(failures(12, "root", "203.0.113.62"));
    let held = Held::table(&url, "detections").await;
    a.send(&evs).await;
    wait_for(20, "a waiting insert", || async {
        (count(&url, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").await > 0)
            .then_some(())
    })
    .await;
    let sql = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
               WHERE datname = current_database() AND application_name LIKE 'ilios-server%'";
    assert!(count(&url, sql).await > 0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    held.release().await;
    wait_for(30, "both incidents", || async { (incidents(&admin, BRUTE).await.len() == 2).then_some(()) }).await;
    let (_, st) = admin.get("/pipeline/stats").await;
    assert_eq!(st["detections"]["storage_errors"], json!(0), "{st}");
    srv.stop().await;
}

#[tokio::test]
async fn an_overload_is_worked_off_later_and_in_order() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let (s, b) = admin.put("/settings/pipeline.max_queue_events", json!({ "value": 1000 })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();
    let held = Held::table(&url, "detections").await;
    a.send(&failures(12, "root", "203.0.113.63")).await; // keeps the worker busy
    for _ in 0..4 {
        a.send(&(0..600).map(|_| marker("noise")).collect::<Vec<_>>()).await;
    }
    // these are far behind the limit, and form a sequence with each other
    a.send(&failures(6, "alice", "198.51.100.64")).await;
    a.send(&[login_success("alice", "198.51.100.64")]).await;
    wait_for(20, "events left to the table", || async {
        let (_, st) = admin.get("/pipeline/stats").await;
        (st["queue"]["events_deferred"].as_u64()? > 0).then_some(())
    })
    .await;
    held.release().await;
    wait_for(40, "sequence across the overload", || async {
        incidents(&admin, "rule_id=auth-success-after-failures").await.into_iter().next()
    })
    .await;
    let st = wait_for(20, "caught up", || async {
        let (_, st) = admin.get("/pipeline/stats").await;
        (st["queue"]["catching_up"] == json!(false)).then_some(st)
    })
    .await;
    assert_eq!(st["queue"]["events_shed"], json!(0), "{st}");
    assert_eq!(st["queue"]["events_processed"], json!(12 + 4 * 600 + 7), "each event once: {st}");
    srv.stop().await;
}

#[tokio::test]
async fn an_incident_stored_before_a_crash_is_notified_after_it() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    alerts_to(&admin, &rx, json!({})).await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();

    // the incident is stored, its notification cannot be planned
    let held = Held::table(&url, "notification_deliveries").await;
    a.send(&failures(12, "root", "203.0.113.70")).await;
    wait_for(20, "incident", || async { incidents(&admin, BRUTE).await.into_iter().next() }).await;
    assert_eq!(count(&url, "SELECT count(*) FROM notification_outbox").await, 1);
    let down = kill(srv).await;
    held.release().await;
    assert_eq!(rx.count(), 0);

    // it starts while the channel is down
    rx.set_status(503);
    let srv = down.start().await;
    let row =
        "SELECT count(*) FROM notification_deliveries WHERE status = 'queued' AND attempts >= 3 AND error <> '' AND claimed_at IS NULL";
    wait_for(30, "a failed attempt that stays queued", || async { (count(&url, row).await == 1).then_some(()) }).await;
    let admin = login(&srv).await;
    let (_, m) = admin.get("/modules/notify.webhook").await;
    assert_eq!(m["health"]["state"], "degraded", "{m}");

    // and is killed again before the channel is back
    let down = kill(srv).await;
    rx.set_status(200);
    let failed = rx.count();
    let mut c = PgConnection::connect(&url).await.unwrap();
    sqlx::query("UPDATE notification_deliveries SET next_attempt_at = now() WHERE status = 'queued'").execute(&mut c).await.unwrap();
    let srv = down.start().await;
    wait_for(30, "delivery", || async {
        (count(&url, "SELECT count(*) FROM notification_deliveries WHERE status = 'sent' AND payload IS NULL").await == 1).then_some(())
    })
    .await;
    let srv = srv.restart().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(rx.count(), failed + 1, "delivered exactly once");
    assert_eq!(rx.requests().last().unwrap().body["notification"]["trigger"], "incident_created");
    srv.stop().await;
}

#[tokio::test]
async fn a_final_failure_is_recorded_and_not_repeated() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    rx.set_status(400);
    alerts_to(&admin, &rx, json!({})).await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    a.send(&failures(12, "root", "203.0.113.71")).await;
    wait_for(30, "final failure", || async {
        (count(&srv.db.url, "SELECT count(*) FROM notification_deliveries WHERE status = 'failed' AND next_attempt_at IS NULL").await == 1)
            .then_some(())
    })
    .await;
    assert_eq!(rx.count(), 1);
    srv.stop().await;
}

fn detection(rule_id: &str, a: &Agent) -> ilios_detect::Detection {
    serde_json::from_value(json!({
        "id": Uuid::now_v7(), "ts": chrono::Utc::now(), "rule_id": rule_id, "rule_name": rule_id, "source": "rule", "severity": "high",
        "confidence": 0.6, "category": "test", "title": rule_id, "group_key": rule_id, "system_id": a.system_id, "agent_id": a.id
    }))
    .expect("detection")
}

#[tokio::test]
async fn activity_after_a_quiet_period_is_notified_again() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    alerts_to(&admin, &rx, json!({})).await;
    let a = enroll(&srv, &admin, None, "web-01").await;
    let svc = ilios_server::pipeline::service(&srv.state).expect("pipeline running");
    let hit = || async { handle(&srv.state, &svc, None, vec![Incoming::engine(detection("again", &a))]).await.expect("stored") };
    let id = hit().await.incidents_created[0];
    wait_for(20, "first notification", || async { (rx.count() == 1).then_some(()) }).await;
    // more of the same: no news
    hit().await;
    hit().await;
    let quiet = "UPDATE incidents SET last_detection_at = now() - interval '25 hours' WHERE id = $1";
    sqlx::query(quiet).bind(id).execute(&srv.state.db).await.unwrap();
    assert_eq!(hit().await.incidents_updated, vec![id], "still the same incident");
    wait_for(20, "second notification", || async { (rx.count() == 2).then_some(()) }).await;
    let title = rx.requests()[1].body["notification"]["title"].as_str().unwrap().to_string();
    assert!(title.starts_with("Recurred"), "{title}");
    // once per quiet period
    hit().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(rx.count(), 2);
    srv.stop().await;
}

#[tokio::test]
async fn agents_that_vanish_while_the_server_is_down_are_reported_once() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    // the severity filter is about incidents, not about computers
    alerts_to(&admin, &rx, json!({ "triggers": ["agent_offline", "agent_online"], "min_severity": "high" })).await;
    let dead = enroll(&srv, &admin, None, "dead").await;
    let laptop = enroll(&srv, &admin, None, "laptop").await;
    let mut alive = enroll(&srv, &admin, None, "alive").await;
    let (s, b) = admin.patch(&format!("/agents/{}", laptop.id), json!({ "often_off": true })).await;
    assert_eq!((s, b["often_off"].clone()), (StatusCode::OK, json!(true)), "{b}");
    let (s, b) = admin.put("/settings/agents.offline_grace_secs", json!({ "value": 0 })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // the threshold is also the least time a start waits for heartbeats
    let (s, b) = admin.put("/settings/agents.offline_after_secs", json!({ "value": 10 })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    alive.heartbeat().await.expect("heartbeat");
    let url = srv.db.url.clone();

    let down = srv.halt().await;
    let mut c = PgConnection::connect(&url).await.unwrap();
    sqlx::query("UPDATE agents SET last_seen_at = now() - interval '10 minutes'").execute(&mut c).await.unwrap();
    let srv = down.start().await;
    // one comes back in time
    sqlx::query("UPDATE agents SET last_seen_at = now() + interval '5 minutes' WHERE id = $1")
        .bind(alive.id)
        .execute(&mut c)
        .await
        .unwrap();
    wait_for(40, "offline alert", || async { (rx.count() == 1).then_some(()) }).await;
    let n = rx.requests()[0].body["notification"].clone();
    assert_eq!((n["trigger"].clone(), n["host"].clone()), (json!("agent_offline"), json!("dead")), "{n}");

    // another start does not repeat it
    let srv = srv.restart().await;
    tokio::time::sleep(Duration::from_secs(17)).await;
    assert_eq!(rx.count(), 1, "{:?}", rx.requests().iter().map(|r| r.body["notification"]["title"].clone()).collect::<Vec<_>>());

    // back again; the other two were never gone as far as anybody was told
    sqlx::query("UPDATE agents SET last_seen_at = now() + interval '5 minutes'").execute(&mut c).await.unwrap();
    // (the policy says high and above, and good news is low)
    let waiting = "SELECT count(*) FROM agents WHERE offline_notified_at IS NOT NULL";
    wait_for(20, "return noticed", || async { (count(&url, waiting).await == 0).then_some(()) }).await;
    let _ = dead;
    srv.stop().await;
}

#[tokio::test]
async fn an_outage_right_after_another_is_reported_when_it_lasts() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    alerts_to(&admin, &rx, json!({ "triggers": ["agent_offline", "agent_online"] })).await;
    let pc = enroll(&srv, &admin, None, "pc").await;
    for (k, v) in [("agents.offline_grace_secs", 0), ("agents.offline_after_secs", 10)] {
        let (s, b) = admin.put(&format!("/settings/{k}"), json!({ "value": v })).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let set = |q: &'static str| sqlx::query(q).bind(pc.id).execute(&srv.state.db);
    let trigger = |n: usize| rx.requests()[n].body["notification"]["trigger"].clone();
    let (away, here) = (
        "UPDATE agents SET last_seen_at = now() - interval '10 minutes' WHERE id = $1",
        "UPDATE agents SET last_seen_at = now() + interval '1 hour' WHERE id = $1",
    );
    set(away).await.unwrap();
    wait_for(40, "offline", || async { (rx.count() == 1).then_some(()) }).await;
    set(here).await.unwrap();
    wait_for(20, "back online", || async { (rx.count() == 2).then_some(()) }).await;
    assert_eq!((trigger(0), trigger(1)), (json!("agent_offline"), json!("agent_online")));

    // it goes on and off: no flood
    for q in [away, here, away] {
        set(q).await.unwrap();
        tokio::time::sleep(Duration::from_secs(7)).await;
    }
    assert_eq!(rx.count(), 2);
    let told = "SELECT count(*) FROM agents WHERE offline_notified_at IS NOT NULL";
    assert_eq!(count(&srv.db.url, told).await, 0, "nobody was told, and nothing says so");
    // still away when the pause is over; the window of the policy against duplicates is not
    set("UPDATE agents SET offline_reported_at = now() - interval '16 minutes' WHERE id = $1").await.unwrap();
    wait_for(20, "second outage", || async { (rx.count() == 3).then_some(()) }).await;
    assert_eq!(trigger(2), json!("agent_offline"));
    srv.stop().await;
}

#[tokio::test]
async fn changes_through_the_api_are_stored_together_with_their_notification() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    alerts_to(&admin, &rx, json!({ "triggers": ["incident_created", "incident_status_changed"] })).await;
    let a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();

    // the intent cannot be stored: then there is no incident either
    let held = Held::table(&url, "notification_outbox").await;
    let body = json!({ "title": "by hand", "severity": "high", "category": "test", "system_id": a.system_id });
    let mut request = Box::pin(admin.post("/incidents", body));
    assert!(tokio::time::timeout(Duration::from_secs(2), &mut request).await.is_err(), "the incident waits for its intent");
    assert_eq!(count(&url, "SELECT count(*) FROM incidents").await, 0);
    held.release().await;
    let (s, inc) = request.await;
    assert_eq!(s, StatusCode::CREATED, "{inc}");
    wait_for(20, "message", || async { (rx.count() == 1).then_some(()) }).await;

    // whatever the status was a minute ago, the last message tells the present one
    for (i, status) in ["resolved", "open", "resolved"].into_iter().enumerate() {
        let (s, b) = admin.patch(&format!("/incidents/{}", inc["id"].as_str().unwrap()), json!({ "status": status })).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        wait_for(20, "message about the status", || async { (rx.count() == i + 2).then_some(()) }).await;
        let text = rx.requests()[i + 1].body["notification"]["body"].as_str().unwrap().to_string();
        assert!(text.starts_with(&format!("Status is now {status}.")), "{text}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_backlog_that_cannot_be_read_is_not_given_up() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let url = srv.db.url.clone();
    let held = Held::table(&url, "detections").await;
    a.send(&failures(12, "root", "203.0.113.65")).await;
    let down = kill(srv).await;
    held.release().await;
    let mut c = PgConnection::connect(&url).await.unwrap();
    sqlx::query("ALTER TABLE events RENAME TO events_away").execute(&mut c).await.unwrap();
    let srv = down.start().await;
    // more than five attempts, two seconds apart
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(count(&url, "SELECT sum(attempts) FROM detection_queue").await, 0, "not evaluated even once");
    sqlx::query("ALTER TABLE events_away RENAME TO events").execute(&mut c).await.unwrap();
    let admin = login(&srv).await;
    wait_for(20, "incident", || async { incidents(&admin, BRUTE).await.into_iter().next() }).await;
    srv.stop().await;
}

#[tokio::test]
async fn a_reboot_told_late_is_no_stopped_agent() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let svc = ilios_server::pipeline::service(&srv.state).expect("pipeline running");
    let at = |action: &str, minutes: i64| {
        let mut e = ilios_core::Event::new("agent.core", ilios_core::EventCategory::Agent, action);
        e.ts = chrono::Utc::now() - chrono::Duration::minutes(minutes);
        e
    };
    // the server was away for hours; the agent delivers its backlog in two batches
    a.send(&[at("agent_stop", 120)]).await;
    processed(&admin, 1).await;
    ilios_server::pipeline::runner::tick_once(&srv.state, &svc).await;
    a.send(&[at("agent_start", 117)]).await;
    processed(&admin, 2).await;
    ilios_server::pipeline::runner::tick_once(&srv.state, &svc).await;
    let stopped = "rule_id=agent-stopped-not-restarted";
    assert_eq!(incidents(&admin, stopped).await.len(), 0);
    // and one that did not come back
    a.send(&[at("agent_stop", 110), at("agent_note", 60)]).await;
    wait_for(20, "incident", || async { incidents(&admin, stopped).await.into_iter().next() }).await;
    srv.stop().await;
}

#[tokio::test]
async fn one_server_per_database() {
    use ilios_server::db::{self, instance};
    let Some(srv) = TestServer::start().await else { return };
    let url = srv.db.url.clone();
    let cfg = srv.state.config.database.clone();
    let e = instance::acquire(&cfg, Duration::from_secs(1)).await.err().expect("refused").to_string();
    assert!(e.contains("another ILIOS server uses this database (connected from") && e.contains("database.url"), "{e}");
    // command line tools work beside it
    db::migrate(&db::connect(&cfg).await.unwrap()).await.unwrap();

    // the connection is lost: the server goes on, and reserves the database again
    let holders = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND objid = 1229738838
                   AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
    let cut = "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
               WHERE datname = current_database() AND application_name LIKE 'ilios-server lock%'";
    assert_eq!(count(&url, holders).await, 1);
    assert_eq!(count(&url, cut).await, 1);
    wait_for(5, "a free lock", || async { (count(&url, holders).await == 0).then_some(()) }).await;
    wait_for(30, "the lock again", || async { (count(&url, holders).await == 1).then_some(()) }).await;
    assert_eq!(srv.client().get("/health").await.0, StatusCode::OK);

    // another one was faster: this one ends
    assert_eq!(count(&url, cut).await, 1);
    let other = instance::acquire(&cfg, Duration::from_secs(5)).await.expect("free now");
    let TestServer { handle, dir, db, tls, .. } = srv;
    let end = tokio::time::timeout(Duration::from_secs(60), handle.unwrap()).await.expect("ends").unwrap();
    assert!(end.unwrap_err().to_string().contains("another ILIOS server"));
    // which one may follow once the other has ended
    let mut next = Box::pin(Halted { dir, db, tls }.start());
    assert!(tokio::time::timeout(Duration::from_secs(2), &mut next).await.is_err(), "it waits for the other one to end");
    other.release().await;
    next.await.stop().await;
}

#[tokio::test]
async fn system_status_retention_and_default_policy() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let url = srv.db.url.clone();

    // a fresh installation has a policy that waits for channels
    let (_, p) = admin.get("/notifications/policies").await;
    let list = p.as_array().or_else(|| p["items"].as_array()).cloned().unwrap_or_default();
    assert_eq!((list.len(), list[0]["name"].clone(), list[0]["enabled"].clone()), (1, json!("Important alerts"), json!(true)), "{p}");

    let st = wait_for(20, "status", || async {
        let (s, b) = admin.get("/system/status").await;
        assert_eq!(s, StatusCode::OK, "{b}");
        (b["state"] != json!("unknown")).then_some(b)
    })
    .await;
    let ids: Vec<&str> = st["components"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["database", "detection", "notifications", "retention", "disk", "certificate", "tasks"]);
    for c in st["components"].as_array().unwrap() {
        // the disk of the test machine is not under test
        assert!(c["id"] == json!("disk") || c["state"] == json!("ok"), "{c}");
    }
    let viewer = srv.user(&admin, "guest", "viewer").await;
    assert_eq!(viewer.get("/system/status").await.0, StatusCode::OK);
    assert_eq!(srv.client().get("/system/status").await.0, StatusCode::UNAUTHORIZED);

    // sign of life: only to a valid address
    let rx = MockReceiver::start().await;
    let (s, _) = admin.put("/settings/monitoring.heartbeat_url", json!({ "value": "ftp://x" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let facts = ilios_server::system_status::facts(&srv.state);
    assert!(!ilios_server::system_status::beat(&srv.state, &facts).await, "off by default");
    let (s, b) = admin.put("/settings/monitoring.heartbeat_url", json!({ "value": format!("{}/ping/abc", rx.url) })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    if st["state"] != json!("failed") {
        assert!(ilios_server::system_status::beat(&srv.state, &facts).await);
        assert_eq!(rx.requests()[0].path, "/ping/abc");
    }

    // retention: old partitions go, a step that fails does not stop the others
    let mut c = PgConnection::connect(&url).await.unwrap();
    for sql in [
        "CREATE TABLE events_20200101 PARTITION OF events FOR VALUES FROM ('2020-01-01 00:00+00') TO ('2020-01-02 00:00+00')",
        "INSERT INTO metric_event_ids (event_id, ts) SELECT gen_random_uuid(), now() - interval '400 days' FROM generate_series(1, 25000)",
        "ALTER TABLE sessions RENAME TO sessions_away",
    ] {
        sqlx::query(sql).execute(&mut c).await.unwrap();
    }
    let audit = count(&url, "SELECT count(*) FROM audit_log").await;
    let steps = ilios_server::db::maintenance::apply_retention(&srv.state).await;
    let of = |n: &str| steps.iter().find(|s| s.0 == n).map(|s| s.1.as_ref().ok().copied());
    assert_eq!(of("event partitions"), Some(Some(1)), "{steps:?}");
    assert_eq!(of("metric event ids"), Some(Some(25_000)), "{steps:?}");
    assert_eq!(of("sessions"), Some(None), "{steps:?}");
    assert_eq!(of("closed incidents"), None, "kept unless an administrator decides otherwise");
    sqlx::query("ALTER TABLE sessions_away RENAME TO sessions").execute(&mut c).await.unwrap();
    assert_eq!(count(&url, "SELECT count(*) FROM audit_log").await, audit);

    // optional retention of closed incidents takes their detections along
    let a = enroll(&srv, &admin, None, "web-01").await;
    let svc = ilios_server::pipeline::service(&srv.state).expect("pipeline running");
    let mut ids = Vec::new();
    for rule in ["old-closed", "old-open"] {
        ids.push(handle(&srv.state, &svc, None, vec![Incoming::engine(detection(rule, &a))]).await.expect("stored").incidents_created[0]);
    }
    let old = "UPDATE incidents SET updated_at = now() - interval '40 days', last_event_at = now() - interval '40 days',
               status = CASE WHEN id = $1 THEN 'closed' ELSE status END";
    sqlx::query(old).bind(ids[0]).execute(&mut c).await.unwrap();
    let (s, b) = admin.put("/settings/retention.closed_incidents_days", json!({ "value": 30 })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let steps = ilios_server::db::maintenance::apply_retention(&srv.state).await;
    assert!(steps.iter().any(|s| s.0 == "closed incidents" && s.1.as_ref().is_ok_and(|n| *n == 1)), "{steps:?}");
    assert_eq!(count(&url, "SELECT count(*) FROM incidents").await, 1);
    assert_eq!(count(&url, "SELECT count(*) FROM detections").await, 1);
    srv.stop().await;
}

#[tokio::test]
async fn event_search_uses_indexes_on_past_days() {
    let Some(srv) = TestServer::start().await else { return };
    let url = srv.db.url.clone();
    let mut c = PgConnection::connect(&url).await.unwrap();
    sqlx::query(
        "INSERT INTO events (id, ts, agent_id, system_id, os, host, module, category, action, message, process_name, process_cmdline, data)
         SELECT gen_random_uuid(), date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '3 hours', gen_random_uuid(),
                gen_random_uuid(), 'linux', 'Host-' || (i % 100), 'm', 'process', 'process_start',
                md5(i::text) || CASE WHEN i = 7 THEN ' needle' ELSE '' END, 'bash', md5((-i)::text), '{}' FROM generate_series(1, 20000) i",
    )
    .execute(&mut c)
    .await
    .unwrap();
    assert!(ilios_server::db::search_index::build_missing(&srv.state.db_work).await.unwrap() >= 3);
    assert_eq!(ilios_server::db::search_index::build_missing(&srv.state.db_work).await.unwrap(), 0, "only what is missing");
    let plan = |sql: &'static str| {
        let url = url.clone();
        async move {
            let mut c = PgConnection::connect(&url).await.unwrap();
            let l: Vec<String> = sqlx::query_scalar(sql).fetch_all(&mut c).await.unwrap();
            l.join("\n")
        }
    };
    let p = plan(
        "EXPLAIN SELECT * FROM events e WHERE e.ts >= now() - interval '2 days' AND lower(e.host) = lower('HOST-5') ORDER BY e.ts DESC LIMIT 100",
    )
    .await;
    assert!(p.contains("host_lc_idx"), "{p}");
    if count(&url, "SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm'").await == 1 {
        let p = plan(
            "EXPLAIN SELECT * FROM events e WHERE e.ts >= now() - interval '2 days' AND (e.message ILIKE '%needle%' OR
             e.process_name ILIKE '%needle%' OR e.file_path ILIKE '%needle%' OR e.process_cmdline ILIKE '%needle%' OR
             (e.process_cmdline IS NULL AND e.process_name IS NOT NULL AND e.data->'process'->>'cmdline' ILIKE '%needle%'))
             ORDER BY e.ts DESC, e.id DESC LIMIT 100",
        )
        .await;
        assert!(p.contains("text_trgm_idx") && p.contains("cmdline_trgm_idx"), "{p}");
    }
    let admin = srv.admin().await;
    let (s, r) = admin.get("/events?range=2d&q=NEEDLE").await;
    assert_eq!((s, r["items"].as_array().map(Vec::len)), (StatusCode::OK, Some(1)), "{r}");
    srv.stop().await;
}

#[tokio::test]
async fn a_missing_partition_is_created_around_its_events_or_reported() {
    let Some(srv) = TestServer::start().await else { return };
    let url = srv.db.url.clone();
    let mut c = PgConnection::connect(&url).await.unwrap();
    let day = chrono::Utc::now().date_naive() + chrono::Duration::days(1);
    let part = format!("events_{}", day.format("%Y%m%d"));
    for sql in [
        format!("DROP TABLE {part}"),
        format!(
            "INSERT INTO events (id, ts, agent_id, system_id, os, module, category, action, data)
             SELECT gen_random_uuid(), '{day}T10:00:00Z', gen_random_uuid(), gen_random_uuid(), 'linux', 'm', 'system', 'x', '{{}}'
             FROM generate_series(1, 3)"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut c).await.unwrap();
    }
    assert_eq!(count(&url, "SELECT count(*) FROM events_default").await, 3);
    assert_eq!(ilios_server::db::ensure_partitions(&srv.state.db_work).await.unwrap(), 1);
    assert_eq!(count(&url, "SELECT count(*) FROM events_default").await, 0);
    assert_eq!(count(&url, &format!("SELECT count(*) FROM {part}")).await, 3);

    // a name that is taken by something else
    for sql in [format!("DROP TABLE {part}"), "ALTER TABLE events RENAME TO events_away".to_string()] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut c).await.unwrap();
    }
    assert!(ilios_server::db::ensure_partitions(&srv.state.db_work).await.is_err(), "the caller hears of it");
    srv.stop().await;
}
