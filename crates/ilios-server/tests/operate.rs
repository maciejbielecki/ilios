//! Running ILIOS day by day: maintenance windows, the summary, staged agent
//! updates and collection profiles.

#[path = "ainotify_common/mod.rs"]
mod ainotify_common;
mod pipeline_common;

use std::time::Duration;

use ainotify_common::MockReceiver;
use chrono::{DateTime, Utc};
use ilios_server::pipeline::incidents::{Incoming, handle};
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use pipeline_common::common;

async fn webhook(c: &Client, rx: &MockReceiver, name: &str) -> Value {
    let (s, ch) = c
        .post("/notifications/channels", json!({ "name": name, "kind": "webhook", "config": { "url": format!("{}/{name}", rx.url) } }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    ch["id"].clone()
}

async fn policy(c: &Client, channel: &Value, body: Value) {
    let mut p = json!({ "name": "p", "min_severity": "info", "channel_ids": [channel] });
    p.as_object_mut().unwrap().extend(body.as_object().cloned().unwrap());
    let (s, b) = c.post("/notifications/policies", p).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

async fn setting(c: &Client, key: &str, value: Value) {
    let (s, b) = c.put(&format!("/settings/{key}"), json!({ "value": value })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

async fn sql(srv: &TestServer, q: &str) {
    sqlx::query(sqlx::AssertSqlSafe(q.to_string())).execute(&srv.state.db).await.unwrap();
}

async fn count(srv: &TestServer, q: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(q.to_string())).fetch_one(&srv.state.db).await.unwrap()
}

/// Titles of the messages that arrived at `path`.
fn titles(rx: &MockReceiver, path: &str) -> Vec<String> {
    let of = |r: &ainotify_common::Recorded| r.body["notification"]["title"].as_str().unwrap_or_default().to_string();
    rx.requests().iter().filter(|r| r.path == path).map(of).collect()
}

async fn detect(srv: &TestServer, a: &Agent, rule: &str, severity: &str) -> Uuid {
    let d = serde_json::from_value(json!({
        "id": Uuid::now_v7(), "ts": Utc::now(), "rule_id": rule, "rule_name": rule, "source": "rule", "severity": severity,
        "confidence": 0.6, "category": "test", "title": rule, "group_key": rule, "system_id": a.system_id, "agent_id": a.id
    }))
    .unwrap();
    let svc = ilios_server::pipeline::service(&srv.state).expect("pipeline running");
    let out = handle(&srv.state, &svc, None, vec![Incoming::engine(d)]).await.expect("stored");
    out.incidents_created.first().or(out.incidents_updated.first()).copied().unwrap()
}

// ---------------------------------------------------------------- maintenance windows

fn once(mins: i64) -> Value {
    json!({ "type": "once", "starts_at": Utc::now() - chrono::Duration::minutes(1), "ends_at": Utc::now() + chrono::Duration::minutes(mins) })
}

#[tokio::test]
async fn weekly_windows_keep_their_local_time() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut ids = Vec::new();
    for (days, from, to) in [
        (json!(["sat"]), "22:00", "04:00"), // the clock changes in between
        (json!(["mon", "tue"]), "08:00", "08:00"),
        (json!(["sun"]), "02:30", "03:15"), // the start does not exist on one Sunday
    ] {
        let (s, b) = admin
            .post(
                "/maintenance-windows",
                json!({ "name": "w", "scope_type": "all",
                "schedule": { "type": "weekly", "weekdays": days, "start_time": from, "end_time": to, "time_zone": "europe/warsaw" } }),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        assert_eq!(b["schedule"]["time_zone"], "Europe/Warsaw");
        ids.push(b["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    let at = |id: Uuid, t: &str| {
        let t: DateTime<Utc> = t.parse().unwrap();
        let db = srv.state.db.clone();
        async move {
            let (s, e): (DateTime<Utc>, DateTime<Utc>) =
                sqlx::query_as("SELECT o.starts_at, o.ends_at FROM maintenance_windows w, maintenance_occurrence(w, $2) o WHERE w.id = $1")
                    .bind(id)
                    .bind(t)
                    .fetch_one(&db)
                    .await
                    .unwrap();
            format!("{} {}", s.format("%m-%dT%H:%M"), e.format("%m-%dT%H:%M"))
        }
    };
    // winter, over the change to summer time, summer, over the change back
    assert_eq!(at(ids[0], "2026-03-18T00:00:00Z").await, "03-21T21:00 03-22T03:00");
    assert_eq!(at(ids[0], "2026-03-29T01:59:00Z").await, "03-28T21:00 03-29T02:00");
    assert_eq!(at(ids[0], "2026-03-29T02:00:00Z").await, "04-04T20:00 04-05T02:00");
    assert_eq!(at(ids[0], "2026-10-25T02:30:00Z").await, "10-24T20:00 10-25T03:00");
    // the same start and end: a whole day, and one occurrence follows the other
    assert_eq!(at(ids[1], "2026-01-06T06:59:00Z").await, "01-05T07:00 01-06T07:00");
    assert_eq!(at(ids[1], "2026-01-06T07:00:00Z").await, "01-06T07:00 01-07T07:00");
    assert_eq!(at(ids[1], "2026-01-07T07:00:00Z").await, "01-12T07:00 01-13T07:00");
    assert_eq!(at(ids[2], "2026-03-28T12:00:00Z").await, "03-29T00:30 03-29T01:15");
    srv.stop().await;
}

#[tokio::test]
async fn maintenance_windows_are_checked_and_audited() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let weekly = |tz: &str, days: Value, from: &str| json!({ "type": "weekly", "weekdays": days, "start_time": from, "end_time": "04:00", "time_zone": tz });
    let ok = weekly("Europe/Warsaw", json!(["mon"]), "22:00");
    for (body, field) in [
        (json!({ "scope_type": "all", "schedule": ok }), "name"),
        (json!({ "name": "x", "schedule": ok }), "scope_type"),
        (json!({ "name": "x", "scope_type": "all" }), "schedule"),
        (json!({ "name": "x", "scope_type": "agent", "schedule": ok }), "scope_id"),
        (json!({ "name": "x", "scope_type": "system", "scope_id": Uuid::now_v7(), "schedule": ok }), "scope_id"),
        (json!({ "name": "x", "scope_type": "all", "scope_id": Uuid::now_v7(), "schedule": ok }), "scope_id"),
        (json!({ "name": "x", "scope_type": "all", "schedule": weekly("Mars/Base", json!(["mon"]), "22:00") }), "schedule.time_zone"),
        (json!({ "name": "x", "scope_type": "all", "schedule": weekly("UTC", json!([]), "22:00") }), "schedule.weekdays"),
        (json!({ "name": "x", "scope_type": "all", "schedule": weekly("UTC", json!(["mon"]), "25:00") }), "schedule.start_time"),
        (json!({ "name": "x", "scope_type": "all", "schedule": once(-1) }), "schedule.ends_at"),
        (json!({ "name": "x", "scope_type": "all", "schedule": once(60 * 24 * 40) }), "schedule.ends_at"),
    ] {
        let (s, b) = admin.post("/maintenance-windows", body.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body} {b}");
        assert!(b["error"]["details"]["fields"][field].is_string(), "{field}: {b}");
    }
    let analyst = srv.user(&admin, "ann", "analyst").await;
    let body = json!({ "name": "Patch day", "scope_type": "all", "schedule": ok });
    assert_eq!(analyst.post("/maintenance-windows", body.clone()).await.0, StatusCode::FORBIDDEN);
    let (s, w) = admin.post("/maintenance-windows", body).await;
    assert_eq!(s, StatusCode::CREATED, "{w}");
    let path = format!("/maintenance-windows/{}", w["id"].as_str().unwrap());
    assert_eq!(analyst.get(&path).await.0, StatusCode::OK);
    // a change of one part keeps the others
    let (s, w) = admin.patch(&path, json!({ "enabled": false, "reason": "moved" })).await;
    assert_eq!((s, w["state"].clone(), w["next"].clone()), (StatusCode::OK, json!("disabled"), json!(null)), "{w}");
    assert_eq!((w["schedule"].clone(), w["name"].clone()), (ok, json!("Patch day")));
    let (_, l) = admin.get("/maintenance-windows?active=true").await;
    assert_eq!(l["total"], 0);
    assert_eq!(admin.delete(&path).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.get(&path).await.0, StatusCode::NOT_FOUND);
    let log = audit_actions(&srv).await;
    for a in ["create", "update", "delete"] {
        assert!(log.contains(&format!("maintenance_window.{a}")), "{log:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_window_holds_back_its_scope_and_ends_with_one_summary() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let (all, high) = (webhook(&admin, &rx, "all").await, webhook(&admin, &rx, "high").await);
    let triggers = json!(["incident_created", "incident_escalated", "agent_offline"]);
    policy(&admin, &all, json!({ "triggers": triggers })).await;
    policy(&admin, &high, json!({ "triggers": ["incident_created"], "min_severity": "high" })).await;
    setting(&admin, "agents.offline_grace_secs", json!(0)).await;
    setting(&admin, "agents.offline_after_secs", json!(5)).await;
    let inside = enroll(&srv, &admin, None, "patched").await;
    let outside = enroll(&srv, &admin, None, "other").await;
    sql(&srv, "UPDATE agents SET last_seen_at = now() + interval '10 minutes'").await;

    let (s, w) = admin
        .post(
            "/maintenance-windows",
            json!({ "name": "Patching", "scope_type": "system", "scope_id": inside.system_id, "schedule": once(30) }),
        )
        .await;
    assert_eq!((s, w["state"].clone()), (StatusCode::CREATED, json!("active")), "{w}");
    let path = format!("/maintenance-windows/{}", w["id"].as_str().unwrap());

    detect(&srv, &inside, "held-medium", "medium").await;
    detect(&srv, &inside, "held-high", "high").await;
    detect(&srv, &inside, "passes-critical", "critical").await;
    detect(&srv, &outside, "elsewhere", "medium").await;
    sql(&srv, &format!("UPDATE agents SET last_seen_at = now() - interval '1 hour' WHERE id = '{}'", inside.id)).await;
    wait_for(30, "everything planned", || async {
        let noted = count(&srv, "SELECT count(*) FROM maintenance_held").await;
        (noted == 3 && rx.count() == 3).then_some(())
    })
    .await;
    let mut now = titles(&rx, "/all");
    now.sort();
    assert_eq!(now, ["elsewhere", "passes-critical"]);
    assert_eq!(titles(&rx, "/high"), ["passes-critical"]);
    assert_eq!(incidents(&admin, "").await.len(), 4, "incidents are stored as always");
    // a restart in the window changes nothing
    let srv = srv.restart().await;
    let admin = srv.client();
    admin.login(common::ADMIN_USER, common::ADMIN_PASS).await;
    let (_, w) = admin.get(&path).await;
    assert_eq!((w["last"]["held_incidents"].clone(), w["last"]["silent_agents"].clone()), (json!(2), json!(1)), "{w}");
    assert_eq!(rx.count(), 3);

    // ended early: one summary for each channel with what it would have got, and the computer that is still silent
    let (s, w) = admin.patch(&path, json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::OK, "{w}");
    wait_for(40, "summaries and offline alert", || async { (rx.count() == 6).then_some(()) }).await;
    let to_all = titles(&rx, "/all")[2..].to_vec();
    assert!(to_all.contains(&"Maintenance \"Patching\" is over: 2 incidents, 1 computer did not report".to_string()), "{to_all:?}");
    assert!(to_all.contains(&"Agent patched is offline".to_string()), "{to_all:?}");
    assert_eq!(titles(&rx, "/high")[1], "Maintenance \"Patching\" is over: 1 incident");
    let text = rx.requests().iter().find(|r| r.path == "/all" && r.body["notification"]["trigger"] == "maintenance_summary").unwrap().body
        ["notification"]["body"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(text.contains("[HIGH] held-high") && text.contains("[MEDIUM] held-medium"), "{text}");
    assert!(text.contains("patched (still silent)") && !text.contains("passes-critical"), "{text}");

    // after it: as usual again, and the summary is not repeated
    detect(&srv, &inside, "after", "medium").await;
    wait_for(20, "usual alert", || async { titles(&rx, "/all").contains(&"after".to_string()).then_some(()) }).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rx.count(), 7);
    srv.stop().await;
}

#[tokio::test]
async fn attacks_on_ilios_are_never_held_back() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let ch = webhook(&admin, &rx, "all").await;
    policy(&admin, &ch, json!({})).await;
    // nor can somebody who may write rules hide them
    let hide = json!({ "name": "noise", "reason": "x", "conditions": { "category": "ilios_security" } });
    let operator = srv.user(&admin, "oper", "operator").await;
    let (s, b) = operator.post("/suppressions", hide).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let a = enroll(&srv, &admin, None, "web-01").await;
    let (s, b) = admin
        .post("/maintenance-windows", json!({ "name": "All quiet", "scope_type": "all", "schedule": once(30), "hold_critical": true }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    detect(&srv, &a, "critical", "critical").await;
    let alert = ilios_server::auth::alerts::SelfAlert::LoginAttack { failures: 99 };
    ilios_server::auth::alerts::emit_incident(&srv.state, &alert).await.unwrap();
    wait_for(20, "planned", || async {
        (rx.count() == 1 && count(&srv, "SELECT count(*) FROM maintenance_held").await == 1).then_some(())
    })
    .await;
    assert_eq!(titles(&rx, "/all"), ["Many failed logins to ILIOS"]);

    // a window that is deleted while it is active still gives its summary
    assert_eq!(admin.delete(&format!("/maintenance-windows/{}", b["id"].as_str().unwrap())).await.0, StatusCode::NO_CONTENT);
    wait_for(20, "summary", || async { (rx.count() == 2).then_some(()) }).await;
    srv.stop().await;
}

// ---------------------------------------------------------------- summary

#[tokio::test]
async fn the_summary_is_sent_once_for_each_period() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let (s, b) = admin.get("/summary").await;
    assert_eq!((s, b["enabled"].clone(), b["next_at"].clone()), (StatusCode::OK, json!(false), json!(null)), "{b}");
    assert_eq!(admin.post("/summary/send", json!(null)).await.0, StatusCode::CONFLICT, "no channel yet");
    setting(&admin, "agents.offline_grace_secs", json!(0)).await;
    let ch = webhook(&admin, &rx, "mail").await;
    let body = |frequency: &str, hour: i64, tz: &str, ch: &Value| json!({ "enabled": true, "frequency": frequency, "weekday": "wed", "hour": hour, "time_zone": tz, "channel_ids": [ch] });
    for (b, field) in [
        (body("hourly", 8, "UTC", &ch), "frequency"),
        (body("daily", 24, "UTC", &ch), "hour"),
        (body("daily", 8, "Nowhere", &ch), "time_zone"),
        (body("daily", 8, "UTC", &json!(Uuid::now_v7())), "channel_ids"),
        (json!({ "enabled": true, "frequency": "daily", "hour": 8, "time_zone": "UTC", "channel_ids": [] }), "channel_ids"),
    ] {
        let (s, b) = admin.put("/summary", b).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
        assert!(b["error"]["details"]["fields"][field].is_string(), "{b}");
    }
    let viewer = srv.user(&admin, "guest", "viewer").await;
    assert_eq!(viewer.put("/summary", body("daily", 8, "UTC", &ch)).await.0, StatusCode::FORBIDDEN);
    let (s, b) = admin.put("/summary", body("weekly", 8, "europe/warsaw", &ch)).await;
    assert_eq!((s, b["time_zone"].clone(), b["weekday"].clone()), (StatusCode::OK, json!("Europe/Warsaw"), json!("wed")), "{b}");
    let next: DateTime<Utc> = b["next_at"].as_str().unwrap().parse().unwrap();
    assert!(next > Utc::now() && next < Utc::now() + chrono::Duration::days(8), "{b}");

    // nothing happened: said in a message as well
    let (s, b) = admin.post("/summary/send", json!(null)).await;
    assert_eq!((s, b["channels"].clone()), (StatusCode::ACCEPTED, json!(1)), "{b}");
    wait_for(20, "test summary", || async { (rx.count() == 1).then_some(()) }).await;
    let quiet = |t: &str| t.ends_with("all quiet") || t.ends_with("ILIOS needs attention"); // the disk of the test machine
    assert!(titles(&rx, "/mail")[0].starts_with("Weekly summary: ") && quiet(&titles(&rx, "/mail")[0]), "{:?}", titles(&rx, "/mail"));

    let (s, b) = admin.put("/summary", body("daily", 8, "UTC", &ch)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let a = enroll(&srv, &admin, None, "web-01").await;
    let gone = enroll(&srv, &admin, None, "gone").await;
    let laptop = enroll(&srv, &admin, None, "laptop").await;
    detect(&srv, &a, "break-in", "high").await;
    let old = detect(&srv, &a, "last week", "low").await;
    // nothing is due yet
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rx.count(), 1);

    // the server is away for three days and several due times
    let down = srv.halt().await;
    let mut c = <sqlx::PgConnection as sqlx::Connection>::connect(&down.db.url).await.unwrap();
    for q in [
        "UPDATE summary_schedule SET settled_until = settled_until - interval '3 days', period_end = now() - interval '3 days'".to_string(),
        "UPDATE incidents SET created_at = now() - interval '2 days' WHERE title = 'break-in'".to_string(),
        format!("UPDATE incidents SET created_at = now() - interval '4 days', status = 'closed' WHERE id = '{old}'"),
        "UPDATE agents SET last_seen_at = now() + interval '1 hour'".to_string(),
        format!("UPDATE agents SET last_seen_at = now() - interval '1 day' WHERE id IN ('{}', '{}')", gone.id, laptop.id),
        format!("UPDATE agents SET often_off = true WHERE id = '{}'", laptop.id),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(q)).execute(&mut c).await.unwrap();
    }
    let srv = down.start().await;
    wait_for(60, "late summary", || async { (rx.count() == 2).then_some(()) }).await;
    let n = rx.requests()[1].body["notification"].clone();
    let (title, text) = (n["title"].as_str().unwrap(), n["body"].as_str().unwrap());
    assert!(title.starts_with("Daily summary: 1 new incident, 1 computer silent"), "{title}");
    assert_eq!(n["severity"], "high");
    for part in [
        "New incidents: 1 (1 high), in the period before: 1",
        "Open incidents: 1 (1 high)",
        "[HIGH] break-in",
        "1 reporting, 1 silent, 1 switched off",
        "- gone,",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // once, also after another start
    let srv = srv.restart().await;
    tokio::time::sleep(Duration::from_secs(23)).await;
    assert_eq!(rx.count(), 2, "{:?}", titles(&rx, "/mail"));
    assert!(audit_actions(&srv).await.contains(&"summary.update".to_string()));
    srv.stop().await;
}

// ---------------------------------------------------------------- staged agent updates

async fn upload(c: &Client, version: &str, rollout: Option<Value>) -> (StatusCode, Value) {
    let mut form = reqwest::multipart::Form::new()
        .text("version", version.to_string())
        .text("os", OS)
        .text("arch", "x86_64")
        .text("package", "binary")
        .part("file", reqwest::multipart::Part::bytes(format!("build {version}").into_bytes()).file_name("ilios-agent"));
    if let Some(r) = rollout {
        form = form.text("rollout", r.as_str().map_or_else(|| r.to_string(), str::to_string));
    }
    let (s, b, _) = c.send(c.request(reqwest::Method::POST, "/agent-updates").multipart(form)).await;
    (s, b)
}

/// The version that the agent is offered, as it finds out itself.
async fn offered(a: &mut Agent) -> Option<(String, String)> {
    let announced = a.heartbeat().await.unwrap().update_available;
    let r = a
        .link
        .check_update(ilios_proto::v1::UpdateCheckRequest {
            current_version: "0.1.0".into(),
            os: OS.into(),
            arch: "x86_64".into(),
            package: "binary".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(announced, r.available);
    r.available.then_some((r.version, r.artifact_id))
}

async fn runs(a: &mut Agent, version: &str) {
    let mut h: Value = serde_json::from_slice(&hello_json("host")).unwrap();
    h["agent_version"] = json!(version);
    a.link.hello(ilios_proto::v1::HelloRequest { hello_json: serde_json::to_vec(&h).unwrap() }).await.unwrap();
}

/// A Hello with the update settings of the computer, by which it may install only by hand.
async fn by_hand(a: &mut Agent, version: &str) {
    let mut h: Value = serde_json::from_slice(&hello_json("host")).unwrap();
    h["agent_version"] = json!(version);
    h["update"] = json!({ "package": "binary", "enabled": false, "allow_package_updates": false });
    a.link.hello(ilios_proto::v1::HelloRequest { hello_json: serde_json::to_vec(&h).unwrap() }).await.unwrap();
}

async fn install(a: &mut Agent, artifact: &str) -> Result<(), tonic::Status> {
    let req = ilios_proto::v1::UpdateDownloadRequest { artifact_id: artifact.into(), offset: 0 };
    let mut s = a.link.download_update(req).await?.into_inner();
    while s.message().await?.is_some() {}
    Ok(())
}

#[tokio::test]
async fn a_rollout_goes_in_stages_and_stops_on_failures() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let ch = webhook(&admin, &rx, "all").await;
    policy(&admin, &ch, json!({ "triggers": ["system_health"] })).await;
    let mut agents = Vec::new();
    for i in 0..6 {
        agents.push(enroll(&srv, &admin, None, &format!("pc-{i}")).await);
    }
    let first = agents[0].id;
    let rollout = json!({ "test_agents": [first], "percents": [50], "soak_minutes": 30 });
    for (bad, field) in [
        (json!({ "percents": [50, 10] }), "percents"),
        (json!({ "test_agents": [Uuid::now_v7()] }), "test_agents"),
        (json!({ "soak_minutes": 0 }), "soak_minutes"),
        (json!({ "max_failed_percent": 90 }), "max_failed_percent"),
        (json!("sometimes"), "rollout"),
    ] {
        let (s, b) = upload(&admin, "9.0.0", Some(bad)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
        assert!(b["error"]["details"]["fields"][field].is_string(), "{b}");
    }
    let (s, up) = upload(&admin, "9.0.0", Some(rollout.clone())).await;
    assert_eq!((s, up["rollout"]["stage"].clone()), (StatusCode::CREATED, json!(0)), "{up}");
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());

    // the test group only
    let (version, artifact) = offered(&mut agents[0]).await.expect("offered to the test group");
    assert_eq!(version, "9.0.0");
    assert_eq!(offered(&mut agents[1]).await, None);
    assert_eq!(install(&mut agents[1], &artifact).await.unwrap_err().code(), tonic::Code::NotFound);
    install(&mut agents[0], &artifact).await.unwrap();
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["counts"]["installing"].clone(), r["agents"][0]["state"].clone()), (json!(1), json!("installing")), "{r}");
    runs(&mut agents[0], "9.0.0").await;
    let tick = || async { ilios_server::rollouts::tick(&srv.state).await.unwrap() };
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["counts"]["updated"].clone(), r["stage"].clone()), (json!(1), json!(0)), "it has to work for a while: {r}");

    // it worked for long enough: half of the computers
    sql(&srv, "UPDATE agent_rollout_members SET updated_at = now() - interval '31 minutes'").await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["counts"]["healthy"].clone(), r["counts"]["total"].clone()), (json!(1), json!(1), json!(3)), "{r}");
    let joined: Vec<Uuid> = r["agents"].as_array().unwrap().iter().map(|a| a["agent_id"].as_str().unwrap().parse().unwrap()).collect();
    let bad = agents.iter().position(|a| a.id != first && joined.contains(&a.id)).unwrap();
    assert!(offered(&mut agents[bad]).await.is_some());

    // one of them undoes the update
    let mut e = ilios_core::Event::new("agent.core", ilios_core::EventCategory::Agent, "update_rolled_back");
    e.message = "update 9.0.0 was undone".into();
    agents[bad].send(&[e.field("version", "9.0.0")]).await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["state"].clone(), r["agents"][0]["state"].clone()), (json!("stopped"), json!("failed")), "{r}");
    assert!(r["reason"].as_str().unwrap().contains("update 9.0.0 was undone"), "{r}");
    wait_for(20, "notification", || async {
        titles(&rx, "/all").iter().any(|t| t.contains("9.0.0") && t.contains("was stopped")).then_some(())
    })
    .await;
    for a in &mut agents[1..] {
        assert_eq!(offered(a).await, None, "a stopped rollout offers nothing");
    }

    // it does not stand in the way of a later version
    let (s, later) = upload(&admin, "9.0.1", None).await;
    assert_eq!((s, later["rollout"].clone()), (StatusCode::CREATED, json!(null)), "all at once is still the default: {later}");
    for a in &mut agents[1..] {
        assert_eq!(offered(a).await.map(|o| o.0), Some("9.0.1".to_string()));
    }
    assert_eq!(admin.delete(&format!("/agent-updates/{}", later["id"].as_str().unwrap())).await.0, StatusCode::NO_CONTENT);

    // continued by hand: the failure does not count again, and does not hold up the others
    let op = srv.user(&admin, "olga", "operator").await;
    assert_eq!(op.get(&path).await.0, StatusCode::OK);
    assert_eq!(op.post(&format!("{path}/continue"), json!(null)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(admin.post(&format!("{path}/pause"), json!(null)).await.0, StatusCode::CONFLICT);
    let (s, r) = admin.post(&format!("{path}/continue"), json!(null)).await;
    assert_eq!((s, r["state"].clone(), r["counts"]["failed"].clone()), (StatusCode::OK, json!("running"), json!(0)), "{r}");
    let good = agents.iter().position(|a| a.id != first && a.id != agents[bad].id && joined.contains(&a.id)).unwrap();
    let (s, _) = admin.post(&format!("{path}/pause"), json!(null)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(offered(&mut agents[good]).await, None, "paused");
    assert_eq!(admin.post(&format!("{path}/continue"), json!(null)).await.0, StatusCode::OK);
    runs(&mut agents[good], "9.0.0").await;
    tick().await;
    sql(&srv, "UPDATE agent_rollout_members SET updated_at = now() - interval '31 minutes' WHERE updated_at IS NOT NULL").await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["counts"]["total"].clone()), (json!(2), json!(6)), "everybody: {r}");
    // enrolled meanwhile
    let mut new = enroll(&srv, &admin, None, "pc-new").await;
    tick().await;
    assert!(offered(&mut new).await.is_some());
    for a in &mut agents {
        if a.id != first {
            runs(a, "9.0.0").await;
        }
    }
    runs(&mut new, "9.0.0").await;
    tick().await;
    sql(&srv, "UPDATE agent_rollout_members SET updated_at = now() - interval '31 minutes'").await;
    tick().await;
    let (_, l) = admin.get("/agent-updates").await;
    assert_eq!(l["items"][0]["rollout"]["state"], "done", "{l}");
    let mut last = enroll(&srv, &admin, None, "pc-last").await;
    assert!(offered(&mut last).await.is_some(), "finished: offered to everybody");
    let log = audit_actions(&srv).await;
    for a in ["stage", "stop", "pause", "continue", "finish"] {
        assert!(log.contains(&format!("agent_rollout.{a}")), "{log:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn a_stage_that_failed_is_not_passed_over_after_continue() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut agents = Vec::new();
    for i in 0..4 {
        agents.push(enroll(&srv, &admin, None, &format!("pc-{i}")).await);
    }
    let first = agents[0].id;
    let (_, up) = upload(&admin, "9.0.0", Some(json!({ "test_agents": [first], "percents": [50], "soak_minutes": 30 }))).await;
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());
    let tick = || async { ilios_server::rollouts::tick(&srv.state).await.unwrap() };
    let worked = "UPDATE agent_rollout_members SET updated_at = now() - interval '31 minutes' WHERE updated_at IS NOT NULL";
    runs(&mut agents[0], "9.0.0").await;
    tick().await;
    sql(&srv, worked).await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["counts"]["total"].clone()), (json!(1), json!(2)), "{r}");
    let second: Uuid =
        r["agents"].as_array().unwrap().iter().find(|a| a["stage"] == 1).unwrap()["agent_id"].as_str().unwrap().parse().unwrap();
    let second = agents.iter().position(|a| a.id == second).unwrap();
    let e = ilios_core::Event::new("agent.core", ilios_core::EventCategory::Agent, "update_rolled_back").field("version", "9.0.0");
    agents[second].send(&[e]).await;
    tick().await;
    let (s, r) = admin.post(&format!("{path}/continue"), json!(null)).await;
    assert_eq!((s, r["state"].clone()), (StatusCode::OK, json!("running")), "{r}");
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["counts"]["total"].clone()), (json!(1), json!(2)), "the build has not worked in this stage: {r}");
    assert_eq!(r["waiting_for"][0]["agent_id"], json!(agents[second].id), "{r}");
    runs(&mut agents[second], "9.0.0").await;
    tick().await;
    sql(&srv, worked).await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["counts"]["total"].clone()), (json!(2), json!(4)), "{r}");
    srv.stop().await;
}

#[tokio::test]
async fn an_outage_of_the_server_stops_no_rollout_and_a_long_wait_is_reported() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let rx = MockReceiver::start().await;
    let ch = webhook(&admin, &rx, "all").await;
    policy(&admin, &ch, json!({ "triggers": ["system_health"] })).await;
    let mut a = enroll(&srv, &admin, None, "pc-0").await;
    let away = enroll(&srv, &admin, None, "pc-1").await;
    let (_, up) = upload(&admin, "9.0.0", Some(json!({ "test_agents": [a.id, away.id], "soak_minutes": 30 }))).await;
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());
    let (_, artifact) = offered(&mut a).await.expect("offered");
    install(&mut a, &artifact).await.unwrap();

    // the server is away for hours, and with it every heartbeat
    let srv = srv.restart().await;
    sql(&srv, "UPDATE agents SET last_seen_at = now() - interval '5 hours'").await;
    sql(&srv, "UPDATE agent_rollout_members SET offered_at = now() - interval '6 hours', started_at = started_at - interval '6 hours'")
        .await;
    let tick = || async { ilios_server::rollouts::tick(&srv.state).await.unwrap() };
    let admin = srv.client();
    admin.login(common::ADMIN_USER, common::ADMIN_PASS).await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["state"].clone(), r["counts"]["installing"].clone()), (json!("running"), json!(1)), "{r}");

    // for a day nobody could try it
    let for_whom = json!([{ "agent_id": away.id, "name": "pc-1", "online": false }]);
    sql(&srv, "UPDATE agents SET update_enabled = false, update_package = 'binary', update_packages_allowed = false WHERE name = 'pc-0'")
        .await;
    sql(&srv, "UPDATE agent_rollout_members SET offered_at = now() - interval '25 hours', started_at = NULL").await;
    tick().await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["stage"].clone(), r["waiting_for"].clone()), (json!(0), for_whom), "{r}");
    let waiting = || titles(&rx, "/all").iter().filter(|t| t.contains("9.0.0") && t.ends_with("is waiting")).count();
    wait_for(20, "notification", || async { (waiting() > 0).then_some(()) }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(waiting(), 1, "said once");
    let text = rx.requests().iter().find_map(|r| r.body["notification"]["body"].as_str().filter(|t| t.contains("pc-1")).map(String::from));
    assert!(text.expect("names the computer").contains("pc-1 (switched off)"));

    // heard of nothing for an hour although the server is there: the update may be the reason
    sql(&srv, &format!("UPDATE agent_rollout_members SET started_at = now() - interval '2 hours' WHERE agent_id = '{}'", away.id)).await;
    ilios_server::rollouts::observe_from(&srv.state, Utc::now() - chrono::Duration::minutes(60));
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["state"].clone(), r["counts"]["silent"].clone()), (json!("stopped"), json!(1)), "{r}");
    srv.stop().await;
}

#[tokio::test]
async fn new_builds_are_staged_when_the_setting_says_so() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    let mut b = enroll(&srv, &admin, None, "b").await;
    setting(&admin, "agents.update_rollout", json!("staged")).await;
    let (s, up) = upload(&admin, "9.0.0", None).await;
    assert_eq!((s, up["rollout"]["counts"]["total"].clone()), (StatusCode::CREATED, json!(1)), "{up}");
    assert_ne!(offered(&mut a).await.is_some(), offered(&mut b).await.is_some());
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());
    assert_eq!(admin.post(&path, json!({})).await.0, StatusCode::CONFLICT, "one at a time");
    assert_eq!(admin.post(&format!("{path}/abort"), json!(null)).await.1["state"], "aborted");
    assert!(offered(&mut a).await.is_none() && offered(&mut b).await.is_none());
    // everybody at once, but watched
    let (s, r) = admin.post(&path, json!({ "percents": [] })).await;
    assert_eq!((s, r["counts"]["total"].clone()), (StatusCode::CREATED, json!(2)), "{r}");
    assert!(offered(&mut a).await.is_some() && offered(&mut b).await.is_some());
    // the upload decides against the setting
    let (_, up) = upload(&admin, "9.0.1", Some(json!("all_at_once"))).await;
    assert_eq!(up["rollout"], json!(null));
    srv.stop().await;
}

#[tokio::test]
async fn a_computer_that_cannot_update_itself_is_shown_as_such() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut old = enroll(&srv, &admin, None, "old-agent").await;
    let mut manual = enroll(&srv, &admin, None, "manual").await;
    let (_, a) = admin.get(&format!("/agents/{}", old.id)).await;
    assert_eq!(a["updates_itself"], json!(null), "agents of 0.1 do not say it");
    by_hand(&mut manual, "0.1.0").await;
    let (_, a) = admin.get(&format!("/agents/{}", manual.id)).await;
    assert_eq!((a["updates_itself"].clone(), a["update_package"].clone()), (json!(false), json!("binary")), "{a}");

    let (s, up) = upload(&admin, "9.0.0", Some(json!({ "percents": [50], "soak_minutes": 30 }))).await;
    assert_eq!(s, StatusCode::CREATED, "{up}");
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());
    let tick = || async { ilios_server::rollouts::tick(&srv.state).await.unwrap() };
    // the one that can install it goes first; one failed attempt is no failure
    let (_, artifact) = offered(&mut old).await.expect("offered");
    install(&mut old, &artifact).await.unwrap();
    let delayed = |n: u64| {
        let mut e = ilios_core::Event::new("agent.core", ilios_core::EventCategory::Agent, "update_delayed");
        e.message = "no space left".into();
        e.field("version", "9.0.0").field("step", "start").field("attempts", n)
    };
    old.send(&[delayed(1)]).await;
    tick().await;
    assert_eq!(admin.get(&path).await.1["counts"]["installing"], 1);
    runs(&mut old, "9.0.0").await;
    tick().await;
    sql(&srv, "UPDATE agent_rollout_members SET updated_at = now() - interval '31 minutes'").await;
    tick().await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["counts"]["manual"].clone(), r["counts"]["healthy"].clone()), (json!(1), json!(1)), "{r}");
    assert_eq!(r["state"], "done", "it holds nothing up: {r}");

    // a computer that says for the third time that it cannot start the update has failed
    let (_, up) = upload(&admin, "9.0.1", Some(json!({ "percents": [] }))).await;
    let path = format!("/agent-updates/{}/rollout", up["id"].as_str().unwrap());
    old.send(&[delayed(3).field("version", "9.0.1")]).await;
    tick().await;
    let (_, r) = admin.get(&path).await;
    assert_eq!((r["state"].clone(), r["counts"]["failed"].clone(), r["counts"]["manual"].clone()), (json!("stopped"), json!(1), json!(1)));
    assert!(r["reason"].as_str().unwrap().starts_with("1 of 1 computer"), "{r}");
    srv.stop().await;
}

// ---------------------------------------------------------------- collection profiles

#[tokio::test]
async fn a_profile_shows_its_changes_and_yields_to_individual_settings() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    let b = enroll(&srv, &admin, None, "b").await;
    let other = if OS == "windows" { "linux" } else { "windows" };
    let own = format!("{OS}.process");
    let module = |id: &str, on: bool, settings: Value| {
        json!({ "manifest": { "id": id, "name": id, "version": "0.1.0", "description": "", "kind": "agent",
                              "enabled_by_default": on, "default_settings": settings }, "enabled": on })
    };
    let modules = json!([
        module(&own, true, json!({})),
        module("agent.metrics", true, json!({ "interval_secs": 60, "processes": true })),
        module("agent.secrets", false, json!({})),
    ]);
    sql(&srv, &format!("UPDATE agents SET modules = '{modules}'")).await;
    let config = async |a: &mut Agent| -> Value {
        let c = a.link.get_config(ilios_proto::v1::GetConfigRequest { current_version: 0 }).await.unwrap().into_inner();
        serde_json::from_slice(&c.config_json).unwrap()
    };
    let untouched = config(&mut a).await;
    assert_eq!(untouched["modules"], json!({}), "without a profile everything stays as it was");

    let (s, l) = admin.get("/collection-profiles").await;
    assert_eq!(s, StatusCode::OK);
    let ids: Vec<&str> = l["items"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["workstation", "server", "minimal"]);

    // somebody set the metrics interval of everybody
    let body = json!({ "scope_type": "global", "module_id": "agent.metrics", "enabled": true, "settings": { "interval_secs": 30 } });
    let (s, r) = admin.put("/module-configs", body).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let version = config(&mut a).await["version"].as_i64().unwrap();
    let minimal = json!({ "scope_type": "system", "scope_id": a.system_id, "profile": "minimal" });
    let (s, d) = admin.post("/collection-profiles/diff", minimal.clone()).await;
    assert_eq!((s, d["agents_affected"].clone(), d["agents_changed"].clone()), (StatusCode::OK, json!(1), json!(1)), "{d}");
    assert_eq!(
        d["changes"],
        json!([
            { "module_id": "agent.metrics", "field": "processes", "from": true, "to": false, "os": [OS], "agents": 1 },
            { "module_id": own, "field": "enabled", "from": true, "to": false, "os": [OS], "agents": 1 },
        ])
    );
    assert_eq!(
        d["kept"],
        json!([{ "module_id": "agent.metrics", "field": "interval_secs", "value": 30, "profile_value": 300, "agents": 1 }])
    );
    assert_eq!(config(&mut a).await["version"], json!(version), "looking changes nothing");

    let viewer = srv.user(&admin, "vera", "viewer").await;
    assert_eq!(viewer.put("/collection-profiles/assignments", minimal.clone()).await.0, StatusCode::FORBIDDEN);
    let (s, applied) = admin.put("/collection-profiles/assignments", minimal.clone()).await;
    assert_eq!((s, applied["changes"].clone()), (StatusCode::OK, d["changes"].clone()), "{applied}");
    let c = config(&mut a).await;
    assert!(c["version"].as_i64().unwrap() > version);
    assert_eq!(c["modules"][&own]["enabled"], json!(false));
    assert_eq!(c["modules"]["agent.metrics"]["settings"], json!({ "interval_secs": 30, "processes": false }));
    let (_, shown) = admin.get(&format!("/agents/{}/config", a.id)).await;
    assert_eq!(shown["profile"], json!({ "scope_type": "system", "id": "minimal", "version": 1 }));
    assert_eq!((shown["source_scope"][&own].clone(), shown["source_scope"]["agent.metrics"].clone()), (json!("profile"), json!("global")));
    let (_, shown) = admin.get(&format!("/agents/{}/config", b.id)).await;
    assert_eq!(shown["profile"], json!({ "id": "custom" }));

    // the more specific profile counts, as a whole
    let server = json!({ "scope_type": "agent", "scope_id": a.id, "profile": "server" });
    let (_, d) = admin.put("/collection-profiles/assignments", server).await;
    let changed: Vec<&str> = d["changes"].as_array().unwrap().iter().map(|c| c["field"].as_str().unwrap()).collect();
    assert_eq!(changed, ["buffer_max_mb", "processes", "enabled", "enabled"], "{d}");
    let (_, d) = admin.post("/collection-profiles/diff", minimal).await;
    assert_eq!((d["agents_with_own_profile"].clone(), d["changes"].clone()), (json!(1), json!([])), "{d}");
    let (_, l) = admin.get("/collection-profiles/assignments").await;
    assert_eq!(l["items"].as_array().unwrap().len(), 2, "{l}");
    assert_eq!((l["items"][1]["scope_name"].clone(), l["items"][1]["newer_version"].clone()), (json!("a"), json!(null)));

    // back to custom
    for (t, id) in [("agent", a.id), ("system", a.system_id)] {
        let (s, _) = admin.put("/collection-profiles/assignments", json!({ "scope_type": t, "scope_id": id, "profile": "custom" })).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(config(&mut a).await["modules"], json!({ "agent.metrics": { "enabled": true, "settings": { "interval_secs": 30 } } }));
    for (bad, field) in [
        (json!({ "scope_type": "global", "profile": "huge" }), "profile"),
        (json!({ "scope_type": "agent", "profile": "server" }), "scope_id"),
        (json!({ "scope_type": other, "profile": "server" }), "scope_type"),
    ] {
        let (s, r) = admin.put("/collection-profiles/assignments", bad).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(r["error"]["details"]["fields"][field].is_string(), "{r}");
    }
    assert!(audit_actions(&srv).await.contains(&"collection_profile.apply".to_string()));
    srv.stop().await;
}
