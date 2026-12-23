//! Host actions: who can order what, the signed order, and what comes back.

mod ainotify_common;
mod pipeline_common;

use chrono::Utc;
use ilios_core::response::{OrderState, ResponseAction, ResponseOrder};
use ilios_core::{Event, EventCategory, ProcessInfo};
use ilios_proto::v1::{HeartbeatRequest, HelloRequest, SignedOrder};
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use ainotify_common::MockReceiver;

const ALL: [&str; 3] = ["isolate_host", "release_host", "stop_process"];

async fn sql(srv: &TestServer, q: &str) {
    sqlx::query(sqlx::AssertSqlSafe(q.to_string())).execute(&srv.state.db).await.unwrap();
}

async fn count(srv: &TestServer, q: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(q.to_string())).fetch_one(&srv.state.db).await.unwrap()
}

/// A Hello of a computer whose agent.toml allows `actions`.
async fn allow(a: &mut Agent, enabled: bool, actions: &[&str], unavailable: Value) {
    let mut h: Value = serde_json::from_slice(&hello_json("host")).unwrap();
    h["response"] = json!({ "enabled": enabled, "actions": actions, "unavailable": unavailable });
    a.link.hello(HelloRequest { hello_json: serde_json::to_vec(&h).unwrap() }).await.unwrap();
}

/// A heartbeat with `more` in its health; the orders in the answer.
async fn beat(a: &mut Agent, more: Value) -> Vec<SignedOrder> {
    let mut h = serde_json::to_value(ilios_core::AgentHealth::default()).unwrap();
    h.as_object_mut().unwrap().extend(more.as_object().cloned().unwrap());
    let req = HeartbeatRequest { health_json: serde_json::to_vec(&h).unwrap(), agent_time_unix_ms: Utc::now().timestamp_millis() };
    a.link.heartbeat(req).await.unwrap().into_inner().orders
}

/// What the helper checks first.
fn read(srv: &TestServer, o: &SignedOrder) -> ResponseOrder {
    ilios_pki::signing::verify_order(&srv.state.pki.update_public_key, &o.document, &o.signature).unwrap();
    ResponseOrder::parse(&o.document).unwrap()
}

fn result(action: &str, id: Uuid, state: &str, detail: &str) -> Event {
    let mut e = Event::new("agent.core", EventCategory::Agent, action);
    e.message = detail.into();
    e.field("order_id", id.to_string()).field("state", state).field("detail", detail)
}

fn code(b: &Value) -> &str {
    b["error"]["code"].as_str().unwrap_or_default()
}

async fn propose(c: &Client, a: &Agent, action: &str, params: Value) -> (StatusCode, Value) {
    c.post(&format!("/agents/{}/response", a.id), json!({ "action_type": action, "params": params, "rationale": "test" })).await
}

/// Proposed by `ana`, approved by `admin`; the answer to the approval.
async fn order(ana: &Client, admin: &Client, a: &Agent, action: &str, params: Value) -> Value {
    let (s, p) = propose(ana, a, action, params).await;
    assert_eq!((s, p["status"].clone()), (StatusCode::CREATED, json!("proposed")), "{p}");
    assert_eq!(p["order"], Value::Null, "nothing is ordered yet");
    let (s, r) = admin.post(&format!("/remediations/{}/approve", p["id"].as_str().unwrap()), json!({})).await;
    assert_eq!((s, r["status"].clone(), r["order"]["state"].clone()), (StatusCode::OK, json!("executing"), json!("waiting")), "{r}");
    r
}

async fn switch(c: &Client, on: bool) {
    let (s, b) = c.put("/settings/remediation.host_actions", json!({ "value": on })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn all_three_locks_are_needed() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let ana = srv.user(&admin, "ana", "analyst").await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    let isolate = async |c: &Client, a: &Agent| {
        let (s, b) = propose(c, a, "agent_isolate_host", json!({ "hours": 2 })).await;
        (s, code(&b).to_string())
    };
    let is = |s: StatusCode, c: &str| (s, c.to_string());

    // 1: the setting, off by default; changing it needs the password
    allow(&mut a, true, &ALL, json!({})).await;
    assert_eq!(isolate(&ana, &a).await, is(StatusCode::CONFLICT, "host_actions_disabled"));
    sql(&srv, "UPDATE sessions SET confirmed_until = now() - interval '1 second'").await;
    let (s, b) = admin.put("/settings/remediation.host_actions", json!({ "value": true })).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "reauth_required"), "{b}");
    sql(&srv, "UPDATE sessions SET confirmed_until = now() + interval '10 minutes'").await;
    switch(&admin, true).await;
    assert_eq!(ana.get("/remediation/settings").await.1["host_actions"], json!(true));

    // 2: the computer, which the server only hears about
    let mut old = enroll(&srv, &admin, None, "old").await;
    assert_eq!(isolate(&ana, &old).await, is(StatusCode::CONFLICT, "host_action_not_allowed"), "an agent that does not report it");
    for (enabled, actions, unavailable, expected) in [
        (false, &ALL[..], json!({}), "host_action_not_allowed"),
        (true, &ALL[2..], json!({}), "host_action_not_allowed"),
        (true, &ALL[..], json!({ "isolate_host": "nft is missing" }), "host_action_unavailable"),
    ] {
        allow(&mut a, enabled, actions, unavailable).await;
        assert_eq!(isolate(&ana, &a).await, is(StatusCode::CONFLICT, expected));
    }
    let (_, r) = ana.get(&format!("/agents/{}/response", a.id)).await;
    assert_eq!((r["host_actions"].clone(), r["reported"]["enabled"].clone()), (json!(true), json!(true)), "{r}");
    let shown = |r: &Value, t: &str| r["actions"].as_array().unwrap().iter().find(|x| x["action_type"] == t).unwrap().clone();
    assert_eq!(shown(&r, "agent_isolate_host")["code"], "host_action_unavailable");
    assert_eq!(shown(&r, "agent_stop_process")["possible"], true);
    allow(&mut a, true, &ALL, json!({})).await;

    // a device has no agent
    allow(&mut old, true, &ALL, json!({})).await;
    sql(&srv, &format!("UPDATE agents SET kind = 'device' WHERE id = '{}'", old.id)).await;
    assert_eq!(isolate(&ana, &old).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(ana.get(&format!("/agents/{}/response", old.id)).await.0, StatusCode::NOT_FOUND);

    // nothing but the three actions and their parameters
    for (t, p) in [
        ("agent_isolate_host", json!({ "hours": 73 })),
        ("agent_isolate_host", json!({ "command": "reboot" })),
        ("agent_run_script", json!({})),
        ("disable_agent", json!({})),
    ] {
        assert_eq!(propose(&ana, &a, t, p.clone()).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{t} {p}");
    }

    // 3: a person's approval: no token, not one's own proposal, only with the password
    let token = async |c: &Client, perms: Value| {
        let (s, t) = c.post("/auth/tokens", json!({ "name": "t", "scopes": perms })).await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let c = srv.client();
        c.set_bearer(Some(t["token"].as_str().unwrap().to_string()));
        c
    };
    let robot = token(&admin, json!(["remediation:read", "remediation:propose", "remediation:approve", "incidents:read"])).await;
    assert_eq!(isolate(&robot, &a).await, is(StatusCode::FORBIDDEN, "session_required"));
    let inc = manual_incident(&admin, &a).await;
    let path = format!("/incidents/{inc}/remediations");
    let (s, b) = robot.post(&path, json!({ "action_type": "agent_isolate_host" })).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "session_required"), "{b}");

    let (_, p) = propose(&ana, &a, "agent_isolate_host", json!({})).await;
    assert_eq!(p["params"]["hours"], 4, "the default is visible to the one who approves: {p}");
    let approve = format!("/remediations/{}/approve", p["id"].as_str().unwrap());
    assert_eq!(robot.post(&approve, json!({})).await.0, StatusCode::FORBIDDEN);
    assert_eq!(ana.post(&approve, json!({})).await.0, StatusCode::FORBIDDEN);
    sql(&srv, "UPDATE sessions SET confirmed_until = now() - interval '1 second'").await;
    let (s, b) = admin.post(&approve, json!({})).await;
    assert_eq!((s, code(&b)), (StatusCode::FORBIDDEN, "reauth_required"), "{b}");
    sql(&srv, "UPDATE sessions SET confirmed_until = now() + interval '10 minutes'").await;
    let (_, own) = propose(&admin, &a, "agent_release_host", json!({})).await;
    let (s, b) = admin.post(&format!("/remediations/{}/approve", own["id"].as_str().unwrap()), json!({})).await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "self_approval_forbidden"), "{b}");

    // what has changed since the proposal counts
    allow(&mut a, false, &[], json!({})).await;
    assert_eq!(code(&admin.post(&approve, json!({})).await.1), "host_action_not_allowed");
    allow(&mut a, true, &ALL, json!({})).await;
    switch(&admin, false).await;
    assert_eq!(code(&admin.post(&approve, json!({})).await.1), "host_actions_disabled");
    switch(&admin, true).await;
    assert_eq!(beat(&mut a, json!({ "update": { "version": "9", "phase": "downloading" } })).await, [], "nothing was ordered so far");
    assert_eq!(code(&admin.post(&approve, json!({})).await.1), "update_running");
    assert_eq!(count(&srv, "SELECT count(*) FROM response_orders").await, 0);
    beat(&mut a, json!({})).await;
    let (s, r) = admin.post(&approve, json!({})).await;
    assert_eq!((s, r["order"]["state"].clone()), (StatusCode::OK, json!("waiting")), "{r}");
    assert_eq!(isolate(&ana, &a).await, is(StatusCode::CONFLICT, "order_pending"));

    // switched off again, an order that waits is not handed over
    switch(&admin, false).await;
    assert_eq!(beat(&mut a, json!({})).await, []);
    switch(&admin, true).await;
    assert_eq!(beat(&mut a, json!({})).await.len(), 1);

    // neither AI nor a policy gets around the person
    let (s, b) = admin.put("/remediation/policies/agent_isolate_host", json!({ "allow_ai_proposal": true })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    for weaker in [json!({ "require_approval": false }), json!({ "max_auto_severity": "critical" })] {
        let (s, b) = admin.put("/remediation/policies/agent_isolate_host", weaker).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    }
    // not even with a policy written into the database
    sql(&srv, "UPDATE remediation_policies SET allow_ai_proposal = true, enabled = true, require_approval = false, max_auto_severity = 5")
        .await;
    let (_, p) = propose(&ana, &a, "agent_release_host", json!({})).await;
    ilios_server::pipeline::remediation::housekeeping(&srv.state).await.unwrap();
    let (_, p) = ana.get(&format!("/remediations/{}", p["id"].as_str().unwrap())).await;
    assert_eq!((p["status"].clone(), p["order"].clone()), (json!("proposed"), Value::Null), "it still waits for a person: {p}");
    let offered = ilios_server::ai_service::worker::allowed_actions(&srv.state.db).await.unwrap();
    assert!(!offered.is_empty() && offered.iter().all(|x| !x.action_type.starts_with("agent_")));
    let ai = Uuid::now_v7();
    sql(
        &srv,
        &format!(
            "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type)
             VALUES ('{ai}', '{inc}', 'agent_release_host', '{}', '{{}}', '', 'ai')",
            a.id
        ),
    )
    .await;
    // approved before the watcher has seen it, or after
    let (s, b) = admin.post(&format!("/remediations/{ai}/approve"), json!({})).await;
    assert_eq!((s, code(&b)), (StatusCode::CONFLICT, "blocked_by_policy"), "{b}");
    srv.stop().await;
}

async fn manual_incident(c: &Client, a: &Agent) -> String {
    let body = json!({ "title": "Compromised", "severity": "high", "system_id": a.system_id, "agent_id": a.id });
    let (s, i) = c.post("/incidents", body).await;
    assert_eq!(s, StatusCode::CREATED, "{i}");
    i["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_order_is_signed_delivered_and_followed_to_its_end() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let ana = srv.user(&admin, "ana", "analyst").await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    let mut b = enroll(&srv, &admin, None, "b").await;
    let rx = MockReceiver::start().await;
    let (_, ch) = admin
        .post("/notifications/channels", json!({ "name": "w", "kind": "webhook", "config": { "url": format!("{}/w", rx.url) } }))
        .await;
    let policy = json!({ "name": "p", "min_severity": "info", "triggers": ["system_health"], "channel_ids": [ch["id"]] });
    assert_eq!(admin.post("/notifications/policies", policy).await.0, StatusCode::CREATED);
    switch(&admin, true).await;
    allow(&mut a, true, &ALL, json!({})).await;
    let inc = manual_incident(&admin, &a).await;

    // for an incident, whose agent is the default
    let (s, p) =
        ana.post(&format!("/incidents/{inc}/remediations"), json!({ "action_type": "agent_isolate_host", "params": { "hours": 2 } })).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let path = format!("/remediations/{}", p["id"].as_str().unwrap());
    let (s, r) = admin.post(&format!("{path}/approve"), json!({ "note": "go" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(beat(&mut b, json!({})).await, [], "only for the computer concerned");
    let got = beat(&mut a, json!({})).await;
    let o = read(&srv, &got[0]);
    assert_eq!((o.agent_id, o.action.clone()), (a.id, ResponseAction::IsolateHost { hours: 2 }));
    assert_eq!((o.expires_at - o.issued_at).num_minutes(), 15);
    assert_eq!(o.id.to_string(), r["order"]["id"].as_str().unwrap());
    assert_eq!(beat(&mut a, json!({})).await, got, "repeated until there is an answer");
    assert!(ana.get(&path).await.1["order"]["delivered_at"].is_string());

    // another agent has nothing to say about it
    b.send(&[result("response_isolated", o.id, "executed", "ha")]).await;
    assert_eq!(ana.get(&path).await.1["order"]["state"], "waiting");

    let running = json!({ "response": { "orders": [{ "id": o.id, "state": OrderState::Running, "at": Utc::now() }],
        "isolation": { "order_id": o.id, "since": Utc::now(), "until": Utc::now(), "confirmed": false } } });
    assert_eq!(beat(&mut a, running).await, [], "it has begun");
    let (_, r) = ana.get(&path).await;
    assert_eq!((r["status"].clone(), r["order"]["state"].clone()), (json!("executing"), json!("running")), "{r}");
    let (_, v) = ana.get(&format!("/agents/{}/response", a.id)).await;
    assert_eq!((v["isolation"]["order_id"].clone(), v["orders"][0]["approved_by"].clone()), (json!(o.id), json!("admin")), "{v}");

    a.send(&[result("response_isolated", o.id, "executed", "isolated until then")]).await;
    let (_, r) = ana.get(&path).await;
    assert_eq!((r["status"].clone(), r["order"]["state"].clone()), (json!("succeeded"), json!("executed")), "{r}");
    assert_eq!((r["result"]["executor"].clone(), r["order"]["detail"].clone()), (json!("agent"), json!("isolated until then")));
    // the heartbeat says the same again, and something else later: nothing changes
    beat(&mut a, json!({ "response": { "orders": [{ "id": o.id, "state": "failed", "at": Utc::now() }] } })).await;
    assert_eq!(ana.get(&path).await.1["status"], "succeeded");

    let mut e = Event::new("agent.core", EventCategory::Agent, "response_released");
    e = e.field("isolation_order_id", o.id.to_string()).field("reason", "the time is over");
    a.send(&[e]).await;
    assert_eq!(ana.get(&path).await.1["order"]["released_reason"], "the time is over");

    // every step in the audit log, on the timeline and as a notification
    let actions = audit_actions(&srv).await;
    for x in ["settings.update", "remediation.propose", "remediation.approve", "response.order", "response.result", "response.released"] {
        assert!(actions.iter().any(|y| y == x), "{x}: {actions:?}");
    }
    let n = "SELECT count(*) FROM incident_timeline WHERE kind LIKE 'remediation%'";
    assert_eq!(count(&srv, n).await, 4, "proposed, approved, carried out, ended");
    wait_for(20, "three messages: ordered, carried out, ended", || async {
        let sent: Vec<String> = rx.requests().iter().map(|r| r.body.to_string()).collect();
        ["isolate_host was ordered", "isolate_host was carried out", "the isolation has ended"]
            .iter()
            .all(|t| sent.iter().any(|s| s.contains(t)))
            .then_some(())
    })
    .await;
    srv.stop().await;
}

#[tokio::test]
async fn a_process_is_taken_from_an_event_of_the_computer() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let ana = srv.user(&admin, "ana", "analyst").await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    let mut b = enroll(&srv, &admin, None, "b").await;
    switch(&admin, true).await;
    allow(&mut a, true, &ALL, json!({})).await;
    let started = Utc::now() - chrono::Duration::minutes(3);
    let event = |start: Option<chrono::DateTime<Utc>>| {
        let mut e = Event::new("test.process", EventCategory::Process, "process_started");
        e.process = Some(ProcessInfo { pid: Some(4711), exe: Some("/tmp/evil".into()), start_time: start, ..Default::default() });
        e
    };
    let (good, vague, foreign) = (event(Some(started)), event(None), event(Some(started)));
    a.send(&[good.clone(), vague.clone()]).await;
    b.send(std::slice::from_ref(&foreign)).await;
    let stop = "agent_stop_process";
    for bad in [json!({}), json!({ "event_id": "x" }), json!({ "event_id": vague.id }), json!({ "event_id": foreign.id })] {
        assert_eq!(propose(&ana, &a, stop, bad.clone()).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    // values of the caller do not count
    let r = order(&ana, &admin, &a, stop, json!({ "event_id": good.id, "pid": 1, "exe": "/sbin/init" })).await;
    assert_eq!((r["params"]["pid"].clone(), r["params"]["exe"].clone()), (json!(4711), json!("/tmp/evil")), "{r}");
    let got = read(&srv, &beat(&mut a, json!({})).await[0]);
    let ResponseAction::StopProcess { pid, start_time, exe } = got.action else { panic!("{got:?}") };
    assert_eq!((pid, exe.as_str()), (4711, "/tmp/evil"));
    assert!((start_time - started).num_milliseconds().abs() <= 1, "{start_time} {started}");

    a.send(&[result("response_refused", got.id, "refused", "it is another process")]).await;
    let (_, r) = ana.get(&format!("/remediations/{}", r["id"].as_str().unwrap())).await;
    assert_eq!((r["status"].clone(), r["order"]["state"].clone()), (json!("failed"), json!("refused")), "{r}");
    assert_eq!(r["order"]["detail"], "it is another process");

    // what is stored with a proposal is compared with the event again
    let (_, p) = propose(&ana, &a, stop, json!({ "event_id": good.id })).await;
    sql(&srv, "UPDATE remediation_actions SET params = params || '{\"pid\": 2}' WHERE status = 'proposed'").await;
    let (s, b) = admin.post(&format!("/remediations/{}/approve", p["id"].as_str().unwrap()), json!({})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    srv.stop().await;
}

#[tokio::test]
async fn an_order_without_an_answer_expires() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let ana = srv.user(&admin, "ana", "analyst").await;
    let mut a = enroll(&srv, &admin, None, "a").await;
    switch(&admin, true).await;
    allow(&mut a, true, &ALL, json!({})).await;
    let r = order(&ana, &admin, &a, "agent_release_host", json!({})).await;
    let path = format!("/remediations/{}", r["id"].as_str().unwrap());
    let sweep = || async { ilios_server::host_actions::housekeeping(&srv.state).await.unwrap() };
    sweep().await;
    assert_eq!(ana.get(&path).await.1["order"]["state"], "waiting");
    sql(&srv, "UPDATE response_orders SET expires_at = now() - interval '3 minutes'").await;
    assert_eq!(beat(&mut a, json!({})).await, [], "too late to hand it over");
    sweep().await;
    let (_, r) = ana.get(&path).await;
    assert_eq!((r["status"].clone(), r["order"]["state"].clone()), (json!("expired"), json!("expired")), "{r}");
    assert!(r["order"]["detail"].as_str().unwrap().contains("did not connect"), "{r}");

    // the answer was on its way: it is the truth
    let id: Uuid = r["order"]["id"].as_str().unwrap().parse().unwrap();
    a.send(&[result("response_executed", id, "executed", "done")]).await;
    let (_, r) = ana.get(&path).await;
    assert_eq!((r["status"].clone(), r["order"]["state"].clone()), (json!("succeeded"), json!("executed")), "{r}");
    order(&ana, &admin, &a, "agent_release_host", json!({})).await;
    srv.stop().await;
}
