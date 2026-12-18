//! Event → detection → incident pipeline through the real stack: agents
//! enroll over gRPC/mTLS, send events, the server's engine produces
//! detections, incidents are grouped/escalated and published.

mod pipeline_common;

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use ilios_server::bus::{DomainEvent, IncidentChange};
use ilios_server::pipeline::hooks::{ExternalDetector, external_detectors};
use ilios_server::pipeline::incidents::{Incoming, handle};
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

async fn ws_frame<S>(ws: &mut S, ty: &str) -> Value
where
    S: futures::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let m = tokio::time::timeout(Duration::from_secs(20), ws.next()).await.expect("frame in time").expect("open").expect("ok");
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == ty {
                return v;
            }
        }
    }
}

/// A detection as an external producer would build it.
fn detection(rule_id: &str, severity: &str, group_key: &str, title: &str) -> ilios_detect::Detection {
    serde_json::from_value(json!({
        "id": Uuid::now_v7(), "ts": chrono::Utc::now(), "rule_id": rule_id, "rule_name": rule_id, "source": "rule",
        "severity": severity, "confidence": 0.6, "category": "test", "title": title, "group_key": group_key
    }))
    .expect("detection")
}

async fn incident_detail(c: &Client, id: &str) -> Value {
    let (s, b) = c.get(&format!("/incidents/{id}")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

#[tokio::test]
async fn bruteforce_lifecycle_escalation_sequence_and_reopen() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut bus = srv.state.bus.subscribe();

    // websocket via cookie
    let mut req = format!("ws://{}/api/v1/ws", srv.http).into_client_request().unwrap();
    req.headers_mut().insert("cookie", format!("ilios_session={}", admin.cookie().unwrap()).parse().unwrap());
    req.headers_mut().insert("origin", format!("http://{}", srv.http).parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.expect("websocket");

    let mut a = enroll(&srv, &admin, None, "web-01").await;
    let ip = "203.0.113.50";

    // 9 failures: below the threshold
    a.send(&failures(9, "root", ip)).await;
    processed(&admin, 9).await;
    assert!(incidents(&admin, "").await.is_empty());

    // 12 in total → exactly one incident
    a.send(&failures(3, "root", ip)).await;
    let inc = wait_for(20, "brute-force incident", || async {
        let l = incidents(&admin, "rule_id=auth-bruteforce-source").await;
        l.into_iter().find(|i| i["rule_id"] == "auth-bruteforce-source")
    })
    .await;
    let id = inc["id"].as_str().unwrap().to_string();
    assert_eq!(inc["status"], "open");
    assert_eq!(inc["severity"], "high");
    assert_eq!(inc["source"], "rule");
    assert_eq!(inc["system_id"], json!(a.system_id));
    assert_eq!(inc["agent_id"], json!(a.id));
    assert_eq!(inc["host"], "web-01");
    assert_eq!(inc["detection_count"], json!(1));
    assert!(inc["event_count"].as_i64().unwrap() >= 10, "{inc}");
    assert_eq!(inc["category"], "credential_access");
    assert!(inc["mitre"].as_array().unwrap().iter().any(|m| m == "T1110"));
    assert_eq!(incidents(&admin, "").await.len(), 1, "exactly one incident");
    let d = incident_detail(&admin, &id).await;
    assert!(d["ref"].as_str().unwrap().starts_with("INC-"));
    assert!(!d["recommended_response"].as_str().unwrap().is_empty());
    assert!(!d["potential_impact"].as_str().unwrap().is_empty());
    assert!(d["title"].as_str().unwrap().contains(ip), "{d}");
    assert_eq!(d["rule"]["id"], "auth-bruteforce-source");
    // the same incident is reachable by its reference
    let (s, by_ref) = admin.get(&format!("/incidents/{}", d["ref"].as_str().unwrap())).await;
    assert_eq!((s, by_ref["id"].clone()), (StatusCode::OK, json!(id)));
    // linked events carry snapshots
    let (_, evs) = admin.get(&format!("/incidents/{id}/events?limit=100")).await;
    assert!(evs["total"].as_i64().unwrap() >= 10, "{evs}");
    assert_eq!(evs["items"][0]["data"]["auth"]["src_ip"], ip);

    // websocket frame + bus event for the new incident
    let f = ws_frame(&mut ws, "incident_created").await;
    assert_eq!(f["data"]["incident_id"], json!(id), "{f}");
    let mut saw_created = false;
    while let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(5), bus.recv()).await {
        if let DomainEvent::IncidentCreated { incident_id } = ev {
            assert_eq!(incident_id.to_string(), id);
            saw_created = true;
            break;
        }
    }
    assert!(saw_created, "IncidentCreated published");

    // 8 more (20 total): the threshold extension attaches to the same incident
    a.send(&failures(8, "root", ip)).await;
    let d = wait_for(20, "extension attached", || async {
        let d = incident_detail(&admin, &id).await;
        (d["detection_count"] == json!(2)).then_some(d)
    })
    .await;
    assert_eq!(d["severity"], "high");
    assert_eq!(incidents(&admin, "").await.len(), 1);
    let (_, tl) = admin.get(&format!("/incidents/{id}/timeline")).await;
    let kinds: Vec<&str> = tl["items"].as_array().unwrap().iter().map(|t| t["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds[0], "created", "{kinds:?}");
    assert!(kinds.iter().filter(|k| **k == "detection").count() >= 2, "{kinds:?}");

    // override the built-in rule with severity critical: the next hit escalates
    let (_, rule) = admin.get("/rules/auth-bruteforce-source").await;
    let yaml = rule["yaml"].as_str().unwrap().replace("severity: high", "severity: critical");
    let (s, r) = admin.put("/rules/auth-bruteforce-source", json!({ "yaml": yaml })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["overridden"].clone(), r["severity"].clone()), (json!(true), json!("critical")));
    // only metadata changed, so the engine keeps the open window (count 20):
    // the next extension milestone is at 40
    a.send(&failures(20, "root", ip)).await;
    let d = wait_for(20, "escalation", || async {
        let d = incident_detail(&admin, &id).await;
        (d["severity"] == "critical").then_some(d)
    })
    .await;
    assert_eq!(d["detection_count"], json!(3));
    assert_eq!(incidents(&admin, "").await.len(), 1, "escalation attaches, no new incident");
    let (_, tl) = admin.get(&format!("/incidents/{id}/timeline?kind=severity_change")).await;
    assert_eq!(tl["items"][0]["data"]["to"], "critical", "{tl}");
    let mut saw_escalated = false;
    while let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_secs(5), bus.recv()).await {
        if matches!(ev, DomainEvent::IncidentUpdated { change: IncidentChange::Escalated, .. }) {
            saw_escalated = true;
            break;
        }
    }
    assert!(saw_escalated, "Escalated published");
    // never lowered: reset the rule to the pack version (high) and hit again
    let (s, r) = admin.post("/rules/auth-bruteforce-source/reset", json!({})).await;
    assert_eq!((s, r["overridden"].clone(), r["severity"].clone()), (StatusCode::OK, json!(false), json!("high")), "{r}");
    a.send(&failures(40, "root", ip)).await; // milestone 80
    let d = wait_for(20, "fourth detection", || async {
        let d = incident_detail(&admin, &id).await;
        (d["detection_count"] == json!(4)).then_some(d)
    })
    .await;
    assert_eq!(d["severity"], "critical", "severity is never lowered by detections");

    // /detections lists them with the incident reference
    let (_, dets) = admin.get(&format!("/detections?rule_id=auth-bruteforce-source&incident_id={id}")).await;
    assert_eq!(dets["total"], json!(4), "{dets}");
    assert_eq!(dets["items"][0]["incident_ref"], d["ref"]);
    let (_, rl) = admin.get("/rules/auth-bruteforce-source").await;
    assert_eq!(rl["hit_count"], json!(4), "{rl}");
    assert!(rl["last_hit_at"].is_string());

    // sequence rule: failures then success for one account/source
    let mut seq = failures(6, "alice", "198.51.100.23");
    seq.push(login_success("alice", "198.51.100.23"));
    a.send(&seq).await;
    let s_inc = wait_for(20, "sequence incident", || async {
        incidents(&admin, "q=alice").await.into_iter().find(|i| i["rule_id"] == "auth-success-after-failures")
    })
    .await;
    assert_eq!(s_inc["severity"], "high");
    assert_eq!(s_inc["event_count"], json!(7), "{s_inc}");

    // resolve the brute-force incident; a new hit opens a new incident
    let (s, r) = admin.patch(&format!("/incidents/{id}"), json!({ "status": "resolved", "resolution": "blocked at firewall" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(r["resolved_at"].is_string());
    a.send(&failures(80, "root", ip)).await; // milestone 160
    let new = wait_for(20, "new incident after resolve", || async {
        let l = incidents(&admin, "rule_id=auth-bruteforce-source&status=live").await;
        l.into_iter().find(|i| i["id"] != json!(id))
    })
    .await;
    assert_eq!(new["status"], "open");
    assert_eq!(incident_detail(&admin, &id).await["detection_count"], json!(4), "resolved incident untouched");
    assert_eq!(incidents(&admin, "rule_id=auth-bruteforce-source").await.len(), 2);

    // pipeline statistics
    let (_, st) = admin.get("/pipeline/stats").await;
    assert!(st["detections"]["incidents_created"].as_u64().unwrap() >= 3, "{st}");
    assert_eq!(st["queue"]["events_shed"], json!(0));
    assert!(st["rules"]["loaded"].as_u64().unwrap() >= 50, "{st}");
    srv.stop().await;
}

#[tokio::test]
async fn suppression_records_detection_without_incident() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "db-01").await;
    let (s, sup) = admin
        .post(
            "/suppressions",
            json!({ "name": "pentest", "reason": "authorized scan", "rule_id": "auth-bruteforce-source",
            "conditions": { "auth.src_ip": "198.51.100.7" } }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{sup}");
    let sid = sup["id"].as_str().unwrap().to_string();
    // invalid suppressions are rejected
    let (s, b) = admin.post("/suppressions", json!({ "name": "x" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.post("/suppressions", json!({ "name": "x", "rule_id": "no-such-rule" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    a.send(&failures(12, "root", "198.51.100.7")).await;
    let det = wait_for(20, "suppressed detection", || async {
        let (_, d) = admin.get("/detections?suppressed=true").await;
        d["items"].as_array().and_then(|i| i.first().cloned())
    })
    .await;
    assert_eq!(det["suppression_id"], json!(sid));
    assert!(det["incident_id"].is_null());
    processed(&admin, 12).await;
    assert!(incidents(&admin, "").await.is_empty(), "suppressed detections never open incidents");
    let (_, sup) = admin.get(&format!("/suppressions/{sid}")).await;
    assert_eq!(sup["hit_count"], json!(1), "{sup}");

    // another source is not suppressed
    a.send(&failures(12, "root", "198.51.100.8")).await;
    wait_for(20, "unsuppressed incident", || async { incidents(&admin, "").await.into_iter().next() }).await;

    // disabling the suppression takes effect immediately
    let (s, _) = admin.patch(&format!("/suppressions/{sid}"), json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::OK);
    a.send(&failures(12, "root", "198.51.100.7")).await;
    wait_for(20, "incident after disabling", || async { (incidents(&admin, "").await.len() == 2).then_some(()) }).await;
    let (s, _) = admin.delete(&format!("/suppressions/{sid}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let acts = audit_actions(&srv).await;
    for x in ["suppression.create", "suppression.update", "suppression.delete"] {
        assert!(acts.iter().any(|a| a == x), "{x} audited: {acts:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn concurrent_detections_with_one_key_create_one_incident() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let a = enroll(&srv, &admin, None, "app-01").await;
    let svc = ilios_server::pipeline::service(&srv.state).expect("pipeline running");
    let mut tasks = Vec::new();
    for i in 0..16 {
        let st = srv.state.clone();
        let svc = svc.clone();
        let (sys, agent) = (a.system_id, a.id);
        tasks.push(tokio::spawn(async move {
            let sev = if i == 7 { "critical" } else { "medium" };
            let mut d = detection("concurrency-test", sev, "test:concurrency:one", &format!("hit {i}"));
            d.system_id = Some(sys);
            d.agent_id = Some(agent);
            handle(&st, &svc, None, vec![Incoming::engine(d)]).await.expect("handled")
        }));
    }
    let mut created = 0;
    for t in tasks {
        created += t.await.unwrap().incidents_created.len();
    }
    assert_eq!(created, 1, "exactly one incident created");
    let l = incidents(&admin, "").await;
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(l[0]["detection_count"], json!(16));
    assert_eq!(l[0]["severity"], "critical", "highest severity wins");
    // replaying the same detection is idempotent
    let (_, dets) = admin.get("/detections?rule_id=concurrency-test&limit=1").await;
    assert_eq!(dets["total"], json!(16));
    srv.stop().await;
}

struct MarkerDetector;

impl ExternalDetector for MarkerDetector {
    fn name(&self) -> &str {
        "test-plugin"
    }

    fn process(&self, batch: &ilios_server::ingest::IngestedBatch) -> Vec<ilios_detect::Detection> {
        batch
            .events
            .iter()
            .filter(|e| e.action == "plugin_marker")
            .map(|e| {
                // identity (system/agent/host) is left empty: the pipeline fills it from the batch
                let mut d = detection("plugin.marker", "medium", &format!("plugin:marker:{}", e.host), "plugin saw a marker");
                d.ts = e.ts;
                d.event_ids = vec![e.id];
                d
            })
            .collect()
    }
}

#[tokio::test]
async fn threat_intel_and_external_detector_hits() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "ws-01").await;

    // bulk import with per-line results
    let (s, imp) = admin
        .post(
            "/threat-indicators/import",
            json!({ "kind": "ip", "source": "feed-a", "severity": "critical",
            "values": "# comment\n192.0.2.66\n\nnot-an-ip\n192.0.2.67\n192.0.2.66\n" }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{imp}");
    assert_eq!(
        (imp["total"].clone(), imp["imported"].clone(), imp["invalid"].clone(), imp["duplicates"].clone()),
        (json!(4), json!(2), json!(1), json!(1)),
        "{imp}"
    );
    let bad = imp["results"].as_array().unwrap().iter().find(|r| r["status"] == "invalid").unwrap();
    assert_eq!(bad["line"], json!(4));
    let (s, again) = admin.post("/threat-indicators/import", json!({ "kind": "ip", "source": "feed-a", "values": "192.0.2.66" })).await;
    assert_eq!((s, again["duplicates"].clone()), (StatusCode::OK, json!(1)));
    let (s, b) = admin.post("/threat-indicators", json!({ "kind": "domain", "value": "" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.post("/threat-indicators", json!({ "kind": "hash", "value": "x" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    a.send(&[connection("192.0.2.66")]).await;
    let inc = wait_for(20, "threat-intel incident", || async { incidents(&admin, "source=threat_intel").await.into_iter().next() }).await;
    assert_eq!(inc["severity"], "critical");
    assert_eq!(inc["agent_id"], json!(a.id));
    let (_, list) = admin.get("/threat-indicators?q=192.0.2.66").await;
    assert_eq!(list["items"][0]["hit_count"], json!(1), "{list}");

    // external detector hook: detections flow the same path with source=plugin
    let reg = external_detectors(&srv.state);
    reg.register(Arc::new(MarkerDetector));
    let (_, st) = admin.get("/pipeline/stats").await;
    assert!(st["external_detectors"].as_array().unwrap().iter().any(|n| n == "test-plugin"));
    a.send(&[marker("plugin_marker")]).await;
    let p = wait_for(20, "plugin incident", || async { incidents(&admin, "source=plugin").await.into_iter().next() }).await;
    assert_eq!(p["rule_id"], "plugin.marker");
    assert_eq!(p["system_id"], json!(a.system_id), "identity filled from the batch");
    let (_, dets) = admin.get("/detections?source=plugin").await;
    assert_eq!(dets["items"][0]["context"]["meta"]["detector"], "test-plugin", "{dets}");
    reg.unregister("test-plugin");
    srv.stop().await;
}

#[tokio::test]
async fn osv_import_matches_inventory() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "deb-01").await;
    let inv = |pkgs: Value| {
        ilios_core::Event::new("linux.packages", ilios_core::EventCategory::Inventory, "software_inventory").field("packages", pkgs)
    };
    a.send(&[inv(json!([
        { "name": "openssl", "version": "3.0.9-1", "source": "dpkg", "arch": "amd64" },
        { "name": "bash", "version": "5.2.15-2", "source": "dpkg", "arch": "amd64" }
    ]))])
    .await;
    processed(&admin, 1).await;
    wait_for(20, "inventory stored", || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM software_inventory WHERE agent_id = $1")
            .bind(a.id)
            .fetch_one(&srv.state.db)
            .await
            .unwrap();
        (n == 2).then_some(())
    })
    .await;

    let osv = json!([{
        "id": "DSA-9999-1", "aliases": ["CVE-2099-0001"], "summary": "openssl: test flaw",
        "modified": "2026-01-01T00:00:00Z", "published": "2026-01-01T00:00:00Z",
        "affected": [{ "package": { "ecosystem": "Debian:12", "name": "openssl" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "3.0.11-1" }] }] }],
        "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        "references": [{ "type": "ADVISORY", "url": "https://example.invalid/DSA-9999-1" }]
    }, { "summary": "no id" }]);
    let (s, r) = admin.post("/vulnerabilities/advisories/import", osv).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["imported"].clone(), r["findings_created"].clone()), (json!(1), json!(1)), "{r}");
    assert_eq!(r["errors"].as_array().unwrap().len(), 1);
    let (_, f) = admin.get(&format!("/vulnerabilities/findings?agent_id={}", a.id)).await;
    assert_eq!(f["total"], json!(1), "{f}");
    let item = &f["items"][0];
    assert_eq!(
        (item["package"].clone(), item["installed_version"].clone(), item["fixed_version"].clone()),
        (json!("openssl"), json!("3.0.9-1"), json!("3.0.11-1"))
    );
    assert_eq!(item["severity"], "critical");
    let fid = item["id"].as_str().unwrap().to_string();
    let (s, _) = admin.patch(&format!("/vulnerabilities/findings/{fid}"), json!({ "status": "accepted" })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = admin.patch(&format!("/vulnerabilities/findings/{fid}"), json!({ "status": "bogus" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, b) = admin.post("/vulnerabilities/advisories/import", json!("text")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // a newer inventory with the fixed version marks the finding fixed
    a.send(&[inv(json!([{ "name": "openssl", "version": "3.0.11-1", "source": "dpkg" }, { "name": "bash", "version": "5.2.15-2", "source": "dpkg" }]))]).await;
    wait_for(20, "finding fixed", || async {
        let (_, f) = admin.get(&format!("/vulnerabilities/findings?agent_id={}&status=fixed", a.id)).await;
        (f["total"] == json!(1)).then_some(())
    })
    .await;
    let (_, adv) = admin.get("/vulnerabilities/advisories?q=DSA-9999").await;
    assert_eq!(adv["items"][0]["severity"], "critical", "{adv}");
    srv.stop().await;
}

const MARKER_RULE: &str = "id: switch-marker\nname: Switch marker\ndescription: test\nseverity: medium\ncategory: execution\ntitle: \"Switch marker on {{host}}\"\ndetect:\n  match:\n    action: switch_marker\n";

async fn module_state(c: &Client, id: &str) -> Value {
    let (s, m) = c.get(&format!("/modules/{id}")).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    m
}

async fn detection_count(srv: &TestServer, rule: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM detections WHERE rule_id = $1").bind(rule).fetch_one(&srv.state.db).await.unwrap()
}

#[tokio::test]
async fn detection_module_switches_apply_without_restart() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let mut a = enroll(&srv, &admin, None, "sw-01").await;
    let (s, r) = admin.post("/rules", json!({ "yaml": MARKER_RULE })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, _) = admin.post("/threat-indicators", json!({ "kind": "ip", "value": "192.0.2.99", "severity": "high" })).await;
    assert_eq!(s, StatusCode::CREATED);

    // always-on pipeline modules cannot be switched
    let (s, b) = admin.patch("/modules/core.incidents", json!({ "enabled": false })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("toggle_not_supported")), "{b}");

    // disable rules + threat intel
    for m in ["detect.rules", "detect.threat_intel"] {
        let (s, b) = admin.patch(&format!("/modules/{m}"), json!({ "enabled": false })).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        assert_eq!((b["enabled"].clone(), b["health"]["state"].clone()), (json!(false), json!("disabled")), "{b}");
    }
    let (_, st) = admin.get("/pipeline/stats").await;
    assert_eq!(st["modules"]["detect.rules"], json!(false), "{st}");
    assert_eq!(st["rules"]["loaded"], json!(0), "{st}");
    a.send(&[marker("switch_marker"), connection("192.0.2.99")]).await;
    processed(&admin, 2).await;
    assert_eq!(detection_count(&srv, "switch-marker").await, 0, "rules module off: no detection");
    assert_eq!(detection_count(&srv, "threat-intel.ip").await, 0, "threat intel off: no detection");
    let (_, list) = admin.get("/modules").await;
    let rules_mod = list.as_array().unwrap().iter().find(|m| m["id"] == "detect.rules").unwrap().clone();
    assert_eq!(rules_mod["health"]["state"], "disabled", "{rules_mod}");

    // re-enable: detection resumes without a restart
    for m in ["detect.rules", "detect.threat_intel"] {
        let (s, b) = admin.patch(&format!("/modules/{m}"), json!({ "enabled": true })).await;
        assert_eq!((s, b["enabled"].clone()), (StatusCode::OK, json!(true)), "{b}");
        assert_ne!(module_state(&admin, m).await["health"]["state"], "disabled");
    }
    a.send(&[marker("switch_marker"), connection("192.0.2.99")]).await;
    wait_for(20, "detections after re-enable", || async {
        (detection_count(&srv, "switch-marker").await == 1 && detection_count(&srv, "threat-intel.ip").await == 1).then_some(())
    })
    .await;
    let acts = audit_actions(&srv).await;
    assert!(acts.iter().any(|a| a == "module.disable") && acts.iter().any(|a| a == "module.enable"), "{acts:?}");
    srv.stop().await;
}
