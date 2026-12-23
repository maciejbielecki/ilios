//! REST API of the pipeline: rules, incidents, remediation (with RBAC).

mod pipeline_common;

use ilios_server::bus::DomainEvent;
use pipeline_common::*;
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

const CUSTOM_RULE: &str = r#"id: custom-marker
name: Custom marker rule
description: Fires on the test marker action.
severity: medium
category: execution
mitre: [T1059]
tags: [test]
title: "Marker {{action}} on {{host}}"
potential_impact: Test impact.
recommended_response: Test response.
detect:
  match:
    action: custom_marker
tests:
  - name: fires
    expect: 1
    events:
      - category: application
        action: custom_marker
  - name: quiet
    expect: 0
    events:
      - category: application
        action: other
"#;

#[tokio::test]
async fn rules_crud_validation_hot_reload_and_dry_run() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let viewer = srv.user(&admin, "vera", "viewer").await;
    let analyst = srv.user(&admin, "anna", "analyst").await;

    let (s, l) = admin.get("/rules?source=builtin&limit=500").await;
    assert_eq!(s, StatusCode::OK, "{l}");
    assert_eq!(l["total"].as_i64(), Some(ilios_detect::builtin_rules().len() as i64));
    let (_, one) = viewer.get("/rules/auth-bruteforce-source").await;
    assert!(one["yaml"].as_str().unwrap().contains("threshold"), "{one}");
    assert_eq!(one["kind"], "threshold");

    // validation errors: shared shape with line numbers
    let (s, b) = admin.post("/rules", json!({ "yaml": "id: x\nname: y\nseverity: nope\n" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["error"]["code"], "validation_failed");
    let errs = b["error"]["details"]["errors"].as_array().unwrap();
    assert!(!errs.is_empty() && errs.iter().any(|e| e["line"].is_u64()), "{b}");
    let (s, v) = viewer.post("/rules/validate", json!({ "yaml": "id: [" })).await;
    assert_eq!((s, v["valid"].clone()), (StatusCode::OK, json!(false)), "{v}");
    let (_, v) = viewer.post("/rules/validate", json!({ "yaml": CUSTOM_RULE })).await;
    assert_eq!(v["valid"], json!(true), "{v}");
    // failing embedded test
    let broken = CUSTOM_RULE.replace("expect: 0", "expect: 3");
    let (s, b) = admin.post("/rules", json!({ "yaml": broken })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // RBAC
    assert_eq!(viewer.post("/rules", json!({ "yaml": CUSTOM_RULE })).await.0, StatusCode::FORBIDDEN);
    assert_eq!(analyst.post("/rules", json!({ "yaml": CUSTOM_RULE })).await.0, StatusCode::FORBIDDEN);
    assert_eq!(analyst.post("/rules/auth-bruteforce-source/disable", json!({})).await.0, StatusCode::FORBIDDEN);

    let (s, r) = admin.post("/rules", json!({ "yaml": CUSTOM_RULE })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!((r["source"].clone(), r["enabled"].clone()), (json!("custom"), json!(true)));
    assert_eq!(admin.post("/rules", json!({ "yaml": CUSTOM_RULE })).await.0, StatusCode::CONFLICT);

    // hot reload: the new rule fires without a restart
    let mut a = enroll(&srv, &admin, None, "app-01").await;
    a.send(&[marker("custom_marker")]).await;
    let inc = wait_for(20, "custom rule incident", || async { incidents(&admin, "rule_id=custom-marker").await.into_iter().next() }).await;
    assert_eq!(inc["severity"], "medium");

    // dry run against stored events (writes nothing)
    let (s, t) = analyst.post("/rules/test", json!({ "rule_id": "custom-marker", "range": "1h" })).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["detection_count"], json!(1), "{t}");
    assert!(t["events_scanned"].as_u64().unwrap() >= 1);
    let other = CUSTOM_RULE
        .replace("id: custom-marker", "id: other-rule")
        .replace("    action: custom_marker\ntests", "    action: nothing_like_this\ntests");
    let (_, t) = analyst.post("/rules/test", json!({ "yaml": other, "range": "1h", "limit": 10 })).await;
    assert_eq!(t["detection_count"], json!(0), "{t}");
    let (s, t) = analyst.post("/rules/test", json!({ "rule_id": "custom-marker", "range": "30d" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "scan limit on the window: {t}");
    let (s, _) = analyst.post("/rules/test", json!({ "yaml": "id: [" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // update (id must match), disable → no further detections
    let (s, _) = admin.put("/rules/custom-marker", json!({ "yaml": other })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "id mismatch");
    let v2 = CUSTOM_RULE.replace("severity: medium", "severity: low");
    let (s, r) = admin.put("/rules/custom-marker", json!({ "yaml": v2 })).await;
    assert_eq!((s, r["version"].clone(), r["severity"].clone()), (StatusCode::OK, json!(2), json!("low")), "{r}");
    let (s, r) = admin.post("/rules/custom-marker/disable", json!({})).await;
    assert_eq!((s, r["enabled"].clone()), (StatusCode::OK, json!(false)));
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM detections").fetch_one(&srv.state.db).await.unwrap();
    a.send(&[marker("custom_marker")]).await;
    processed(&admin, 2).await;
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM detections").fetch_one(&srv.state.db).await.unwrap();
    assert_eq!(before, after, "disabled rule does not fire");
    // the admin's enabled flag survives a re-seed of the built-in pack
    let (s, _) = admin.post("/rules/auth-bruteforce-source/disable", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    ilios_server::pipeline::rule_store::seed_builtin_rules(&srv.state.db).await.unwrap();
    let (_, b) = admin.get("/rules/auth-bruteforce-source").await;
    assert_eq!(b["enabled"], json!(false));

    // built-ins cannot be deleted; custom rules can
    let (s, b) = admin.delete("/rules/auth-bruteforce-source").await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("builtin_rule")));
    let (s, _) = admin.delete("/rules/custom-marker").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(admin.get("/rules/custom-marker").await.0, StatusCode::NOT_FOUND);
    let acts = audit_actions(&srv).await;
    for x in ["rule.create", "rule.update", "rule.disable", "rule.delete"] {
        assert!(acts.iter().any(|a| a == x), "{x} audited");
    }
    // validation changes nothing and runs as the user types: it leaves no audit record, valid or not
    // (the generic record of other calls without one of their own, e.g. a dry run, is still written)
    assert!(acts.iter().all(|a| !a.contains("/rules/validate")), "{acts:?}");
    assert!(acts.iter().any(|a| a == "http.post /rules/test"), "{acts:?}");
    srv.stop().await;
}

async fn manual_incident(c: &Client, system: Uuid, title: &str, sev: &str) -> Value {
    manual_incident_on(c, system, None, title, sev).await
}

async fn manual_incident_on(c: &Client, system: Uuid, agent: Option<Uuid>, title: &str, sev: &str) -> Value {
    let (s, b) = c
        .post("/incidents", json!({ "title": title, "severity": sev, "system_id": system, "agent_id": agent, "category": "manual-test" }))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b
}

#[tokio::test]
async fn incident_api_filters_patch_comments_decisions_merge_rbac() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let viewer = srv.user(&admin, "vic", "viewer").await;
    let analyst = srv.user(&admin, "ana", "analyst").await;
    let (_, sys) = admin.post("/systems", json!({ "name": "prod" })).await;
    let sid: Uuid = sys["id"].as_str().unwrap().parse().unwrap();
    let mut bus = srv.state.bus.subscribe();

    assert_eq!(viewer.post("/incidents", json!({ "title": "x", "severity": "low", "system_id": sid })).await.0, StatusCode::FORBIDDEN);
    let (s, b) = admin.post("/incidents", json!({ "title": "", "severity": "low", "system_id": sid })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) =
        admin.post("/incidents", json!({ "title": "x", "severity": "low", "system_id": sid, "event_ids": [Uuid::now_v7()] })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "unknown events: {b}");

    let i1 = manual_incident(&analyst, sid, "Suspicious cron job", "high").await;
    let i2 = manual_incident(&admin, sid, "Odd DNS traffic", "low").await;
    let i3 = manual_incident(&admin, sid, "Credential reuse", "critical").await;
    assert_eq!(i1["ref"], "INC-000001");
    assert_eq!(i1["source"], "manual");
    let mut saw = false;
    while let Ok(Ok(ev)) = tokio::time::timeout(std::time::Duration::from_secs(5), bus.recv()).await {
        if matches!(ev, DomainEvent::IncidentCreated { .. }) {
            saw = true;
            break;
        }
    }
    assert!(saw);
    let (id1, id2, id3) = (i1["id"].as_str().unwrap(), i2["id"].as_str().unwrap(), i3["id"].as_str().unwrap());

    // filters and sorting
    let l = incidents(&viewer, "severity_min=high&sort=severity&order=desc").await;
    let refs: Vec<&str> = l.iter().map(|i| i["ref"].as_str().unwrap()).collect();
    assert_eq!(refs, vec!["INC-000003", "INC-000001"]);
    let l = incidents(&viewer, "sort=number&order=asc").await;
    assert_eq!(l.len(), 3);
    assert_eq!(l[0]["number"], json!(1));
    assert_eq!(incidents(&viewer, "q=dns").await.len(), 1);
    assert_eq!(incidents(&viewer, "q=INC-000002").await[0]["id"], json!(id2));
    assert_eq!(viewer.get("/incidents?sort=bogus").await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(viewer.get("/incidents?status=bogus").await.0, StatusCode::UNPROCESSABLE_ENTITY);

    // PATCH transitions: each change → timeline + audit
    assert_eq!(viewer.patch(&format!("/incidents/{id1}"), json!({ "status": "investigating" })).await.0, StatusCode::FORBIDDEN);
    let (s, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "status": "nope" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (_, me) = analyst.get("/auth/me").await;
    let analyst_id = me["user"]["id"].as_str().or(me["id"].as_str()).unwrap().to_string();
    let (s, b) = analyst
        .patch(
            &format!("/incidents/{id1}"),
            json!({ "status": "investigating", "assignee_id": analyst_id, "severity": "critical", "tags": ["cron"] }),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(
        (b["status"].clone(), b["severity"].clone(), b["assignee_name"].clone()),
        (json!("investigating"), json!("critical"), json!("ana"))
    );
    // unassigned filter: INC-000001 has an owner now, the other two have none
    let l = incidents(&viewer, "unassigned=true&sort=number&order=asc").await;
    assert_eq!(l.iter().map(|i| i["ref"].as_str().unwrap()).collect::<Vec<_>>(), vec!["INC-000002", "INC-000003"]);
    assert!(l.iter().all(|i| i["assignee_id"].is_null()), "{l:?}");
    let l = incidents(&viewer, "unassigned=false").await;
    assert_eq!(l.iter().map(|i| i["id"].clone()).collect::<Vec<_>>(), vec![json!(id1)]);
    assert_eq!(incidents(&viewer, &format!("assignee_id={analyst_id}&unassigned=false")).await.len(), 1);
    // "live, high or critical, nobody owns it": the count comes from `total`, whatever the page size
    let (s, b) = viewer.get("/incidents?status=live&severity_min=high&unassigned=true&limit=1").await;
    assert_eq!((s, b["total"].clone(), b["items"][0]["id"].clone()), (StatusCode::OK, json!(1), json!(id3)), "{b}");
    let (s, b) = viewer.get(&format!("/incidents?unassigned=true&assignee_id={analyst_id}")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert!(b["error"]["details"]["fields"]["unassigned"].is_string(), "{b}");
    assert!(viewer.get("/incidents?unassigned=maybe").await.0.is_client_error());
    let (s, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "status": "resolved", "resolution": "removed the job" })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["resolved_at"].is_string() && b["closed_at"].is_null());
    let (_, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "status": "closed" })).await;
    assert!(b["resolved_at"].is_string() && b["closed_at"].is_string(), "{b}");
    let (_, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "status": "open", "assignee_id": null })).await;
    assert!(b["resolved_at"].is_null() && b["closed_at"].is_null() && b["assignee_id"].is_null(), "{b}");
    let (_, tl) = viewer.get(&format!("/incidents/{id1}/timeline")).await;
    let kinds: Vec<&str> = tl["items"].as_array().unwrap().iter().map(|t| t["kind"].as_str().unwrap()).collect();
    for k in ["created", "status_change", "assignment", "severity_change", "field_change"] {
        assert!(kinds.contains(&k), "{k} in {kinds:?}");
    }
    assert_eq!(kinds.iter().filter(|k| **k == "status_change").count(), 4, "{kinds:?}");
    let acts = audit_actions(&srv).await;
    assert_eq!(acts.iter().filter(|a| *a == "incident.status_change").count(), 4, "one audit record per change");
    for x in ["incident.assign", "incident.severity_change", "incident.update", "incident.create"] {
        assert!(acts.iter().any(|a| a == x), "{x}");
    }

    // comments and decisions
    assert_eq!(viewer.post(&format!("/incidents/{id2}/comments"), json!({ "text": "hi" })).await.0, StatusCode::FORBIDDEN);
    let (s, c) = analyst.post(&format!("/incidents/{id2}/comments"), json!({ "text": "Looks like a misconfigured resolver." })).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(analyst.post(&format!("/incidents/{id2}/comments"), json!({ "text": "" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, d) = analyst.post(&format!("/incidents/{id2}/decisions"), json!({ "decision": "benign", "note": "known resolver" })).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    assert_eq!(
        analyst.post(&format!("/incidents/{id2}/decisions"), json!({ "decision": "maybe" })).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (_, tl) = viewer.get(&format!("/incidents/{id2}/timeline?kind=comment,decision")).await;
    assert_eq!(tl["total"], json!(2), "{tl}");
    assert_eq!(tl["items"][0]["data"]["text"], "Looks like a misconfigured resolver.");
    assert_eq!(tl["items"][0]["actor_name"], "ana");

    // merge INC-2 into INC-3
    assert_eq!(analyst.post(&format!("/incidents/{id2}/merge"), json!({ "into_id": id2 })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, m) = analyst.post("/incidents/INC-000002/merge", json!({ "into_id": "INC-000003" })).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["id"], json!(id3));
    let (_, src) = viewer.get(&format!("/incidents/{id2}")).await;
    assert_eq!(src["status"], "closed");
    assert_eq!(src["resolution"], "Merged into INC-000003");
    let (s, b) = analyst.post(&format!("/incidents/{id2}/merge"), json!({ "into_id": id3 })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("already_merged")), "{b}");
    let (_, tl) = viewer.get(&format!("/incidents/{id3}/timeline?kind=merged")).await;
    assert_eq!(tl["total"], json!(1));

    // a merged incident is terminal: no reopening, no status or resolution change,
    // no merge into it; comments and decisions stay allowed
    for patch in [json!({ "status": "open" }), json!({ "status": "resolved" }), json!({ "resolution": "not merged after all" })] {
        let (s, b) = analyst.patch(&format!("/incidents/{id2}"), patch.clone()).await;
        assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("incident_merged")), "{patch}: {b}");
        assert_eq!(b["error"]["details"]["into_ref"], "INC-000003", "{b}");
    }
    let (s, b) = analyst.patch("/incidents/INC-000002", json!({ "status": "closed", "severity": "medium" })).await;
    assert_eq!(s, StatusCode::OK, "unchanged status plus another field is fine: {b}");
    let (s, b) = analyst.post(&format!("/incidents/{id1}/merge"), json!({ "into_id": "INC-000002" })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("incident_merged")), "{b}");
    let (s, b) = analyst.post(&format!("/incidents/{id2}/comments"), json!({ "text": "post-merge note" })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (_, src) = viewer.get(&format!("/incidents/{id2}")).await;
    assert_eq!((src["status"].clone(), src["resolution"].clone()), (json!("closed"), json!("Merged into INC-000003")));

    // every /incidents/{id}/... route accepts the UUID, INC-000001 and the bare number
    for key in [id1.to_string(), "INC-000001".to_string(), "1".to_string()] {
        for sub in ["", "/events", "/detections", "/timeline", "/remediations", "/analyses"] {
            let (s, b) = viewer.get(&format!("/incidents/{key}{sub}")).await;
            assert_eq!(s, StatusCode::OK, "{key}{sub}: {b}");
        }
    }
    let (s, a) = viewer.get("/incidents/INC-000001/analyses").await;
    assert!(s == StatusCode::OK && a.is_array(), "{a}");
    assert_eq!(viewer.get("/incidents/INC-999999/analyses").await.0, StatusCode::NOT_FOUND);
    // analyze: the reference behaves exactly like the UUID (whatever the AI state is)
    let (s_uuid, b_uuid) = analyst.post(&format!("/incidents/{id1}/analyze"), json!({ "task": "classification" })).await;
    let (s_ref, b_ref) = analyst.post("/incidents/INC-000001/analyze", json!({ "task": "classification" })).await;
    assert_ne!(s_ref, StatusCode::UNPROCESSABLE_ENTITY, "{b_ref}");
    assert_eq!((s_ref, b_ref["error"]["code"].clone()), (s_uuid, b_uuid["error"]["code"].clone()), "{b_ref} vs {b_uuid}");
    assert_eq!(analyst.post("/incidents/INC-999999/analyze", json!({})).await.0, StatusCode::NOT_FOUND);

    // assignee picker: enabled users of roles that can work on incidents, minimal fields
    let (s, list) = analyst.get("/users/assignable").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let names: Vec<&str> = list.as_array().unwrap().iter().map(|u| u["username"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["admin", "ana"], "viewer vic is not assignable");
    for u in list.as_array().unwrap() {
        let mut keys: Vec<&str> = u.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, vec!["display_name", "id", "username"], "{u}");
    }
    assert_eq!(viewer.get("/users/assignable").await.0, StatusCode::FORBIDDEN);
    let (_, vme) = viewer.get("/auth/me").await;
    let viewer_id = vme["user"]["id"].as_str().or(vme["id"].as_str()).unwrap().to_string();
    let (s, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "assignee_id": viewer_id })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "a viewer is not assignable: {b}");
    let admin_id = list.as_array().unwrap().iter().find(|u| u["username"] == "admin").unwrap()["id"].clone();
    let (s, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "assignee_id": admin_id })).await;
    assert_eq!((s, b["assignee_name"].clone()), (StatusCode::OK, json!("admin")), "{b}");
    let operator = srv.user(&admin, "olga", "operator").await;
    let (s, list) = operator.get("/users/assignable").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let olga = list.as_array().unwrap().iter().find(|u| u["username"] == "olga").expect("operators are assignable")["id"].clone();
    let (s, _) = admin.patch(&format!("/users/{}", olga.as_str().unwrap()), json!({ "disabled": true })).await;
    assert_eq!(s, StatusCode::OK);
    let (_, list) = analyst.get("/users/assignable").await;
    assert!(list.as_array().unwrap().iter().all(|u| u["username"] != "olga"), "disabled users are not assignable: {list}");
    let (s, b) = analyst.patch(&format!("/incidents/{id1}"), json!({ "assignee_id": olga })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // stats
    let (s, st) = viewer.get("/incidents/stats?range=24h").await;
    assert_eq!(s, StatusCode::OK, "{st}");
    assert_eq!(st["total"], json!(3));
    assert_eq!(st["by_status"]["closed"], json!(1), "{st}");
    assert_eq!(st["mtta_secs"]["samples"], json!(1), "{st}");
    assert!(st["mttr_secs"]["samples"].as_u64().unwrap() >= 1, "{st}");
    assert_eq!(st["by_system"][0]["system_name"], "prod");

    // detail of an unknown id
    assert_eq!(viewer.get(&format!("/incidents/{}", Uuid::now_v7())).await.0, StatusCode::NOT_FOUND);
    assert_eq!(viewer.get("/incidents/INC-999999").await.0, StatusCode::NOT_FOUND);
    srv.stop().await;
}

#[tokio::test]
async fn remediation_policy_approval_execution_and_manual_tasks() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let analyst = srv.user(&admin, "ana", "analyst").await;
    let operator = srv.user(&admin, "olaf", "operator").await;
    let viewer = srv.user(&admin, "vic", "viewer").await;
    let mut a = enroll(&srv, &admin, None, "srv-01").await;
    let inc = manual_incident_on(&admin, a.system_id, Some(a.id), "Compromised host", "high").await;
    let iid = inc["id"].as_str().unwrap().to_string();
    let (s, _) = admin.patch(&format!("/incidents/{iid}"), json!({})).await;
    assert_eq!(s, StatusCode::OK);

    // catalog
    let (s, cat) = viewer.get("/remediation/catalog").await;
    assert_eq!(s, StatusCode::OK, "{cat}");
    let cat = cat.as_array().unwrap();
    assert_eq!(cat.len(), 16);
    let da = cat.iter().find(|c| c["action_type"] == "disable_agent").unwrap();
    assert_eq!((da["executor"].clone(), da["params_schema"]["type"].clone()), (json!("server"), json!("object")));
    assert_eq!(cat.iter().find(|c| c["action_type"] == "isolate_host").unwrap()["executor"], "manual");
    let (_, pol) = viewer.get("/remediation/policies").await;
    assert_eq!(pol["total"], json!(16), "one policy row per action: {pol}");

    // disabled by default → blocked_by_policy
    let path = format!("/incidents/{iid}/remediations");
    assert_eq!(viewer.post(&path, json!({ "action_type": "disable_agent" })).await.0, StatusCode::FORBIDDEN);
    let (s, p) = analyst.post(&path, json!({ "action_type": "disable_agent", "rationale": "contain" })).await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    assert_eq!(p["status"], "blocked_by_policy", "{p}");
    assert_eq!(p["agent_id"], json!(a.id), "agent defaults to the incident's agent");
    // invalid input is rejected
    let (s, b) = analyst.post(&path, json!({ "action_type": "format_disk" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = analyst.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "nope" } })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = analyst.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "1.2.3.4", "evil": true } })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // only settings:write may change policies; require_approval cannot be dropped
    assert_eq!(operator.put("/remediation/policies/disable_agent", json!({ "enabled": true })).await.0, StatusCode::FORBIDDEN);
    let (s, _) = admin.put("/remediation/policies/disable_agent", json!({ "require_approval": false })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, b) = admin.put("/remediation/policies/disable_agent", json!({ "enabled": true })).await;
    assert_eq!((s, b["enabled"].clone()), (StatusCode::OK, json!(true)), "{b}");

    let (s, p) = analyst.post(&path, json!({ "action_type": "disable_agent", "rationale": "contain the host" })).await;
    assert_eq!((s, p["status"].clone()), (StatusCode::CREATED, json!("proposed")), "{p}");
    assert!(p["expires_at"].is_string());
    assert_eq!((p["proposed_by_type"].clone(), p["proposed_by_name"].clone()), (json!("user"), json!("ana")), "{p}");
    let rid = p["id"].as_str().unwrap().to_string();
    // approval only with remediation:approve
    assert_eq!(analyst.post(&format!("/remediations/{rid}/approve"), json!({})).await.0, StatusCode::FORBIDDEN);
    assert_eq!(operator.post(&format!("/remediations/{rid}/approve"), json!({})).await.0, StatusCode::FORBIDDEN);
    a.heartbeat().await.expect("agent still allowed before approval");
    let (s, r) = admin.post(&format!("/remediations/{rid}/approve"), json!({ "note": "go" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["status"], "succeeded", "{r}");
    assert_eq!(r["result"]["executed_by_system"], json!(true));
    // the server action really happened: the agent's next gRPC call is refused
    let e = a.heartbeat().await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::PermissionDenied, "{e:?}");
    let (_, ag) = admin.get(&format!("/agents/{}", a.id)).await;
    assert_eq!(ag["status"], "disabled");
    assert_eq!(admin.post(&format!("/remediations/{rid}/approve"), json!({})).await.0, StatusCode::CONFLICT, "decided once");

    // manual action: tracked task with instructions, outcome recorded by an operator
    let (_, p) = analyst.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "203.0.113.77" }, "rationale": "C2" })).await;
    let mid = p["id"].as_str().unwrap().to_string();
    let (s, r) = admin.post(&format!("/remediations/{mid}/approve"), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (r["status"].clone(), r["result"]["executor"].clone(), r["result"]["executed_by_system"].clone()),
        (json!("approved"), json!("manual"), json!(false))
    );
    let steps = r["result"]["instructions"][OS].as_array().unwrap();
    assert!(steps.iter().any(|s| s.as_str().unwrap().contains("203.0.113.77")), "{steps:?}");
    assert_eq!(viewer.post(&format!("/remediations/{mid}/result"), json!({ "status": "succeeded" })).await.0, StatusCode::FORBIDDEN);
    assert_eq!(analyst.post(&format!("/remediations/{mid}/result"), json!({ "status": "done" })).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, r) = analyst.post(&format!("/remediations/{mid}/result"), json!({ "status": "succeeded", "note": "rule added on fw-1" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((r["status"].clone(), r["result"]["outcome"]["note"].clone()), (json!("succeeded"), json!("rule added on fw-1")));
    assert_eq!(
        analyst.post(&format!("/remediations/{rid}/result"), json!({ "status": "failed" })).await.0,
        StatusCode::CONFLICT,
        "server actions record their own result"
    );

    // rejection
    let (_, p) = analyst.post(&path, json!({ "action_type": "kill_process", "params": { "pid": 4242 } })).await;
    let kid = p["id"].as_str().unwrap().to_string();
    let (s, r) = admin.post(&format!("/remediations/{kid}/reject"), json!({ "note": "not needed" })).await;
    assert_eq!((s, r["status"].clone()), (StatusCode::OK, json!("rejected")), "{r}");

    // server action via the shared code path: mark_false_positive
    admin.put("/remediation/policies/mark_false_positive", json!({ "enabled": true })).await;
    let (_, p) = analyst.post(&path, json!({ "action_type": "mark_false_positive", "params": { "note": "test" } })).await;
    let (_, r) = admin.post(&format!("/remediations/{}/approve", p["id"].as_str().unwrap()), json!({})).await;
    assert_eq!(r["status"], "succeeded", "{r}");
    assert_eq!(admin.get(&format!("/incidents/{iid}")).await.1["status"], "false_positive");

    // AI-inserted proposal is validated by the pipeline (policy: allow_ai_proposal)
    admin.put("/remediation/policies/isolate_host", json!({ "allow_ai_proposal": false })).await;
    let ai_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type, proposed_by)
         VALUES ($1, $2, 'isolate_host', $3, '{}', 'ai says so', 'ai', 'model-x')",
    )
    .bind(ai_id)
    .bind(iid.parse::<Uuid>().unwrap())
    .bind(a.id)
    .execute(&srv.state.db)
    .await
    .unwrap();
    srv.state.bus.publish(DomainEvent::RemediationProposed { remediation_id: ai_id, incident_id: Some(iid.parse().unwrap()) });
    wait_for(10, "AI proposal validated", || async {
        let (_, r) = admin.get(&format!("/remediations/{ai_id}")).await;
        (r["status"] == "blocked_by_policy").then_some(())
    })
    .await;
    let (_, r) = admin.get(&format!("/remediations/{ai_id}")).await;
    assert_eq!((r["proposed_by"].clone(), r["proposed_by_name"].clone()), (json!("model-x"), Value::Null), "no user name for AI: {r}");

    // expiry
    let old = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type, status,
            policy_decision, created_at)
         VALUES ($1, $2, 'collect_forensics', $3, '{}', '', 'user', 'proposed', '{\"allowed\": true}', now() - interval '100 hours')",
    )
    .bind(old)
    .bind(iid.parse::<Uuid>().unwrap())
    .bind(a.id)
    .execute(&srv.state.db)
    .await
    .unwrap();
    assert_eq!(
        admin.post(&format!("/remediations/{old}/approve"), json!({})).await.0,
        StatusCode::CONFLICT,
        "expired proposals cannot be approved"
    );
    assert_eq!(admin.get(&format!("/remediations/{old}")).await.1["status"], "expired");

    let (_, list) = viewer.get(&format!("/incidents/{iid}/remediations")).await;
    assert!(list["total"].as_i64().unwrap() >= 6, "{list}");
    let items = list["items"].as_array().unwrap();
    assert!(items.iter().all(|i| i.as_object().unwrap().contains_key("proposed_by_name")), "{list}");
    assert!(items.iter().any(|i| i["proposed_by_name"] == "ana"), "{list}");
    // the Settings -> Remediation lists carry the name as well; a deleted user gives null
    let gone = srv.user(&admin, "gina", "analyst").await;
    let (_, p) = gone.post(&path, json!({ "action_type": "kill_process", "params": { "pid": 7 } })).await;
    let gid = p["id"].as_str().unwrap().to_string();
    let (_, pending) = viewer.get("/remediations?status=proposed").await;
    let row = pending["items"].as_array().unwrap().iter().find(|i| i["id"] == json!(gid)).cloned().unwrap();
    assert_eq!(row["proposed_by_name"], "gina", "{row}");
    let gina_id = row["proposed_by"].as_str().unwrap().to_string();
    assert_eq!(admin.delete(&format!("/users/{gina_id}")).await.0, StatusCode::NO_CONTENT);
    let (_, r) = viewer.get(&format!("/remediations/{gid}")).await;
    assert_eq!((r["proposed_by"].clone(), r["proposed_by_name"].clone()), (json!(gina_id), Value::Null), "{r}");
    let (_, tl) = viewer
        .get(&format!("/incidents/{iid}/timeline?kind=remediation_proposed,remediation_approved,remediation_rejected,remediation_result"))
        .await;
    let kinds: Vec<&str> = tl["items"].as_array().unwrap().iter().map(|t| t["kind"].as_str().unwrap()).collect();
    for k in ["remediation_proposed", "remediation_approved", "remediation_rejected", "remediation_result"] {
        assert!(kinds.contains(&k), "{k} in {kinds:?}");
    }
    let acts = audit_actions(&srv).await;
    for x in [
        "remediation.propose",
        "remediation.approve",
        "remediation.execute",
        "remediation.reject",
        "remediation.result",
        "agent.disable",
        "remediation_policy.update",
    ] {
        assert!(acts.iter().any(|a| a == x), "{x} audited: {acts:?}");
    }
    srv.stop().await;
}

/// Four-eyes rule (`remediation.require_distinct_approver`, default on): the
/// proposer cannot approve their own proposal; rejecting it stays allowed;
/// another approver can approve; AI proposals are unaffected; only an admin
/// can switch the rule off, and the switch is audited.
#[tokio::test]
async fn remediation_self_approval_is_refused() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    let admin2 = srv.user(&admin, "adam", "admin").await;
    let operator = srv.user(&admin, "olaf", "operator").await;
    let viewer = srv.user(&admin, "vic", "viewer").await;
    let a = enroll(&srv, &admin, None, "srv-01").await;
    let inc = manual_incident_on(&admin, a.system_id, Some(a.id), "Compromised host", "high").await;
    let iid = inc["id"].as_str().unwrap().to_string();
    let path = format!("/incidents/{iid}/remediations");
    let denied = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action = 'remediation.approve' AND outcome = 'denied'")
            .fetch_one(&srv.state.db)
            .await
            .unwrap()
    };

    // the UI can read the rule without settings:read
    let (s, b) = viewer.get("/remediation/settings").await;
    assert_eq!((s, b["require_distinct_approver"].clone()), (StatusCode::OK, json!(true)), "{b}");
    assert_eq!(viewer.get("/settings").await.0, StatusCode::FORBIDDEN);

    // own proposal: approve refused (409), row unchanged, refusal audited as denied
    let (s, p) = admin.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "203.0.113.9" }, "rationale": "C2" })).await;
    assert_eq!((s, p["status"].clone()), (StatusCode::CREATED, json!("proposed")), "{p}");
    let rid = p["id"].as_str().unwrap().to_string();
    let before = admin.get(&format!("/remediations/{rid}")).await.1;
    let (s, b) = admin.post(&format!("/remediations/{rid}/approve"), json!({ "note": "mine" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"]["code"], "self_approval_forbidden");
    assert!(b["error"]["message"].as_str().unwrap().contains("remediation.require_distinct_approver"), "{b}");
    assert_eq!(b["error"]["details"]["setting"], "remediation.require_distinct_approver");
    assert_eq!(admin.get(&format!("/remediations/{rid}")).await.1, before, "the row is not changed");
    assert_eq!(denied().await, 1, "the refusal is audited as denied");
    // a second approver may approve it
    let (s, r) = admin2.post(&format!("/remediations/{rid}/approve"), json!({})).await;
    assert_eq!((s, r["status"].clone()), (StatusCode::OK, json!("approved")), "{r}");

    // rejecting one's own proposal stays allowed
    let (_, p) = admin.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "203.0.113.10" } })).await;
    let (s, r) = admin.post(&format!("/remediations/{}/reject", p["id"].as_str().unwrap()), json!({})).await;
    assert_eq!((s, r["status"].clone()), (StatusCode::OK, json!("rejected")), "{r}");

    // AI proposals are not affected (the admin did not propose them)
    let ai_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type, proposed_by,
            status, policy_decision)
         VALUES ($1, $2, 'collect_forensics', $3, '{}', 'ai says so', 'ai', 'model-x', 'proposed', '{\"allowed\": true}')",
    )
    .bind(ai_id)
    .bind(iid.parse::<Uuid>().unwrap())
    .bind(a.id)
    .execute(&srv.state.db)
    .await
    .unwrap();
    let (s, r) = admin.post(&format!("/remediations/{ai_id}/approve"), json!({})).await;
    assert_eq!((s, r["status"].clone()), (StatusCode::OK, json!("approved")), "{r}");

    // only settings:write (admin) switches the rule; the change is audited
    let key = "/settings/remediation.require_distinct_approver";
    assert_eq!(operator.put(key, json!({ "value": false })).await.0, StatusCode::FORBIDDEN);
    // switching it off needs a confirmed session, switching it on does not
    let confirmed = async |until: &str| {
        sqlx::query("UPDATE sessions SET confirmed_until = now() + $1::interval").bind(until).execute(&srv.state.db).await.unwrap();
    };
    confirmed("-1 second").await;
    let (s, b) = admin.put(key, json!({ "value": false })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("reauth_required")), "{b}");
    assert_eq!(viewer.get("/remediation/settings").await.1["require_distinct_approver"], json!(true));
    let (s, b) = admin.put(key, json!({ "value": true })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    confirmed("10 minutes").await;
    let (s, b) = admin.put(key, json!({ "value": false })).await;
    assert_eq!((s, b["value"].clone()), (StatusCode::OK, json!(false)), "{b}");
    assert_eq!(viewer.get("/remediation/settings").await.1["require_distinct_approver"], json!(false));
    let (_, p) = admin.post(&path, json!({ "action_type": "block_ip", "params": { "ip": "203.0.113.11" } })).await;
    let (s, r) = admin.post(&format!("/remediations/{}/approve", p["id"].as_str().unwrap()), json!({})).await;
    assert_eq!((s, r["status"].clone()), (StatusCode::OK, json!("approved")), "rule off: self-approval allowed {r}");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'settings.update' AND target_id = 'remediation.require_distinct_approver'",
    )
    .fetch_one(&srv.state.db)
    .await
    .unwrap();
    assert_eq!(n, 2, "on (unchanged) and off");
    assert_eq!(denied().await, 1);
    srv.stop().await;
}
