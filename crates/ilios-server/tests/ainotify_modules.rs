//! Module registry, plugin install/verify/enable/run/revoke, reports and RBAC
//! on representative AI-NOTIFY routes, through the real stack.

#[path = "pipeline_common/mod.rs"]
mod pipeline_common;
use pipeline_common::common;
mod ainotify_common;

use std::path::PathBuf;

use ainotify_common::*;
use ilios_core::{Event, EventCategory, ProcessInfo};
use ilios_plugin::Package;
use ilios_server::pipeline::hooks::external_detectors;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("ilios-plugin").join("tests").join("fixtures").join("exec_from_dir")
}

async fn upload(c: &common::Client, bytes: Vec<u8>) -> (StatusCode, Value) {
    let part = reqwest::multipart::Part::bytes(bytes).file_name("plugin.ilpkg").mime_str("application/gzip").unwrap();
    let form = reqwest::multipart::Form::new().part("file", part);
    let (s, b, _) = c.send(c.request(Method::POST, "/modules/install").multipart(form)).await;
    (s, b)
}

fn process_event(exe: &str) -> Event {
    let mut e = Event::new("linux.procfs", EventCategory::Process, "process_start").process(ProcessInfo {
        pid: Some(4242),
        name: Some("evil".into()),
        exe: Some(exe.to_string()),
        user: Some("www-data".into()),
        ..Default::default()
    });
    e.host = "web-01".into();
    e
}

#[tokio::test]
async fn module_registry_is_seeded_and_switches_work() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let (s, list) = admin.get("/modules").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let ids: Vec<&str> = list.as_array().unwrap().iter().map(|m| m["id"].as_str().unwrap()).collect();
    for want in ["core.server", "ai.openai", "ai.ollama", "ai.analysis", "notify.webhook", "notify.ntfy", "core.incidents"] {
        assert!(ids.contains(&want), "{want} missing in {ids:?}");
    }
    assert_eq!(
        ids.len(),
        ilios_ai::ai_modules().len() + ilios_notify::notify_modules().len() + ilios_server::pipeline::module_manifests().len() + 1
    );
    let core = list.as_array().unwrap().iter().find(|m| m["id"] == "core.server").unwrap();
    assert_eq!(core["health"]["state"], "healthy");
    let (_, wh) = admin.get("/modules/notify.webhook").await;
    assert_eq!(wh["health"]["state"], "stopped", "no channel configured: {wh}");
    assert!(wh["manifest"]["config_schema"].is_object());
    let (_, filtered) = admin.get("/modules?kind=ai").await;
    assert!(filtered.as_array().unwrap().iter().all(|m| m["kind"] == "ai"));

    let (s, b) = admin.patch("/modules/core.server", json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = admin.patch("/modules/core.incidents", json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = admin.patch("/modules/notify.webhook", json!({ "enabled": false })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["enabled"], false);
    assert_eq!(b["health"]["state"], "disabled");
    let (s, _) = admin.patch("/modules/notify.webhook", json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = admin.patch("/modules/notify.webhook", json!({ "settings": { "x": 1 } })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");

    // ai.analysis settings are the AI policy
    let (s, b) = admin
        .patch("/modules/ai.analysis", json!({ "settings": { "enabled": true, "local_only": true, "verify_min_severity": "critical" } }))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, pol) = admin.get("/ai/policy").await;
    assert_eq!(pol["enabled"], true);
    assert_eq!(pol["local_only"], true);
    assert_eq!(pol["verify_min_severity"], "critical");
    let (s, _) = admin.patch("/modules/ai.analysis", json!({ "settings": { "bogus": 1 } })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = admin.delete("/modules/ai.analysis").await;
    assert_eq!(s, StatusCode::CONFLICT);

    // toggle_supported agrees with what PATCH {enabled} accepts, for every module
    let (_, list) = admin.get("/modules").await;
    let mut fixed: Vec<String> = Vec::new();
    for m in list.as_array().unwrap() {
        let id = m["id"].as_str().unwrap();
        let on = m["enabled"].as_bool().unwrap();
        let supported = m["toggle_supported"].as_bool().unwrap();
        let (s, b) = admin.patch(&format!("/modules/{id}"), json!({ "enabled": !on })).await;
        if supported {
            assert_eq!(s, StatusCode::OK, "{id}: toggle_supported but PATCH refused: {b}");
            let (s, b) = admin.patch(&format!("/modules/{id}"), json!({ "enabled": on })).await;
            assert_eq!(s, StatusCode::OK, "{id}: switching back: {b}");
        } else {
            assert_eq!(s, StatusCode::CONFLICT, "{id}: toggle_supported=false but PATCH accepted: {b}");
            let code = b["error"]["code"].as_str().unwrap();
            assert!(code == "cannot_disable" || code == "toggle_not_supported", "{id}: {b}");
            fixed.push(id.to_string());
        }
    }
    fixed.sort();
    assert_eq!(fixed, vec!["core.incidents", "core.remediation", "core.server"]);
    srv.stop().await;
}

#[tokio::test]
async fn plugin_install_verify_enable_detect_and_revoke() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let key = ilios_plugin::signature::generate_signing_key().unwrap();
    let pubkey = ilios_plugin::signature::encode_public_key(&key.verifying_key());
    let bytes = {
        let dir = fixture();
        let mut p = Package::from_parts(
            std::fs::read(dir.join("manifest.json")).unwrap(),
            std::fs::read(dir.join("exec_from_dir.wasm")).unwrap(),
            std::fs::read_to_string(dir.join("README.md")).ok(),
            None,
        )
        .unwrap();
        p.sign(&key).unwrap();
        p.to_bytes().unwrap()
    };

    // garbage is rejected
    let (s, b) = upload(&admin, b"not a package".to_vec()).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    // signed by a key that is not trusted yet: installed, disabled, cannot be enabled
    let (s, m) = upload(&admin, bytes.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["id"], "example.exec_from_dir");
    assert_eq!(m["source"], "plugin");
    assert_eq!(m["enabled"], false);
    assert_eq!(m["signature_status"], "untrusted_signer");
    let stored: String =
        sqlx::query_scalar("SELECT storage_path FROM modules WHERE id = 'example.exec_from_dir'").fetch_one(&srv.state.db).await.unwrap();
    let file = srv.state.config.server.data_dir.join("plugins").join(&stored);
    assert!(file.exists());
    let (s, b) = upload(&admin, bytes.clone()).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, b) = admin.patch("/modules/example.exec_from_dir", json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"]["code"], "signature_not_verified");
    assert!(external_detectors(&srv.state).names().is_empty());

    // trust the signer → verified → can be enabled
    let (s, signer) = admin.post("/modules/signers", json!({ "name": "test-signer", "public_key": pubkey })).await;
    assert_eq!(s, StatusCode::CREATED, "{signer}");
    assert_eq!(signer["plugins"][0]["signature_status"], "verified");
    let (s, b) = admin.post("/modules/signers", json!({ "name": "bad", "public_key": "abc" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.patch("/modules/example.exec_from_dir", json!({ "settings": { "directories": [] } })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, m) = admin.patch("/modules/example.exec_from_dir", json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["enabled"], true);
    assert_eq!(m["running"], true);
    assert_eq!(m["signer_name"], "test-signer");
    assert!(external_detectors(&srv.state).names().contains(&"plugin:example.exec_from_dir".to_string()));

    // a matching event produces a plugin detection through the pipeline hook
    let mut agent = pipeline_common::enroll(&srv, &admin, None, "web-01").await;
    agent.send(&[process_event("/usr/bin/ls"), process_event("/tmp/evil.sh")]).await;
    let det = wait(30, "plugin detection", || async {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_object('rule_id', rule_id, 'source', source, 'severity', severity, 'incident_id', incident_id, 'context', context)
             FROM detections WHERE rule_id LIKE 'example.exec_from_dir:%'",
        )
        .fetch_optional(&srv.state.db)
        .await
        .unwrap()
    })
    .await;
    assert_eq!(det["rule_id"], "example.exec_from_dir:exec_from_dir");
    assert_eq!(det["source"], "plugin");
    assert_eq!(det["severity"], 3);
    assert_eq!(det["context"]["plugin_id"], "example.exec_from_dir");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM detections WHERE rule_id LIKE 'example.exec_from_dir:%'")
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(n, 1, "only the /tmp execution matches");
    let inc_source: String = wait(15, "incident", || async {
        sqlx::query_scalar("SELECT source FROM incidents WHERE rule_id LIKE 'example.exec_from_dir:%'")
            .fetch_optional(&srv.state.db)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(inc_source, "plugin");

    // settings are validated and applied
    let (s, m) = admin.patch("/modules/example.exec_from_dir", json!({ "settings": { "directories": ["/opt/"] } })).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["settings"]["directories"], json!(["/opt/"]));

    // revoking the signer disables the plugin
    let sid = signer["id"].as_str().unwrap();
    let (s, r) = admin.delete(&format!("/modules/signers/{sid}")).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["disabled_plugins"], json!(["example.exec_from_dir"]));
    let (_, m) = admin.get("/modules/example.exec_from_dir").await;
    assert_eq!(m["enabled"], false);
    assert_eq!(m["signature_status"], "untrusted_signer");
    assert_eq!(m["running"], false);
    assert!(external_detectors(&srv.state).names().is_empty());
    let (s, _) = admin.patch("/modules/example.exec_from_dir", json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let actions: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id").fetch_all(&srv.state.db).await.unwrap();
    for a in ["module.install", "signer.add", "module.enable", "signer.revoke"] {
        assert!(actions.contains(&a.to_string()), "{a} not audited");
    }

    // delete
    let (s, _) = admin.delete("/modules/example.exec_from_dir").await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!file.exists());
    srv.stop().await;
}

#[tokio::test]
async fn unsigned_plugin_is_never_enabled() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let dir = fixture();
    let p = Package::from_parts(
        std::fs::read(dir.join("manifest.json")).unwrap(),
        std::fs::read(dir.join("exec_from_dir.wasm")).unwrap(),
        None,
        None,
    )
    .unwrap();
    let (s, m) = upload(&admin, p.to_bytes().unwrap()).await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["signature_status"], "unsigned");
    let (s, b) = admin.patch("/modules/example.exec_from_dir", json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(external_detectors(&srv.state).names().is_empty());
    srv.stop().await;
}

#[tokio::test]
async fn reports_are_factual_with_optional_ai_narrative() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let sys = create_system(&srv, "prod", 3).await;
    let inc = seed_incident(&srv, sys, 3, "Brute force | on web-01", "credential_access", &["Failed password for alice"]).await;

    let (s, b) = admin.post("/reports", json!({ "kind": "weekly" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    let (s, b) = admin.post("/reports", json!({ "kind": "system_summary" })).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}");

    let (s, r) = admin.post("/reports", json!({ "kind": "incident", "params": { "incident_id": inc } })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let content = r["content"].as_str().unwrap();
    assert!(content.contains("## Detections") && content.contains("## Timeline"), "{content}");
    assert!(content.contains("Brute force \\| on web-01"), "table cells escaped");
    assert!(content.contains("INC-"));
    assert_eq!(r["ai_generated"], false);
    assert!(!content.contains("AI-generated narrative"));

    let (s, r) = admin.post("/reports", json!({ "kind": "security_overview", "params": { "range": "30d" }, "use_ai": true })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let c = r["content"].as_str().unwrap();
    assert!(c.contains("## Incidents by severity") && c.contains("| high | 1 |"), "{c}");
    assert!(c.contains("Not included: AI is disabled by policy"), "{c}");
    let (s, r) = admin.post("/reports", json!({ "kind": "system_summary", "params": { "system_id": sys } })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert!(r["title"].as_str().unwrap().contains("prod"));
    let (s, r) = admin.post("/reports", json!({ "kind": "compliance_audit" })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert!(r["content"].as_str().unwrap().contains("| Hash chain verified | ok |"), "{}", r["content"]);

    // with a report route the narrative is appended and labelled
    let llm = MockLlm::start(&["model-r"], standard("true_positive", true)).await;
    let p = add_provider(&admin, "prov-r", &llm.url, true).await;
    let m = add_model(&admin, &p, "model-r").await;
    set_route(&admin, "report", &m, &[]).await;
    set_policy(&admin, json!({ "enabled": true, "auto_analyze_min_severity": null })).await;
    let (s, r) =
        admin.post("/reports", json!({ "kind": "incident", "params": { "incident_id": inc }, "use_ai": true, "title": "With AI" })).await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let c = r["content"].as_str().unwrap();
    assert!(c.contains("## AI-generated narrative (advisory)") && c.contains("prov-r/model-r"), "{c}");
    assert!(c.find("## Detections").unwrap() < c.find("AI-generated narrative").unwrap(), "facts first");
    assert_eq!(r["ai_generated"], true);
    assert_eq!(r["ai_model"], "prov-r/model-r");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ai_analyses WHERE task = 'report' AND status = 'ok'")
        .fetch_one(&srv.state.db)
        .await
        .unwrap();
    assert_eq!(n, 1);

    let id = r["id"].as_str().unwrap();
    let resp = admin.request(Method::GET, &format!("/reports/{id}?download=1")).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()["content-type"].to_str().unwrap().starts_with("text/markdown"));
    assert!(resp.headers()["content-disposition"].to_str().unwrap().contains("attachment"));
    assert!(resp.text().await.unwrap().starts_with("# With AI"));
    let (_, list) = admin.get("/reports?kind=incident").await;
    assert_eq!(list["total"], 2);
    let (s, _) = admin.delete(&format!("/reports/{id}")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = admin.get(&format!("/reports/{id}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    srv.stop().await;
}

#[tokio::test]
async fn rbac_on_ai_notify_routes() {
    let Some(srv) = server!() else { return };
    let admin = srv.admin().await;
    let viewer = srv.user(&admin, "vic", "viewer").await;
    let analyst = srv.user(&admin, "ana", "analyst").await;
    let operator = srv.user(&admin, "opa", "operator").await;
    let sys = create_system(&srv, "s", 2).await;
    let inc = seed_incident(&srv, sys, 2, "t", "c", &["m"]).await;
    let anon = srv.client();

    let cases: Vec<(&common::Client, Method, String, Option<Value>, StatusCode)> = vec![
        (&anon, Method::GET, "/ai/providers".into(), None, StatusCode::UNAUTHORIZED),
        (&viewer, Method::GET, "/ai/providers".into(), None, StatusCode::OK),
        (&viewer, Method::POST, "/ai/providers".into(), Some(json!({ "name": "x", "kind": "ollama" })), StatusCode::FORBIDDEN),
        (&analyst, Method::PUT, "/ai/policy".into(), Some(json!({ "enabled": true })), StatusCode::FORBIDDEN),
        (&viewer, Method::POST, format!("/incidents/{inc}/analyze"), Some(json!({})), StatusCode::FORBIDDEN),
        // analyst may analyze (AI is disabled → 409, i.e. past the permission check)
        (&analyst, Method::POST, format!("/incidents/{inc}/analyze"), Some(json!({})), StatusCode::CONFLICT),
        (&viewer, Method::GET, format!("/incidents/{inc}/analyses"), None, StatusCode::OK),
        (&analyst, Method::GET, "/notifications/channels".into(), None, StatusCode::OK),
        (
            &analyst,
            Method::POST,
            "/notifications/channels".into(),
            Some(json!({ "name": "n", "kind": "webhook", "config": {} })),
            StatusCode::FORBIDDEN,
        ),
        (&viewer, Method::GET, "/modules".into(), None, StatusCode::OK),
        (&viewer, Method::PATCH, "/modules/notify.webhook".into(), Some(json!({ "enabled": false })), StatusCode::FORBIDDEN),
        (&operator, Method::POST, "/modules/signers".into(), Some(json!({ "name": "s", "public_key": "x" })), StatusCode::FORBIDDEN),
        (&operator, Method::GET, "/modules/signers".into(), None, StatusCode::OK),
        (&viewer, Method::POST, "/reports".into(), Some(json!({ "kind": "compliance_audit" })), StatusCode::FORBIDDEN),
        // accounts, roles and audit figures: only for those who may read the audit log
        (&analyst, Method::POST, "/reports".into(), Some(json!({ "kind": "compliance_audit" })), StatusCode::FORBIDDEN),
        (&analyst, Method::POST, "/reports".into(), Some(json!({ "kind": "security_overview" })), StatusCode::CREATED),
        (&viewer, Method::GET, "/reports".into(), None, StatusCode::OK),
    ];
    for (c, m, path, body, want) in cases {
        let (s, b) = c.call(m.clone(), &path, body).await;
        assert_eq!(s, want, "{m} {path}: {b}");
    }
    srv.stop().await;
}
