//! End-to-end: the real example plugin (built from `guest/`) is packed,
//! signed, verified, loaded, initialised and run.

mod common;

use common::{fixture_dir, guest_dir, key, process_event, trusted};
use ilios_core::{Event, EventCategory, HealthState, Severity};
use ilios_plugin::{Limits, LoadError, Package, PluginError, PluginHost, SignatureStatus, validate_settings};
use serde_json::json;

fn fixture_package() -> Package {
    let dir = fixture_dir();
    let manifest = std::fs::read(dir.join("manifest.json")).unwrap();
    let wasm = std::fs::read(dir.join("exec_from_dir.wasm")).unwrap();
    let readme = std::fs::read_to_string(dir.join("README.md")).unwrap();
    Package::from_parts(manifest, wasm, Some(readme), None).unwrap()
}

#[test]
fn fixture_matches_guest_sources() {
    for f in ["manifest.json", "README.md"] {
        assert_eq!(
            std::fs::read(guest_dir().join(f)).unwrap(),
            std::fs::read(fixture_dir().join(f)).unwrap(),
            "{f} in tests/fixtures is stale; run guest/build.ps1 or guest/build.sh"
        );
    }
}

#[test]
fn example_plugin_imports_only_the_log_function() {
    let wasm = std::fs::read(fixture_dir().join("exec_from_dir.wasm")).unwrap();
    let engine = wasmi::Engine::default();
    let module = wasmi::Module::new(&engine, &wasm).unwrap();
    let imports: Vec<String> = module.imports().map(|i| format!("{}.{}", i.module(), i.name())).collect();
    assert!(imports.iter().all(|i| i == "ilios.log"), "{imports:?}");
}

#[test]
fn pack_sign_verify_load_init_run() {
    let k = key();
    let signer = trusted(&k);
    let mut pkg = fixture_package();
    assert_eq!(pkg.verify(std::slice::from_ref(&signer)), SignatureStatus::Unsigned);
    pkg.sign(&k).unwrap();
    let bytes = pkg.to_bytes().unwrap();

    // Verification after a full serialize/parse round trip.
    let parsed = Package::parse(&bytes).unwrap();
    match parsed.verify(std::slice::from_ref(&signer)) {
        SignatureStatus::Verified { signer: s } => assert_eq!(s.id, signer.id),
        other => panic!("not verified: {other:?}"),
    }
    assert_eq!(parsed.sha256(), pkg.sha256());

    // Unsigned / untrusted never load.
    let unsigned = fixture_package().to_bytes().unwrap();
    assert!(matches!(
        PluginHost::load(&unsigned, std::slice::from_ref(&signer), Limits::default()),
        Err(LoadError::NotVerified { status: SignatureStatus::Unsigned })
    ));
    assert!(matches!(PluginHost::load(&bytes, &[trusted(&key())], Limits::default()), Err(LoadError::NotVerified { .. })));

    let mut plugin = PluginHost::load(&bytes, std::slice::from_ref(&signer), Limits::default()).unwrap();
    assert_eq!(plugin.manifest().id(), "example.exec_from_dir");
    let defaults = plugin.manifest().module.default_settings.clone();
    validate_settings(&plugin.manifest().module, &defaults).unwrap();
    plugin.init(&defaults).unwrap();
    assert!(plugin.take_logs().iter().any(|l| l.message.contains("watching 5 directories")));

    // Detection from /tmp.
    let out = plugin.on_event(&process_event("/tmp/.x/miner")).unwrap();
    assert_eq!(out.detections.len(), 1, "{out:?}");
    let d = &out.detections[0];
    assert_eq!(d.rule_id, "exec_from_dir");
    assert_eq!(d.severity, Severity::High);
    assert!((d.confidence - 0.6).abs() < 1e-9);
    assert_eq!(d.group_key.as_deref(), Some("exec_from_dir:web-01:/tmp/"));
    assert_eq!(d.context.as_ref().unwrap()["pid"], 4242);
    assert!(d.summary.contains("/tmp/.x/miner"));
    // Windows path, case-insensitive.
    assert_eq!(plugin.on_event(&process_event(r"c:\users\PUBLIC\evil.exe")).unwrap().detections.len(), 1);
    // Not watched / not a process start.
    assert!(plugin.on_event(&process_event("/usr/bin/ls")).unwrap().detections.is_empty());
    let auth = Event::new("linux.journald", EventCategory::Authentication, "login_failed");
    assert!(plugin.on_event(&auth).unwrap().detections.is_empty());

    // Reconfigure: custom directory and severity.
    plugin.init(&json!({"directories": ["/opt/drop"], "severity": "low"})).unwrap();
    assert!(plugin.on_event(&process_event("/tmp/x")).unwrap().detections.is_empty());
    let out = plugin.on_event(&process_event("/opt/drop/a")).unwrap();
    assert_eq!(out.detections[0].severity, Severity::Low);

    // Invalid settings are rejected by the schema before reaching the guest.
    assert!(matches!(plugin.init(&json!({"directories": []})), Err(PluginError::Settings(_))));
    assert!(matches!(plugin.init(&json!({"directories": ["/x"], "severity": "extreme"})), Err(PluginError::Settings(_))));

    let h = plugin.health();
    assert_eq!(h.state, HealthState::Healthy);
    assert_eq!(h.events_emitted, 6);
    assert_eq!(h.errors, 0);
}

#[test]
fn example_plugin_survives_many_events() {
    let k = key();
    let mut pkg = fixture_package();
    pkg.sign(&k).unwrap();
    let mut plugin = PluginHost::load(&pkg.to_bytes().unwrap(), &[trusted(&k)], Limits::default()).unwrap();
    plugin.init(&plugin.manifest().module.default_settings.clone()).unwrap();
    for i in 0..2000 {
        let exe = if i % 2 == 0 { "/tmp/a".to_string() } else { format!("/usr/bin/{i}") };
        let out = plugin.on_event(&process_event(&exe)).unwrap();
        assert_eq!(out.detections.len(), usize::from(i % 2 == 0));
    }
    // Allocations are freed: memory stays small.
    assert!(plugin.memory_size() <= 4 * 1024 * 1024, "{}", plugin.memory_size());
}
