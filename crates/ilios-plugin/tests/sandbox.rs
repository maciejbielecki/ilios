//! Sandbox behaviour with hand-written WAT micro-modules.

mod common;

use std::time::{Duration, Instant};

use common::{Micro, key, manifest_json, process_event, signed_package, trusted};
use ilios_core::HealthState;
use ilios_plugin::signature::TrustedSigner;
use ilios_plugin::{GuestLogLevel, LifecycleState, Limits, LoadError, PluginError, PluginHost, SignaturePolicy, SignatureStatus};
use serde_json::json;

fn small_fuel() -> Limits {
    Limits { fuel_per_call: 2_000_000, ..Limits::default() }
}

#[test]
fn valid_micro_plugin_runs() {
    let m = Micro {
        output: r#"{"detections":[{"rule_id":"r1","title":"T","severity":"medium","confidence":0.9,"summary":"s"}]}"#.into(),
        ..Micro::default()
    };
    let mut p = m.running(Limits::default());
    let out = p.on_event(&process_event("/tmp/x")).unwrap();
    assert_eq!(out.detections.len(), 1);
    assert_eq!(p.health().state, HealthState::Healthy);
    assert_eq!(p.health().events_emitted, 1);
}

#[test]
fn infinite_loop_is_stopped_by_fuel() {
    let m = Micro { on_event: "(loop $l (br $l)) (i64.const 0)".into(), ..Micro::default() };
    let mut p = m.running(small_fuel());
    let t = Instant::now();
    let e = p.on_event(&process_event("/x")).unwrap_err();
    assert!(matches!(e, PluginError::OutOfFuel(2_000_000)), "{e}");
    assert!(t.elapsed() < Duration::from_secs(20), "fuel must bound execution time");
    assert_eq!(p.health().state, HealthState::Degraded);
    // The host is fine and the plugin can be called again (fresh instance, same verdict).
    assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::OutOfFuel(_))));
}

#[test]
fn memory_growth_beyond_cap_is_denied() {
    // memory.grow returns -1 when denied; the module then traps on purpose.
    let body = "(if (i32.eq (memory.grow (i32.const 2000)) (i32.const -1)) (then unreachable)) (i64.const {OUT})";
    let m = Micro { on_event: body.into(), ..Micro::default() };
    let mut p = m.running(Limits::default()); // 64 MiB cap = 1024 pages
    let e = p.on_event(&process_event("/x")).unwrap_err();
    assert!(matches!(e, PluginError::Trap(_)), "{e}");
    assert!(p.memory_size() <= 64 * 1024 * 1024);
    // With a higher cap the same growth is allowed.
    let mut big = m.running(Limits { max_memory_bytes: 256 * 1024 * 1024, ..Limits::default() });
    big.on_event(&process_event("/x")).unwrap();
    assert!(big.memory_size() > 64 * 1024 * 1024);
}

#[test]
fn initial_memory_above_cap_fails_to_load() {
    let m = Micro { memory: "(memory (export \"memory\") 2000)".into(), ..Micro::default() };
    let e = m.load(Limits::default()).unwrap_err();
    assert!(matches!(e, LoadError::Instantiate(_)), "{e}");
}

#[test]
fn forbidden_imports_are_rejected() {
    for imp in [
        r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#,
        r#"(import "env" "abort" (func))"#,
        r#"(import "ilios" "exec" (func (param i32 i32)))"#,
        r#"(import "ilios" "log" (func (param i32)))"#,
        r#"(import "env" "table" (table 1 funcref))"#,
        r#"(import "env" "g" (global i32))"#,
    ] {
        let m = Micro { imports: imp.into(), ..Micro::default() };
        let e = m.load(Limits::default()).unwrap_err();
        assert!(matches!(e, LoadError::ForbiddenImport { .. }), "{imp}: {e}");
    }
    let m = Micro {
        imports: r#"(import "env" "memory" (memory 1))"#.into(),
        memory: String::new(),
        extra_exports: r#"(export "memory" (memory 0))"#.into(),
        ..Micro::default()
    };
    assert!(matches!(m.load(Limits::default()), Err(LoadError::ForbiddenImport { .. })));
    // The legitimate import is accepted.
    let ok = Micro { imports: r#"(import "ilios" "log" (func (param i32 i32 i32)))"#.into(), ..Micro::default() };
    ok.load(Limits::default()).unwrap();
}

#[test]
fn missing_or_wrong_exports_are_rejected() {
    for name in ["ilios_abi_version", "ilios_alloc", "ilios_dealloc", "ilios_init", "ilios_on_event"] {
        let m = Micro { omit_export: Some(name), ..Micro::default() };
        let e = m.load(Limits::default()).unwrap_err();
        assert!(matches!(e, LoadError::MissingExport(n) if n == name), "{name}: {e}");
    }
    let m = Micro { memory: "(memory 2)".into(), ..Micro::default() };
    assert!(matches!(m.load(Limits::default()), Err(LoadError::MissingExport("memory"))));
    let m = Micro { extra_exports: r#"(func (export "ilios_health") (param i32) (result i64) (i64.const 0))"#.into(), ..Micro::default() };
    assert!(matches!(m.load(Limits::default()), Err(LoadError::BadExport { name: "ilios_health", .. })));
    let m = Micro { abi_version: 2, ..Micro::default() };
    assert!(matches!(m.load(Limits::default()), Err(LoadError::AbiVersion { found: 2 })));
    let k = key();
    let pkg = signed_package(&manifest_json("micro.wasm", "detection"), b"\0asm\x01\0\0\0garbage".to_vec(), Some(&k));
    assert!(matches!(PluginHost::load(&pkg, &[trusted(&k)], Limits::default()), Err(LoadError::InvalidWasm(_))));
}

#[test]
fn trap_is_isolated_and_plugin_recovers() {
    // Traps when the input is longer than 2000 bytes, succeeds otherwise.
    let m = Micro {
        on_event: "(if (i32.gt_u (local.get $l) (i32.const 2000)) (then unreachable)) (i64.const {OUT})".into(),
        ..Micro::default()
    };
    let mut p = m.running(Limits::default());
    let big = process_event("/x").message("m".repeat(4000));
    let e = p.on_event(&big).unwrap_err();
    assert!(matches!(e, PluginError::Trap(_)), "{e}");
    let h = p.health();
    assert_eq!(h.state, HealthState::Degraded);
    assert_eq!(h.errors, 1);
    // Next call gets a fresh instance (re-initialised) and succeeds.
    p.on_event(&process_event("/x")).unwrap();
    let h = p.health();
    assert_eq!(h.state, HealthState::Healthy);
    assert_eq!(h.restarts, 1);
}

#[test]
fn malformed_and_oversize_output_is_rejected() {
    type Check = fn(&PluginError) -> bool;
    let cases: Vec<(Micro, Check)> = vec![
        (Micro { output: "not json".into(), ..Micro::default() }, |e| matches!(e, PluginError::InvalidOutput(_))),
        (
            Micro {
                output: r#"{"detections":[{"rule_id":"r","title":"t","severity":"catastrophic","confidence":0.5,"summary":""}]}"#.into(),
                ..Micro::default()
            },
            |e| matches!(e, PluginError::InvalidOutput(_)),
        ),
        (
            Micro {
                output: r#"{"detections":[{"rule_id":"r","title":"t","severity":"low","confidence":7,"summary":""}]}"#.into(),
                ..Micro::default()
            },
            |e| matches!(e, PluginError::InvalidOutput(_)),
        ),
        (Micro { output: r#"{"enrich":{"tags":["x"]}}"#.into(), ..Micro::default() }, |e| matches!(e, PluginError::InvalidOutput(_))),
        // len = 2^31 - 1: over the output limit.
        (Micro { on_event: "(i64.const 0x7FFFFFFF)".into(), ..Micro::default() }, |e| matches!(e, PluginError::OutputTooLarge { .. })),
        // pointer far outside linear memory.
        (Micro { on_event: "(i64.const 0x7FFF00000000000A)".into(), ..Micro::default() }, |e| matches!(e, PluginError::Abi(_))),
    ];
    for (m, check) in cases {
        let mut p = m.running(Limits::default());
        let e = p.on_event(&process_event("/x")).unwrap_err();
        assert!(check(&e), "unexpected error {e:?} for {}", m.output);
        assert!(e.is_plugin_fault());
    }
    // Output just above a custom limit (the 11-byte init result still fits).
    let m = Micro::default();
    let mut p = m.running(Limits { max_output_bytes: 12, ..Limits::default() });
    assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::OutputTooLarge { size: 17, limit: 12 })));
}

#[test]
fn oversize_input_is_rejected_without_degrading() {
    let mut p = Micro::default().running(Limits { max_input_bytes: 64, ..Limits::default() });
    let e = p.on_event(&process_event("/x")).unwrap_err();
    assert!(matches!(e, PluginError::InputTooLarge { .. }));
    assert!(!e.is_plugin_fault());
    assert_eq!(p.health().state, HealthState::Healthy);
}

#[test]
fn repeated_failures_auto_disable() {
    let m = Micro { on_event: "(unreachable)".into(), ..Micro::default() };
    let mut p = m.running(Limits { max_consecutive_failures: 3, ..Limits::default() });
    for _ in 0..3 {
        assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::Trap(_))));
    }
    assert_eq!(p.lifecycle().state(), LifecycleState::Disabled);
    assert!(p.lifecycle().auto_disabled());
    let h = p.health();
    assert_eq!(h.state, HealthState::Disabled);
    assert!(h.detail.contains("auto-disabled"), "{}", h.detail);
    let e = p.on_event(&process_event("/x")).unwrap_err();
    assert!(matches!(e, PluginError::NotRunning { state: LifecycleState::Disabled, .. }), "{e}");
    assert_eq!(p.memory_size(), 0, "instance is freed when disabled");
    // Operator re-enables and re-initialises: runs again (and fails again).
    p.enable();
    p.init(&json!({})).unwrap();
    assert!(p.on_event(&process_event("/x")).is_err());
}

#[test]
fn log_is_rate_limited_capped_and_bounds_checked() {
    let m = Micro {
        imports: r#"(import "ilios" "log" (func $log (param i32 i32 i32)))"#.into(),
        // log the init JSON (at 1024, 11 bytes) 100 times, then return.
        on_event: r#"(local $i i32)
            (loop $l
              (call $log (i32.const 3) (i32.const 1024) (i32.const 11))
              (local.set $i (i32.add (local.get $i) (i32.const 1)))
              (br_if $l (i32.lt_u (local.get $i) (i32.const 100))))
            (i64.const {OUT})"#
            .into(),
        ..Micro::default()
    };
    let mut p = m.running(Limits { max_log_message_bytes: 4, ..Limits::default() });
    p.on_event(&process_event("/x")).unwrap();
    let logs = p.take_logs();
    let guest: Vec<_> = logs.iter().filter(|l| !l.message.starts_with("[host]")).collect();
    assert_eq!(guest.len(), 16, "default rate limit is 16 per call");
    assert!(guest.iter().all(|l| l.level == GuestLogLevel::Warn && l.message.starts_with("{\"ok") && l.message.chars().count() <= 5));
    assert!(logs.iter().any(|l| l.message.contains("84 log message(s) dropped")), "{logs:?}");

    let oob = Micro {
        imports: r#"(import "ilios" "log" (func $log (param i32 i32 i32)))"#.into(),
        on_event: "(call $log (i32.const 2) (i32.const 0x7FFFFFF0) (i32.const 100)) (i64.const {OUT})".into(),
        ..Micro::default()
    };
    let mut p = oob.running(Limits::default());
    assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::Trap(_))));
}

#[test]
fn init_failures_and_settings_validation() {
    let m = Micro { init_output: r#"{"ok":false,"error":"no thanks"}"#.into(), ..Micro::default() };
    let mut p = m.load(Limits::default()).unwrap();
    let e = p.init(&json!({})).unwrap_err();
    assert!(matches!(&e, PluginError::InitFailed(msg) if msg == "no thanks"), "{e}");
    assert_eq!(p.health().state, HealthState::Failed);
    assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::NotRunning { .. })));

    let mut p = Micro::default().load(Limits::default()).unwrap();
    assert!(matches!(p.on_event(&process_event("/x")), Err(PluginError::NotRunning { state: LifecycleState::Enabled, .. })));
    // schema: {"x": integer}, additionalProperties false
    assert!(matches!(p.init(&json!({"x": "str"})), Err(PluginError::Settings(_))));
    assert!(matches!(p.init(&json!({"y": 1})), Err(PluginError::Settings(_))));
    p.init(&json!({"x": 1})).unwrap();
    // re-init while running uses a fresh instance and stays running
    p.init(&json!({"x": 2})).unwrap();
    assert_eq!(p.lifecycle().state(), LifecycleState::Running);
}

#[test]
fn signature_policy_gates_instantiation() {
    let wasm = Micro::default().wasm();
    let manifest = manifest_json("micro.wasm", "detection");
    let k = key();
    let unsigned = signed_package(&manifest, wasm.clone(), None);
    let signed = signed_package(&manifest, wasm.clone(), Some(&k));
    let t = trusted(&k);
    let revoked = TrustedSigner { revoked_at: Some(chrono::Utc::now()), ..t.clone() };

    let refused = |bytes: &[u8], signers: &[TrustedSigner]| match PluginHost::load(bytes, signers, Limits::default()) {
        Err(LoadError::NotVerified { status }) => status,
        other => panic!("expected refusal, got {other:?}"),
    };
    assert_eq!(refused(&unsigned, std::slice::from_ref(&t)), SignatureStatus::Unsigned);
    assert!(matches!(refused(&signed, &[]), SignatureStatus::UntrustedSigner { .. }));
    assert!(matches!(refused(&signed, &[revoked]), SignatureStatus::UntrustedSigner { .. }));
    assert!(matches!(refused(&signed, &[trusted(&key())]), SignatureStatus::UntrustedSigner { .. }));
    let p = PluginHost::load(&signed, std::slice::from_ref(&t), Limits::default()).unwrap();
    assert!(p.signature().is_verified());

    // Tampered: the valid signature of `signed`, attached to a different wasm.
    let original = ilios_plugin::Package::parse(&signed).unwrap();
    let other = ilios_plugin::Package::from_parts(
        serde_json::to_vec_pretty(&manifest).unwrap(),
        Micro { abi_version: 1, output: "{}".into(), ..Micro::default() }.wasm(),
        None,
        None,
    )
    .unwrap();
    let sig: ilios_plugin::SignatureFile = serde_json::from_slice(original.signature_json().unwrap()).unwrap();
    let tampered_bytes = ilios_plugin::Package::from_parts(other.manifest_bytes().to_vec(), other.wasm().to_vec(), None, Some(&sig))
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(matches!(refused(&tampered_bytes, std::slice::from_ref(&t)), SignatureStatus::Invalid { .. }));

    // DangerAllowUnsigned: unsigned/untrusted load, tampered still refused.
    let danger = SignaturePolicy::DangerAllowUnsigned;
    assert!(PluginHost::load_with_policy(&unsigned, &[], Limits::default(), danger).is_ok());
    assert!(PluginHost::load_with_policy(&signed, &[], Limits::default(), danger).is_ok());
    assert!(matches!(
        PluginHost::load_with_policy(&tampered_bytes, std::slice::from_ref(&t), Limits::default(), danger),
        Err(LoadError::NotVerified { .. })
    ));
    assert_eq!(SignaturePolicy::default(), SignaturePolicy::RequireVerified);
}

#[test]
fn guest_health_export_is_reflected() {
    let m = Micro {
        extra_exports: r#"(data (i32.const 2048) "{\"state\":\"degraded\",\"detail\":\"feed stale\"}")
                          (func (export "ilios_health") (result i64) (i64.const 0x00000800_0000002A))"#
            .into(),
        ..Micro::default()
    };
    let mut p = m.running(Limits::default());
    let h = p.health();
    assert_eq!(h.state, HealthState::Degraded);
    assert_eq!(h.detail, "feed stale");
}
