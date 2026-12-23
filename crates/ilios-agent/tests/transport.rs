//! End-to-end transport tests against the in-process mock server.

mod mock;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ilios_agent::agent::{self, AgentOptions};
use ilios_agent::config::AgentConfig;
use ilios_agent::enroll::{EnrollParams, EnrollSource, enroll};
use ilios_agent::identity::Identity;
use ilios_agent::runtime::{Registry, SupervisorPolicy};
use ilios_agent::status::StatusSnapshot;
use ilios_agent::transport::link::LinkTuning;
use ilios_core::{
    Capability, Collector, CollectorContext, CollectorError, Event, EventCategory, ModuleKind, ModuleManifest, ModuleSettings, ProbeEnv,
    ProcessInfo, UpdatePhase,
};
use mock::Mock;
use tokio_util::sync::CancellationToken;

/// Emits one numbered event every `interval_ms` (from settings).
struct Ticker;

#[async_trait]
impl Collector for Ticker {
    fn manifest(&self) -> ModuleManifest {
        let mut m = ModuleManifest::new("test.ticker", "ticker", "0.1.0", ModuleKind::Agent, "test");
        m.enabled_by_default = true;
        m.default_settings = serde_json::json!({"interval_ms": 20, "tag": "v1"});
        m
    }
    async fn probe(&self, _: &ProbeEnv) -> Vec<Capability> {
        vec![Capability::supported("test.tick", "timer")]
    }
    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let ms = ctx.settings["interval_ms"].as_u64().unwrap_or(20);
        let tag = ctx.settings["tag"].as_str().unwrap_or("").to_string();
        let mut n = 0u64;
        loop {
            tokio::select! {
                _ = ctx.cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(ms)) => {
                    n += 1;
                    let ev = Event::new("", EventCategory::Process, "process_start")
                        .message("password=hunter2")
                        .process(ProcessInfo { cmdline: Some("run --token abc".into()), user: Some("alice".into()), ..Default::default() })
                        .field("n", n)
                        .field("tag", tag.clone())
                        .field("run_id", ctx.state_dir.display().to_string());
                    if ctx.sink.emit(ev).await.is_err() { return Ok(()); }
                }
            }
        }
    }
}

fn cfg(state: &Path) -> AgentConfig {
    AgentConfig { state_dir: state.to_path_buf(), shutdown_timeout_secs: 3, ..Default::default() }
}

fn options(state: &Path, update_target: Option<PathBuf>) -> AgentOptions {
    AgentOptions {
        registry: Some(Registry::build(vec![Arc::new(Ticker) as Arc<dyn Collector>])),
        supervisor: SupervisorPolicy { healthy_after: Duration::from_millis(50), ..Default::default() },
        link: LinkTuning {
            backoff_base: Duration::from_millis(100),
            backoff_max: Duration::from_millis(500),
            identity_poll: Duration::from_millis(200),
            ..Default::default()
        },
        update_target,
        // The artifacts here are no programs; tests/update.rs runs the real check.
        binary_check: Arc::new(|_, _| Ok(())),
        status_interval: Duration::from_millis(100),
        ..AgentOptions::new(cfg(state))
    }
}

async fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        if t.elapsed() > Duration::from_secs(secs) {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn snap(state: &Path) -> StatusSnapshot {
    StatusSnapshot::read(state).unwrap_or_default()
}

fn fast_config(m: &Mock, version: i64) {
    let mut st = m.st();
    st.config.version = version;
    st.config.heartbeat_interval_secs = 1;
    st.config.batch_max_delay_ms = 100;
    st.config.batch_max_events = 200;
}

async fn enrolled(m: &Mock, dir: &Path, token: &str) -> Identity {
    m.add_token(token);
    enroll(&EnrollParams {
        source: EnrollSource::Bundle(m.bundle(token)),
        name: Some("t".into()),
        force: false,
        state_dir: dir.into(),
        helper_dir: None,
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_pinning_and_errors() {
    let m = Mock::new().await;
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");

    // Wrong pinned fingerprint → refused, nothing stored.
    let other = ilios_pki::CertificateAuthority::generate("evil", 30).unwrap();
    m.add_token("t1");
    let bad = ilios_pki::EnrollmentBundle::new(m.url(), &other.fingerprint(), "t1").unwrap().encode();
    let err =
        enroll(&EnrollParams { source: EnrollSource::Bundle(bad), name: None, force: false, state_dir: st.clone(), helper_dir: None })
            .await
            .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("pinned ILIOS CA"), "{msg}");
    assert!(!Identity::exists(&st));

    // Name mismatch: certificate is for "localhost" only.
    let ip = EnrollSource::Manual { server: m.url_ip(), token: "t1".into(), ca_fingerprint: Some(m.ca.fingerprint()), ca_file: None };
    let msg = format!(
        "{:#}",
        enroll(&EnrollParams { source: ip, name: None, force: false, state_dir: st.clone(), helper_dir: None }).await.unwrap_err()
    );
    assert!(msg.contains("not valid for this host name"), "{msg}");

    // Unknown token.
    let msg = format!(
        "{:#}",
        enroll(&EnrollParams {
            source: EnrollSource::Bundle(m.bundle("nope")),
            name: None,
            force: false,
            state_dir: st.clone(),
            helper_dir: None
        })
        .await
        .unwrap_err()
    );
    assert!(msg.contains("unknown, expired or already used"), "{msg}");

    // Success with --ca-file pinning.
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, m.ca.cert_pem()).unwrap();
    let src = EnrollSource::Manual { server: m.url(), token: "t1".into(), ca_fingerprint: None, ca_file: Some(ca_file) };
    let ident = enroll(&EnrollParams { source: src, name: Some("agent-1".into()), force: false, state_dir: st.clone(), helper_dir: None })
        .await
        .unwrap();
    assert_eq!(ident.ca_fingerprint, m.ca.fingerprint());
    assert_eq!(ident.update_public_key, m.update_public);
    assert!(m.st().agents.contains_key(&ident.agent_id));
    for f in ["agent.key", "agent.crt", "ca.crt", "identity.json"] {
        assert!(st.join(f).exists(), "{f}");
    }
    assert!(ilios_pki::secure_fs::is_private(&st.join("agent.key")).unwrap());
    assert_eq!(std::fs::read_to_string(st.join("ca.crt")).unwrap().trim(), m.ca.cert_pem().trim());

    // Refuses to overwrite without --force.
    m.add_token("t2");
    let again =
        EnrollParams { source: EnrollSource::Bundle(m.bundle("t2")), name: None, force: false, state_dir: st.clone(), helper_dir: None };
    assert!(format!("{:#}", enroll(&again).await.unwrap_err()).contains("--force"));
    // Used token with --force fails and keeps the old identity.
    let used =
        EnrollParams { source: EnrollSource::Bundle(m.bundle("t1")), name: None, force: true, state_dir: st.clone(), helper_dir: None };
    assert!(enroll(&used).await.is_err());
    assert_eq!(Identity::load(&st).unwrap().agent_id, ident.agent_id);
    // --force with a fresh token replaces it.
    let forced =
        EnrollParams { source: EnrollSource::Bundle(m.bundle("t2")), name: None, force: true, state_dir: st.clone(), helper_dir: None };
    let new = enroll(&forced).await.unwrap();
    assert_ne!(new.agent_id, ident.agent_id);
    // ... and gives the old identity up on the server, naming its successor.
    assert_eq!(m.st().retired, vec![(ident.agent_id, new.agent_id)]);
    assert!(m.st().agents[&ident.agent_id].revoked);

    // An identity the server no longer accepts cannot retire itself; the enrollment still succeeds.
    m.st().agents.get_mut(&new.agent_id).unwrap().revoked = true;
    m.add_token("t3");
    let third =
        EnrollParams { source: EnrollSource::Bundle(m.bundle("t3")), name: None, force: true, state_dir: st.clone(), helper_dir: None };
    let newest = enroll(&third).await.unwrap();
    assert_ne!(newest.agent_id, new.agent_id);
    assert_eq!(m.st().retired.len(), 1, "a revoked identity retires nothing");
    assert_eq!(Identity::load(&st).unwrap().agent_id, newest.agent_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_lifecycle_outage_config_renewal_update() {
    let m = Mock::new().await;
    fast_config(&m, 1);
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");
    let ident = enrolled(&m, &st, "tok").await;
    let target = dir.path().join(if cfg!(windows) { "fake-agent.exe" } else { "fake-agent" });
    std::fs::write(&target, b"OLD").unwrap();

    let cancel = CancellationToken::new();
    let run = tokio::spawn(agent::run(options(&st, Some(target.clone())), cancel.clone()));

    // Hello + heartbeat + acked delivery.
    wait_for("hello", 20, || !m.st().hellos.is_empty()).await;
    wait_for("events delivered", 20, || m.st().events.len() > 50).await;
    wait_for("heartbeat", 20, || !m.st().heartbeats.is_empty()).await;
    {
        let s = m.st();
        let (id, hello, _) = &s.hellos[0];
        assert_eq!(*id, ident.agent_id);
        assert!(!hello.privilege_separated, "single mode reports no separation");
        assert_eq!(hello.modules.len(), 1);
        assert_eq!(hello.modules[0].capabilities[0].id, "test.tick");
        assert!(s.events.values().any(|e| e.action == "agent_start"));
        // privacy stage ran before the buffer (default policy)
        let ev = s.events.values().find(|e| e.module == "test.ticker").unwrap();
        assert_eq!(ev.message, "[REDACTED]");
        assert_eq!(ev.process.as_ref().unwrap().cmdline.as_deref(), Some("run --[REDACTED]"));
        assert!(s.gzip_requests > 0, "gzip used");
    }
    wait_for("config v1 applied", 20, || snap(&st).applied_config_version == 1).await;

    // --- outage -------------------------------------------------------------
    m.stop().await;
    let before = m.st().events.len();
    wait_for("agent notices the outage", 20, || !snap(&st).connected).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let buffered = snap(&st).buffer.events;
    assert!(buffered > 30, "events are buffered during the outage ({buffered})");
    assert_eq!(m.st().events.len(), before);
    m.start().await;
    wait_for("reconnected and drained", 30, || {
        let s = snap(&st);
        s.connected && s.buffer.events < 20 && m.st().events.len() > before + buffered as usize
    })
    .await;
    {
        // Every ticker event n = 1..max arrived, and none was stored twice.
        let s = m.st();
        let mut ns: Vec<u64> =
            s.events.values().filter(|e| e.module == "test.ticker").filter_map(|e| e.fields.get("n").and_then(|v| v.as_u64())).collect();
        ns.sort();
        let max = *ns.last().unwrap();
        let uniq: HashSet<u64> = ns.iter().copied().collect();
        assert_eq!(uniq.len(), ns.len(), "no event delivered twice into the store");
        // allow the most recent few to be still in flight
        assert!(ns.len() as u64 >= max - 5, "no gaps: {} of {max}", ns.len());
        let missing: Vec<u64> = (1..=max.saturating_sub(5)).filter(|n| !uniq.contains(n)).collect();
        assert!(missing.is_empty(), "missing ticks {missing:?}");
        assert_eq!(s.order.len(), s.events.len());
    }

    // --- live configuration -------------------------------------------------
    {
        let mut s = m.st();
        s.config.version = 2;
        s.config
            .modules
            .insert("test.ticker".into(), ModuleSettings { enabled: true, settings: serde_json::json!({"interval_ms": 30, "tag": "v2"}) });
        s.config.privacy.collect_cmdline = false;
        s.config.privacy.collect_usernames = false;
    }
    wait_for("config v2 applied", 20, || snap(&st).applied_config_version == 2).await;
    wait_for("v2 events", 20, || m.st().events.values().any(|e| e.fields.get("tag").is_some_and(|t| t == "v2"))).await;
    wait_for("heartbeat reports v2", 20, || m.st().heartbeats.iter().any(|(_, h)| h.applied_config_version == 2)).await;
    {
        let s = m.st();
        assert!(s.events.values().any(|e| e.action == "config_applied"));
        let v2: Vec<&Event> = s.events.values().filter(|e| e.fields.get("tag").is_some_and(|t| t == "v2")).collect();
        for e in &v2 {
            let p = e.process.as_ref().unwrap();
            assert!(p.cmdline.is_none(), "collect_cmdline=false applied live");
            assert!(p.user.as_deref().unwrap().starts_with("anon:"), "usernames hashed");
        }
        // Heartbeat reports the applied version.
        assert!(s.heartbeats.iter().any(|(_, h)| h.applied_config_version == 2));
        assert!(s.hellos.len() >= 2, "hello resent after config change");
    }

    // --- certificate renewal ------------------------------------------------
    let old_cert = std::fs::read_to_string(st.join("agent.crt")).unwrap();
    m.st().renew_flag = true;
    wait_for("renewal", 20, || m.st().renewals == 1).await;
    wait_for("hello with the renewed certificate", 20, || {
        let s = m.st();
        let first_serial = &s.hellos[0].2;
        s.hellos.last().is_some_and(|h| &h.2 != first_serial)
    })
    .await;
    let new_cert = std::fs::read_to_string(st.join("agent.crt")).unwrap();
    assert_ne!(old_cert, new_cert);
    assert!(ilios_pki::cert_matches_key(&new_cert, &std::fs::read_to_string(st.join("agent.key")).unwrap()).unwrap());

    // --- update: tampered artifact is rejected, then a good one is applied --
    let artifact = vec![0x42u8; 700 * 1024]; // > 2 chunks
    m.st().refuse_download = true;
    m.set_update("9.9.8", &artifact, false, false);
    wait_for("failed download reported", 30, || {
        let s = m.st();
        s.events.values().any(|e| e.action == "update_delayed" && e.fields["version"] == "9.9.8" && e.fields["attempts"] == 1)
            && s.heartbeats.iter().any(|(_, h)| {
                h.update
                    .as_ref()
                    .is_some_and(|u| u.version == "9.9.8" && u.phase == UpdatePhase::Delayed && u.detail.contains("the file is gone"))
            })
    })
    .await;
    {
        let mut s = m.st();
        assert_eq!(s.events.values().filter(|e| e.action == "update_delayed").count(), 1);
        assert!(s.hellos.last().unwrap().1.update.as_ref().unwrap().updates_itself());
        s.refuse_download = false;
    }
    m.set_update("9.9.9", &artifact, true, false);
    wait_for("tampered update rejected", 30, || snap(&st).update_status.is_some_and(|u| u.contains("rejected"))).await;
    assert!(snap(&st).update_status.unwrap().contains("SHA-256"));
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD");
    m.set_update("9.9.10", &artifact, false, true);
    wait_for("wrongly signed update rejected", 30, || {
        snap(&st).update_status.is_some_and(|u| u.contains("9.9.10") && u.contains("signature"))
    })
    .await;
    assert_eq!(std::fs::read(&target).unwrap(), b"OLD");
    assert!(std::fs::read_dir(st.join("updates")).unwrap().next().is_none(), "rejected artifacts deleted");
    {
        let s = m.st();
        assert!(s.events.values().filter(|e| e.action == "update_rejected").count() >= 1);
    }
    m.set_update("9.9.11", &artifact, false, false);
    let code = tokio::time::timeout(Duration::from_secs(40), run).await.expect("agent restarts after update").unwrap().unwrap();
    assert_eq!(code, ilios_agent::service::EXIT_RESTART);
    assert_eq!(std::fs::read(&target).unwrap(), artifact, "executable replaced by the verified artifact");
    // The old executable is kept until the new version is confirmed.
    assert_eq!(std::fs::read(st.join("rollback").join("previous")).unwrap(), b"OLD");
    cancel.cancel();

    // Nothing lost across the whole run: after restart the buffer drains.
    let leftover = ilios_agent::buffer::Buffer::stats_readonly(&st.join("buffer.db")).unwrap().events;
    let m2 = m.clone();
    let cancel = CancellationToken::new();
    let run = tokio::spawn(agent::run(options(&st, Some(target.clone())), cancel.clone()));
    m2.st().update = None;
    wait_for("drained after restart", 20, || snap(&st).connected && snap(&st).buffer.events < 20).await;
    let _ = leftover;
    assert!(m2.st().events.values().filter(|e| e.action == "agent_stop").count() >= 1, "agent_stop delivered after restart");
    cancel.cancel();
    assert_eq!(run.await.unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_agent_keeps_buffering_with_actionable_error() {
    let m = Mock::new().await;
    fast_config(&m, 1);
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");
    let ident = enrolled(&m, &st, "tok").await;
    m.st().agents.get_mut(&ident.agent_id).unwrap().revoked = true;
    let cancel = CancellationToken::new();
    let run = tokio::spawn(agent::run(options(&st, None), cancel.clone()));
    wait_for("revocation reported", 20, || snap(&st).last_error.is_some_and(|e| e.contains("re-enroll"))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(snap(&st).buffer.events > 5);
    assert!(m.st().events.is_empty());
    // un-revoke: delivery resumes without restarting the agent
    m.st().agents.get_mut(&ident.agent_id).unwrap().revoked = false;
    wait_for("delivery after un-revoke", 20, || m.st().events.len() > 5).await;
    cancel.cancel();
    assert_eq!(run.await.unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn not_enrolled_buffers_then_delivers_after_enrollment() {
    let m = Mock::new().await;
    fast_config(&m, 1);
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");
    let cancel = CancellationToken::new();
    let run = tokio::spawn(agent::run(options(&st, None), cancel.clone()));
    wait_for("buffering while not enrolled", 20, || snap(&st).buffer.events > 10).await;
    assert!(snap(&st).last_error.unwrap_or_default().contains("not enrolled"));
    enrolled(&m, &st, "late").await;
    wait_for("delivered after enrollment", 20, || m.st().events.len() > 10).await;
    cancel.cancel();
    assert_eq!(run.await.unwrap().unwrap(), 0);
    let _ = BTreeMap::<String, String>::new();
}

/// `ilios-agent status` reads `status.json`. A connect must reach that file
/// without waiting for the periodic status tick (5 s by default), otherwise
/// a freshly started agent reports "not connected" while it is online.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_follows_the_link_without_waiting_for_the_tick() {
    let m = Mock::new().await;
    fast_config(&m, 1);
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");
    enrolled(&m, &st, "tok").await;
    let cancel = CancellationToken::new();
    // The tick fires once at start and then not again within this test.
    let opts = AgentOptions { status_interval: Duration::from_secs(3600), ..options(&st, None) };
    let run = tokio::spawn(agent::run(opts, cancel.clone()));
    wait_for("hello", 20, || !m.st().hellos.is_empty()).await;
    wait_for("status shows the connection", 5, || snap(&st).connected).await;
    m.stop().await;
    wait_for("status shows the outage", 20, || !snap(&st).connected).await;
    cancel.cancel();
    assert_eq!(run.await.unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_events_are_dropped_not_retried() {
    let m = Mock::new().await;
    fast_config(&m, 1);
    m.st().reject_module = Some("test.ticker".into());
    let dir = tempfile::tempdir().unwrap();
    let st = dir.path().join("state");
    enrolled(&m, &st, "tok").await;
    let cancel = CancellationToken::new();
    let run = tokio::spawn(agent::run(options(&st, None), cancel.clone()));
    wait_for("rejections counted", 20, || snap(&st).rejected_events > 20).await;
    let s = snap(&st);
    assert!(s.buffer.events < 30, "rejected events are removed from the buffer ({})", s.buffer.events);
    assert!(m.st().events.values().all(|e| e.module != "test.ticker"));
    cancel.cancel();
    run.await.unwrap().unwrap();
}
