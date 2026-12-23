//! AgentLink session: mutual TLS, Hello, heartbeat, batched at-least-once
//! delivery, live configuration, certificate renewal, update trigger,
//! reconnect with exponential backoff + jitter.
//!
//! The loop never gives up and never panics on server problems: while the
//! server is unreachable events simply stay in the durable buffer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use chrono::Utc;
use ilios_core::{AgentRuntimeConfig, Severity, UpdatePhase, UpdateState};
use ilios_proto::AgentLinkClient;
use ilios_proto::v1::{
    EventBatch, EventEnvelope, GetConfigRequest, HeartbeatRequest, HelloRequest, RenewCertificateRequest, SignedOrder, UpdateCheckResponse,
};
use tokio_util::sync::CancellationToken;
use tonic::codec::CompressionEncoding;
use tonic::transport::Channel;
use uuid::Uuid;

use super::conn::{self, ChannelOptions, explain_status};
use crate::agent::Shared;
use crate::identity::Identity;
use crate::rollback::Contact;
use crate::runtime::{agent_event, backoff_delay};
use crate::update::{Backoff, RetryLog};

/// Clock difference that triggers a warning.
pub const CLOCK_SKEW_WARN_MS: i64 = 30_000;

/// How long the server has for its answer while an isolation waits for it.
const ISOLATED_ANSWER: Duration = Duration::from_secs(15);

/// Transport tunables (shortened in tests).
#[derive(Debug, Clone)]
pub struct LinkTuning {
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub channel: ChannelOptions,
    /// How often to look for an identity while not enrolled.
    pub identity_poll: Duration,
}

impl Default for LinkTuning {
    fn default() -> Self {
        LinkTuning {
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            channel: ChannelOptions::default(),
            identity_poll: Duration::from_secs(10),
        }
    }
}

type Client = AgentLinkClient<Channel>;

enum SessionEnd {
    Cancelled,
    /// Identity renewed: reconnect immediately with the new certificate.
    Renewed,
}

/// Transport task.
pub async fn run(shared: Arc<Shared>, tuning: LinkTuning, cancel: CancellationToken) {
    let mut attempt = 0u32;
    let mut warned_not_enrolled = false;
    let update_running = Arc::new(AtomicBool::new(false));
    let mut gzip = shared.cfg.compression;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        if !Identity::exists(&shared.state_dir) {
            if !warned_not_enrolled {
                tracing::warn!(
                    state_dir = %shared.state_dir.display(),
                    "agent is not enrolled; events are buffered locally until `ilios-agent enroll` is run"
                );
                shared.update_link(|l| l.last_error = Some("not enrolled — run `ilios-agent enroll`".into()));
                warned_not_enrolled = true;
            }
            tokio::select! {
                _ = tokio::time::sleep(tuning.identity_poll) => continue,
                _ = cancel.cancelled() => return,
            }
        }
        let err = match connect(&shared, &tuning).await {
            Ok((client, ident)) => {
                let client = if gzip {
                    client.send_compressed(CompressionEncoding::Gzip).accept_compressed(CompressionEncoding::Gzip)
                } else {
                    client.accept_compressed(CompressionEncoding::Gzip)
                };
                match session(&shared, client, ident, &cancel, &update_running).await {
                    Ok(SessionEnd::Cancelled) => {
                        shared.update_link(|l| l.connected = false);
                        return;
                    }
                    Ok(SessionEnd::Renewed) => {
                        shared.update_link(|l| l.connected = false);
                        attempt = 0;
                        continue;
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        if gzip && msg.contains("gzip") && msg.contains("Unimplemented") {
                            tracing::warn!("server does not accept gzip requests; continuing without compression");
                            gzip = false;
                        }
                        // A session that worked resets the backoff.
                        if shared.link_state().last_contact.is_some_and(|t| (Utc::now() - t).num_seconds() < 120) {
                            attempt = 0;
                        }
                        msg
                    }
                }
            }
            Err(e) => format!("{e:#}"),
        };
        shared.update_link(|l| {
            l.connected = false;
            l.last_error = Some(err.clone());
        });
        if shared.contact.get() != Contact::Answered {
            let there = match shared.link_state().server_url.map(|u| conn::parse_url(&u)) {
                Some(Ok(t)) => conn::reachable(&t).await,
                _ => false,
            };
            shared.contact.set(if there { Contact::Unanswered } else { Contact::Unreachable });
        }
        let delay = backoff_delay(tuning.backoff_base, tuning.backoff_max, attempt);
        attempt = attempt.saturating_add(1);
        tracing::warn!(error = %err, retry_in_s = delay.as_secs_f32(), "server connection failed; events stay buffered");
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = cancel.cancelled() => return,
        }
    }
}

async fn connect(shared: &Shared, tuning: &LinkTuning) -> Result<(Client, Identity)> {
    let (ident, m) = Identity::load_material(&shared.state_dir)?;
    let url = shared.cfg.server_url.clone().unwrap_or_else(|| ident.server_url.clone());
    shared.update_link(|l| l.server_url = Some(url.clone()));
    let tls = ilios_pki::tls::client_config_mtls(&m.ca_pem, &m.cert_pem, &m.key_pem).map_err(|e| anyhow!("identity unusable: {e}"))?;
    let ch = conn::connect(&url, tls, &tuning.channel).await?;
    let client = AgentLinkClient::new(ch)
        .max_decoding_message_size(ilios_proto::MAX_MESSAGE_BYTES)
        .max_encoding_message_size(ilios_proto::MAX_MESSAGE_BYTES);
    Ok((client, ident))
}

fn status_err(call: &str, s: tonic::Status) -> anyhow::Error {
    let extra = match s.code() {
        tonic::Code::Unauthenticated | tonic::Code::PermissionDenied => {
            " — this agent's identity is not accepted (revoked, unknown or disabled); re-enroll with `ilios-agent enroll --force`"
        }
        _ => "",
    };
    anyhow!("{call}: {}{extra}", explain_status(&s))
}

fn note_clock(shared: &Shared, server_ms: i64) {
    if server_ms <= 0 {
        return;
    }
    let skew = Utc::now().timestamp_millis() - server_ms;
    shared.update_link(|l| {
        l.clock_skew_ms = Some(skew);
        l.last_contact = Some(Utc::now());
    });
    if skew.abs() > CLOCK_SKEW_WARN_MS {
        let msg = format!("clock skew of {:.1}s between this host and the server — fix time synchronisation (NTP)", skew as f64 / 1000.0);
        tracing::warn!("{msg}");
        shared.update_link(|l| l.last_error = Some(msg));
    }
}

async fn send_hello(shared: &Shared, client: &mut Client) -> Result<i64> {
    let isolation = unconfirmed_isolation(shared);
    let hello = shared.hello().await;
    let resp =
        client.hello(HelloRequest { hello_json: serde_json::to_vec(&hello)? }).await.map_err(|s| status_err("Hello", s))?.into_inner();
    shared.contact.set(Contact::Answered);
    isolation_answered(shared, isolation);
    note_clock(shared, resp.server_time_unix_ms);
    if resp.contract_version != 0 && resp.contract_version != ilios_core::CONTRACT_VERSION {
        tracing::warn!(server = resp.contract_version, agent = ilios_core::CONTRACT_VERSION, "contract version mismatch");
    }
    tracing::info!(server_version = %resp.server_version, config_version = resp.config_version, "hello acknowledged");
    Ok(resp.config_version)
}

async fn fetch_config(shared: &Shared, client: &mut Client) -> Result<()> {
    let resp = client
        .get_config(GetConfigRequest { current_version: shared.applied_version() })
        .await
        .map_err(|s| status_err("GetConfig", s))?
        .into_inner();
    let mut cfg: AgentRuntimeConfig =
        serde_json::from_slice(&resp.config_json).map_err(|e| anyhow!("server sent an invalid configuration: {e}"))?;
    cfg.version = resp.version;
    shared.apply_config(cfg, true).await?;
    Ok(())
}

async fn session(
    shared: &Arc<Shared>,
    mut client: Client,
    mut ident: Identity,
    cancel: &CancellationToken,
    update_running: &Arc<AtomicBool>,
) -> Result<SessionEnd> {
    let server_config = send_hello(shared, &mut client).await?;
    shared.update_link(|l| {
        l.connected = true;
        l.last_error = None;
    });
    tracing::info!(agent_id = %ident.agent_id, "connected to server");
    if server_config != shared.applied_version() {
        fetch_config(shared, &mut client).await?;
        send_hello(shared, &mut client).await?;
    }
    let mut seq: u64 = 0;
    let mut hb_secs = shared.runtime_config().heartbeat_interval_secs.max(1);
    let mut heartbeat = tokio::time::interval(Duration::from_secs(hb_secs as u64));
    heartbeat.tick().await; // first tick is immediate; Hello just happened
    let mut send_at: Option<tokio::time::Instant> = Some(tokio::time::Instant::now());
    let mut helper_seen = shared.privilege_separated();
    let mut response_seen = shared.response_settings();
    let mut renew_backoff_until: Option<tokio::time::Instant> = None;
    loop {
        let sleep_until = send_at.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(3600));
        tokio::select! {
            _ = cancel.cancelled() => return Ok(SessionEnd::Cancelled),
            _ = heartbeat.tick() => {
                let isolation = unconfirmed_isolation(shared);
                let health = shared.health().await;
                let req = HeartbeatRequest { health_json: serde_json::to_vec(&health)?, agent_time_unix_ms: Utc::now().timestamp_millis() };
                let call = client.heartbeat(req);
                let resp = if isolation.is_some() {
                    // A connection that the isolation has cut must be noticed while there is time for a new one.
                    tokio::time::timeout(ISOLATED_ANSWER, call).await.map_err(|_| anyhow!("Heartbeat: no answer after isolating"))?
                } else {
                    call.await
                };
                let resp = resp.map_err(|s| status_err("Heartbeat", s))?.into_inner();
                isolation_answered(shared, isolation);
                pass_on_orders(shared, resp.orders);
                note_clock(shared, resp.server_time_unix_ms);
                let mut need_hello = resp.resend_hello;
                if resp.config_version != shared.applied_version() {
                    fetch_config(shared, &mut client).await?;
                    need_hello = true;
                    let new_hb = shared.runtime_config().heartbeat_interval_secs.max(1);
                    if new_hb != hb_secs {
                        hb_secs = new_hb;
                        heartbeat = tokio::time::interval(Duration::from_secs(hb_secs as u64));
                        heartbeat.tick().await;
                    }
                }
                let response = shared.response_settings();
                if response != response_seen {
                    response_seen = response;
                    need_hello = true;
                }
                let sep = shared.privilege_separated();
                if sep != helper_seen {
                    helper_seen = sep;
                    need_hello = true;
                }
                if need_hello {
                    send_hello(shared, &mut client).await?;
                }
                let due = resp.renew_certificate || ident.renewal_due(Utc::now());
                let backoff_ok = renew_backoff_until.is_none_or(|t| tokio::time::Instant::now() >= t);
                if due && (resp.renew_certificate || backoff_ok) {
                    match renew(shared, &mut client, &ident).await {
                        Ok(new_ident) => {
                            ident = new_ident;
                            tracing::info!(not_after = %ident.cert_not_after, "certificate renewed; reconnecting with the new identity");
                            return Ok(SessionEnd::Renewed);
                        }
                        Err(e) => {
                            tracing::error!(error = %format!("{e:#}"), "certificate renewal failed; will retry");
                            shared.update_link(|l| l.last_error = Some(format!("certificate renewal failed: {e:#}")));
                            renew_backoff_until = Some(tokio::time::Instant::now() + Duration::from_secs(3600));
                        }
                    }
                }
                if resp.update_available && shared.cfg.update.enabled && !update_running.swap(true, Ordering::SeqCst) {
                    let s = shared.clone();
                    let c = client.clone();
                    let flag = update_running.clone();
                    let key = ident.update_public_key.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_update(&s, c, &key).await {
                            let msg = format!("update failed: {e:#}");
                            tracing::error!("{msg}");
                            s.update_link(|l| l.update_status = Some(msg));
                        }
                        flag.store(false, Ordering::SeqCst);
                    });
                }
            }
            // An isolation waits for an answer, a result for its report.
            _ = shared.response_changed.notified() => heartbeat.reset_immediately(),
            _ = shared.buffered.notified() => {
                if send_at.is_none() {
                    let cfg = shared.runtime_config();
                    let (count, _, _) = shared.buffer.counters();
                    let delay = if count >= cfg.batch_max_events as u64 { Duration::ZERO } else { Duration::from_millis(cfg.batch_max_delay_ms as u64) };
                    send_at = Some(tokio::time::Instant::now() + delay);
                } else if shared.buffer.counters().0 >= shared.runtime_config().batch_max_events as u64 {
                    send_at = Some(tokio::time::Instant::now());
                }
            }
            _ = tokio::time::sleep_until(sleep_until), if send_at.is_some() => {
                let more = send_batch(shared, &mut client, &mut seq).await?;
                // Backlog: keep draining immediately; otherwise wait for new events.
                send_at = if more { Some(tokio::time::Instant::now()) } else { None };
            }
        }
    }
}

/// Orders of the server for host actions: only passed on (see [`crate::response`]).
fn pass_on_orders(shared: &Shared, orders: Vec<SignedOrder>) {
    for o in orders {
        match (&shared.helper, String::from_utf8(o.document)) {
            (Some(h), Ok(document)) => h.order(document, o.signature),
            _ => tracing::warn!("an order of the server cannot be passed on: there is no privileged helper"),
        }
    }
}

fn unconfirmed_isolation(shared: &Shared) -> Option<Uuid> {
    shared.helper.as_ref()?.unconfirmed_isolation()
}

/// `isolation`: the one that was in force before the request was sent.
fn isolation_answered(shared: &Shared, isolation: Option<Uuid>) {
    if let (Some(h), Some(id)) = (&shared.helper, isolation) {
        h.answered(id);
    }
}

/// Send one batch. Returns whether more events are waiting.
async fn send_batch(shared: &Shared, client: &mut Client, seq: &mut u64) -> Result<bool> {
    let cfg = shared.runtime_config();
    let max_bytes = ilios_proto::MAX_MESSAGE_BYTES - 256 * 1024;
    let batch = shared.buffer.peek(cfg.batch_max_events as usize, max_bytes).await?;
    if batch.is_empty() {
        return Ok(false);
    }
    *seq += 1;
    let n = batch.len();
    let ids: Vec<Uuid> = batch.iter().map(|b| b.id).collect();
    let envelopes = batch.into_iter().map(|b| EventEnvelope { id: b.id.to_string(), event_json: b.json }).collect();
    let ack = client.send_events(EventBatch { seq: *seq, events: envelopes }).await.map_err(|s| status_err("SendEvents", s))?.into_inner();
    let rejected: Vec<Uuid> = ack.rejected.iter().filter_map(|r| Uuid::parse_str(&r.id).ok()).collect();
    for r in &ack.rejected {
        tracing::warn!(id = %r.id, reason = %r.reason, "event rejected by the server (dropped)");
    }
    let covered = ack.accepted as usize + ack.duplicates as usize + ack.rejected.len();
    if covered >= n {
        shared.buffer.remove(ids).await?;
    } else {
        // The ack does not cover the whole batch: only the explicitly
        // rejected ids are known; keep the rest and resend (the server
        // deduplicates by event id).
        tracing::warn!(batch = n, covered, "partial acknowledgement; unacknowledged events will be resent");
        shared.buffer.remove(rejected.clone()).await?;
    }
    shared.update_link(|l| {
        l.sent_events += (ack.accepted + ack.duplicates) as u64;
        l.rejected_events += ack.rejected.len() as u64;
        l.batches += 1;
        l.last_contact = Some(Utc::now());
    });
    tracing::debug!(
        seq = *seq,
        events = n,
        accepted = ack.accepted,
        duplicates = ack.duplicates,
        rejected = ack.rejected.len(),
        "batch acknowledged"
    );
    if covered < n {
        bail!("server acknowledged only {covered} of {n} events");
    }
    Ok(shared.buffer.counters().0 > 0)
}

async fn renew(shared: &Shared, client: &mut Client, ident: &Identity) -> Result<Identity> {
    let (key_pem, csr_pem) =
        ilios_pki::generate_key_and_csr(&ident.agent_id.to_string()).map_err(|e| anyhow!("cannot generate key: {e}"))?;
    let resp =
        client.renew_certificate(RenewCertificateRequest { csr_pem }).await.map_err(|s| status_err("RenewCertificate", s))?.into_inner();
    let ca_pem = std::fs::read_to_string(shared.state_dir.join(crate::identity::CA_FILE))?;
    // The server must still chain to the pinned CA.
    if !resp.ca_chain_pem.is_empty() {
        let certs = ilios_pki::tls::certs_from_pem(&resp.ca_chain_pem).map_err(|e| anyhow!("{e}"))?;
        if !certs.iter().any(|c| ilios_pki::fingerprint_der(c.as_ref()) == ident.ca_fingerprint) {
            bail!("renewal response is not chained to the pinned CA; refused");
        }
    }
    let (nb, na) = crate::enroll::check_issued(&resp.certificate_pem, &key_pem, ident.agent_id, &ca_pem)?;
    let new_ident = Identity::store_renewed(&shared.state_dir, ident.agent_id, &key_pem, &resp.certificate_pem, nb, na)?;
    shared.emit(
        agent_event("certificate_renewed", Severity::Info, format!("agent certificate renewed, valid until {na}"))
            .field("not_after", na.to_rfc3339()),
    );
    Ok(new_ident)
}

/// CheckUpdate → download → verify → apply (see [`crate::update`]).
async fn run_update(shared: &Arc<Shared>, mut client: Client, update_key: &str) -> Result<()> {
    let policy = shared.cfg.update.clone();
    let info =
        client.check_update(crate::update::check_request(&policy.package)).await.map_err(|s| status_err("CheckUpdate", s))?.into_inner();
    if !info.available {
        shared.update_link(|l| {
            l.update_status = None;
            l.update = None;
        });
        return Ok(());
    }
    let set = |phase: UpdatePhase, msg: String| {
        shared.update_link(|l| {
            l.update = Some(UpdateState { version: info.version.clone(), phase, detail: msg.clone() });
            l.update_status = Some(msg);
        });
    };
    let key = crate::rollback::update_key(&info.version, &info.sha256);
    let undone_by_helper = shared.helper.as_ref().is_some_and(|h| h.state().refused_updates.contains(&key));
    if undone_by_helper || shared.rollback.refused().contains(&key) {
        let msg = format!("update {} was undone on this computer and is not installed again automatically", info.version);
        set(UpdatePhase::Refused, msg);
        return Ok(());
    }
    let mut retry = RetryLog::load(&shared.state_dir);
    if let Some(next) = retry.wait_until(&key, Utc::now()) {
        // After a restart the reason is only in the log and in the event.
        if shared.link_state().update.is_none_or(|u| u.version != info.version) {
            let msg = format!("update {}: the last attempt did not succeed; next one after {}", info.version, minute(next));
            set(UpdatePhase::Delayed, msg);
        }
        return Ok(());
    }
    if policy.package != "binary" && !policy.allow_package_updates {
        let msg = format!(
            "update {} available — manual installation required ({} package; set update.allow_package_updates = true to install automatically)",
            info.version, policy.package
        );
        tracing::warn!("{msg}");
        set(UpdatePhase::Manual, msg);
        return Ok(());
    }
    set(UpdatePhase::Downloading, format!("downloading update {}", info.version));
    let dir = shared.state_dir.join("updates");
    let mut failed = |b: Backoff| {
        let next = retry.failed(&key, b, Utc::now(), &shared.state_dir);
        (minute(next), retry.failures(&key))
    };
    // An update that cannot be downloaded or started: the server learns why.
    let delayed = |step: &str, e: &anyhow::Error, (next, attempts): (String, u32)| {
        let msg = format!("update failed: update {} ({step}): {e:#}; next attempt after {next}", info.version);
        tracing::error!("{msg}");
        if report_delay(attempts) {
            shared.emit(
                agent_event("update_delayed", Severity::Medium, msg.clone())
                    .field("version", info.version.clone())
                    .field("package", policy.package.clone())
                    .field("step", step)
                    .field("attempts", attempts)
                    .field("error", format!("{e:#}")),
            );
        }
        set(UpdatePhase::Delayed, msg);
    };
    let path = match crate::update::download(&mut client, &info, &dir).await {
        Ok(p) => p,
        Err(e) => {
            delayed("download", &e, failed(Backoff::DOWNLOAD));
            return Ok(());
        }
    };
    if let Err(e) =
        crate::update::verify_artifact(&path, &info.version, &policy.package, &info.sha256, &info.signature_v2, update_key).await
    {
        let _ = std::fs::remove_file(&path);
        failed(Backoff::REJECTED);
        let msg = format!("update {} rejected and deleted: {e:#}", info.version);
        tracing::error!("{msg}");
        shared.emit(
            agent_event("update_rejected", Severity::High, msg.clone())
                .field("version", info.version.clone())
                .field("artifact_id", info.artifact_id.clone()),
        );
        set(UpdatePhase::Refused, msg);
        return Ok(());
    }
    tracing::info!(version = %info.version, "update verified (SHA-256 + Ed25519)");
    set(UpdatePhase::Installing, format!("installing update {}", info.version));
    let applied = apply_update(shared, &path, &info, &policy.package, &key).await;
    let _ = std::fs::remove_file(&path);
    match applied {
        Err(e) => delayed("start", &e, failed(Backoff::APPLY)),
        Ok(()) if policy.package == "binary" => {
            let msg = format!("update {} applied; restarting", info.version);
            tracing::info!("{msg}");
            set(UpdatePhase::Installing, msg);
            shared.restart.cancel();
        }
        Ok(()) => {
            // The installer restarts the agent. If it fails, this one goes on running and tries again later.
            let (next, _) = failed(Backoff::INSTALLING);
            let msg =
                format!("update {}: {} installer started (next attempt after {next} if it does not succeed)", info.version, policy.package);
            set(UpdatePhase::Installing, msg);
        }
    }
    Ok(())
}

/// The delays grow, so the first attempts say it all; later ones only recall it.
fn report_delay(attempts: u32) -> bool {
    matches!(attempts, 1 | 3 | 5) || attempts.is_multiple_of(24)
}

fn minute(t: chrono::DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Replace the executable, or have the helper do it or start the package installer.
async fn apply_update(shared: &Arc<Shared>, path: &std::path::Path, info: &UpdateCheckResponse, package: &str, key: &str) -> Result<()> {
    let target = shared.update_target.clone();
    if package == "binary" && crate::update::can_write(&target) {
        let (s, path, version, sha256) = (shared.clone(), path.to_path_buf(), info.version.clone(), info.sha256.clone());
        return tokio::task::spawn_blocking(move || {
            crate::update::apply_binary(&path, &target, &version, &sha256, &s.rollback, &s.binary_check)
        })
        .await?;
    }
    let Some(h) = shared.helper.as_ref().filter(|h| h.connected()) else {
        if package == "binary" {
            bail!("cannot replace {} (no write access and no privileged helper)", target.display());
        }
        bail!("{package} updates are installed through the privileged helper, which is not connected");
    };
    let done = h
        .install_package(path.display().to_string(), info.version.clone(), package.into(), info.sha256.clone(), info.signature_v2.clone())
        .await?;
    tracing::info!(update = %key, "{done}");
    Ok(())
}
