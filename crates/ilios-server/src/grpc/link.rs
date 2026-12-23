//! `AgentLink` (mutual TLS). The agent identity comes **only** from the
//! verified peer certificate: serial must be known, not revoked, belong to
//! the agent named in the certificate, and the agent must be `active`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use ilios_core::{AgentHealth, AgentHello, OsFamily};
use ilios_proto::v1::*;
use serde_json::json;
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::PeerInfo;
use super::enroll::internal;
use crate::agents::registry::AgentIdentity;
use crate::audit::{self, ActorType, AuditEntry};
use crate::bus::DomainEvent;
use crate::state::AppState;

pub struct AgentLinkService {
    pub state: AppState,
}

/// Resolve and check the caller's identity from the verified client certificate.
pub async fn identify<T>(state: &AppState, req: &Request<T>) -> Result<(AgentIdentity, PeerInfo), Status> {
    let peer = req.extensions().get::<PeerInfo>().cloned().ok_or_else(|| Status::unauthenticated("no TLS connection information"))?;
    let der = peer.client_cert.clone().ok_or_else(|| Status::unauthenticated("a client certificate is required"))?;
    let info = ilios_pki::cert_info_from_der(&der).map_err(|_| Status::unauthenticated("unreadable client certificate"))?;
    let cert_agent = info.agent_id.ok_or_else(|| Status::unauthenticated("client certificate carries no agent id"))?;
    if let Some(id) = state.agents.cached_identity(&info.serial_hex)
        && id.agent_id == cert_agent
    {
        return Ok((id, peer));
    }
    let row = sqlx::query(
        "SELECT c.agent_id, c.fingerprint, c.revoked_at, c.not_before, c.not_after,
                a.status, a.system_id, a.os_family, a.hostname, a.name
         FROM agent_certificates c JOIN agents a ON a.id = c.agent_id WHERE c.serial = $1",
    )
    .bind(&info.serial_hex)
    .fetch_optional(&state.db_work)
    .await
    .map_err(internal)?
    .ok_or_else(|| Status::unauthenticated("unknown client certificate"))?;
    let agent_id: Uuid = row.try_get("agent_id").map_err(internal)?;
    let fingerprint: String = row.try_get("fingerprint").map_err(internal)?;
    if agent_id != cert_agent || !crate::crypto::constant_time_eq(fingerprint.as_bytes(), info.fingerprint.as_bytes()) {
        return Err(Status::permission_denied("client certificate does not match the registered identity"));
    }
    if row.try_get::<Option<DateTime<Utc>>, _>("revoked_at").map_err(internal)?.is_some() {
        return Err(Status::permission_denied("client certificate has been revoked"));
    }
    let status: String = row.try_get("status").map_err(internal)?;
    if status != "active" {
        return Err(Status::permission_denied(format!("agent is {status}")));
    }
    let os: String = row.try_get("os_family").map_err(internal)?;
    let id = AgentIdentity {
        agent_id,
        system_id: row.try_get("system_id").map_err(internal)?,
        os: os.parse().unwrap_or(OsFamily::Linux),
        hostname: row.try_get("hostname").map_err(internal)?,
        name: row.try_get("name").map_err(internal)?,
        serial: info.serial_hex.clone(),
        cert_not_before: row.try_get("not_before").map_err(internal)?,
        cert_not_after: row.try_get("not_after").map_err(internal)?,
    };
    state.agents.cache_identity(id.clone());
    Ok((id, peer))
}

/// True when less than a third of the certificate lifetime remains.
pub fn should_renew(not_before: DateTime<Utc>, not_after: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let total = (not_after - not_before).num_seconds().max(1);
    let left = (not_after - now).num_seconds();
    left * 3 < total
}

/// Largest `host` object of a hello, as at enrollment.
const MAX_HOST_INFO_BYTES: usize = 256 * 1024;
/// Largest module list of a hello and largest health report.
const MAX_REPORT_BYTES: usize = 512 * 1024;
/// Certificates one agent may get in an hour. An agent renews once in months;
/// a few more are repeated attempts after a lost answer.
const MAX_RENEWALS_PER_HOUR: i64 = 6;

/// An agent never gets a batch size this server refuses: it would send the
/// same batch for ever.
pub fn clamp_config(state: &AppState, c: &mut ilios_core::AgentRuntimeConfig) {
    let max = u32::try_from(state.settings.get_i64("ingest.max_batch_events").max(1)).unwrap_or(u32::MAX);
    c.batch_max_events = c.batch_max_events.min(max);
}

/// Serialize a part of an agent's report for storage, refusing oversized ones.
fn bounded_json(what: &str, v: &impl serde::Serialize, max: usize) -> Result<serde_json::Value, Status> {
    let v = serde_json::to_value(v).map_err(internal)?;
    if v.to_string().len() > max {
        return Err(Status::invalid_argument(format!("{what} is larger than {max} bytes")));
    }
    Ok(v)
}

fn clip(s: &str, max: usize) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Newest update that is offered to the agent (see [`crate::rollouts`]) and
/// strictly newer than `current`. A package is not offered to an agent that
/// cannot install it ([`crate::agents::can_install`]).
async fn find_update(
    state: &AppState,
    agent: Uuid,
    os: OsFamily,
    arch: &str,
    package: Option<&str>,
    current: &str,
) -> Result<Option<sqlx::postgres::PgRow>, sqlx::Error> {
    let rows = sqlx::query(sqlf!(
        "SELECT u.id, u.version, u.file_name, u.size_bytes, u.sha256, u.signature, u.release_notes, u.package
         FROM agent_updates u LEFT JOIN agent_rollouts r ON r.update_id = u.id
         WHERE u.enabled AND u.os = $2 AND u.arch = $3 AND ($4::text IS NULL OR u.package = $4) AND {}",
        crate::rollouts::OFFERED
    ))
    .bind(agent)
    .bind(os.as_str())
    .bind(arch)
    .bind(package)
    .fetch_all(&state.db_work)
    .await?;
    let mut best: Option<(String, sqlx::postgres::PgRow)> = None;
    for r in rows {
        let v: String = r.try_get("version")?;
        if !crate::agents::can_install(current, r.try_get("package")?) {
            continue;
        }
        if crate::agents::compare_versions(&v, current) != std::cmp::Ordering::Greater {
            continue;
        }
        if best.as_ref().is_none_or(|(bv, _)| crate::agents::compare_versions(&v, bv) == std::cmp::Ordering::Greater) {
            best = Some((v, r));
        }
    }
    Ok(best.map(|(_, r)| r))
}

#[tonic::async_trait]
impl ilios_proto::AgentLink for AgentLinkService {
    async fn hello(&self, request: Request<HelloRequest>) -> Result<Response<HelloResponse>, Status> {
        let st = &self.state;
        let (agent, peer) = identify(st, &request).await?;
        let hello: AgentHello =
            serde_json::from_slice(&request.get_ref().hello_json).map_err(|e| Status::invalid_argument(format!("hello_json: {e}")))?;
        if hello.modules.len() > 512 {
            return Err(Status::invalid_argument("too many modules"));
        }
        let modules: Vec<_> = hello
            .modules
            .iter()
            .filter(|m| match m.manifest.validate() {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(agent_id = %agent.agent_id, "ignoring invalid module manifest: {e}");
                    false
                }
            })
            .collect();
        let h = &hello.host;
        let host_info = bounded_json("host", h, MAX_HOST_INFO_BYTES)?;
        let modules = bounded_json("modules", &modules, MAX_REPORT_BYTES)?;
        let row = sqlx::query(
            "UPDATE agents SET hostname = $2, os_name = $3, os_version = $4, kernel = $5, arch = $6, machine_id = $7,
                    ip_addresses = $8, agent_version = $9, privilege_level = $10, privilege_separated = $11,
                    host_info = $12, modules = $13, remote_addr = $14, last_hello_at = now(), last_seen_at = now(), updated_at = now(),
                    update_package = coalesce($15, update_package), update_enabled = $16, update_packages_allowed = $17,
                    response_settings = $18
             WHERE id = $1 RETURNING config_version",
        )
        .bind(agent.agent_id)
        .bind(clip(&h.hostname, 253))
        .bind(clip(&h.os_name, 256))
        .bind(clip(&h.os_version, 128))
        .bind(clip(&h.kernel, 256))
        .bind(clip(&h.arch, 32))
        .bind(h.machine_id.as_deref().map(|m| clip(m, 128)))
        .bind(h.ip_addresses.iter().take(64).map(|s| clip(s, 64)).collect::<Vec<_>>())
        .bind(clip(&hello.agent_version, 64))
        .bind(serde_json::to_value(hello.privilege).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default())
        .bind(hello.privilege_separated)
        .bind(host_info)
        .bind(modules)
        .bind(peer.remote.to_string())
        .bind(hello.update.as_ref().map(|u| clip(&u.package, 16)))
        .bind(hello.update.as_ref().map(|u| u.enabled))
        .bind(hello.update.as_ref().map(|u| u.allow_package_updates))
        .bind(hello.response.as_ref().map(|r| bounded_json("response", r, MAX_HOST_INFO_BYTES)).transpose()?)
        .fetch_one(&st.db_work)
        .await
        .map_err(internal)?;
        let version: i64 = row.try_get("config_version").map_err(internal)?;
        if h.hostname.trim() != agent.hostname {
            st.agents.invalidate_agent(agent.agent_id);
        }
        st.agents.mark_hello(agent.agent_id);
        if st.agents.mark_online(agent.agent_id) {
            st.bus.publish(DomainEvent::AgentOnline { agent_id: agent.agent_id });
        }
        st.bus.publish(DomainEvent::AgentUpdated { agent_id: agent.agent_id });
        Ok(Response::new(HelloResponse {
            server_time_unix_ms: Utc::now().timestamp_millis(),
            config_version: version,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            contract_version: ilios_core::CONTRACT_VERSION,
        }))
    }

    async fn heartbeat(&self, request: Request<HeartbeatRequest>) -> Result<Response<HeartbeatResponse>, Status> {
        let st = &self.state;
        let (agent, peer) = identify(st, &request).await?;
        let health: AgentHealth =
            serde_json::from_slice(&request.get_ref().health_json).map_err(|e| Status::invalid_argument(format!("health_json: {e}")))?;
        let health_json = bounded_json("health", &health, MAX_REPORT_BYTES)?;
        let row = sqlx::query(
            "UPDATE agents SET health = $2, applied_config_version = $3, last_seen_at = now(), remote_addr = $4
             WHERE id = $1 RETURNING config_version, agent_version, arch",
        )
        .bind(agent.agent_id)
        .bind(health_json)
        .bind(health.applied_config_version)
        .bind(peer.remote.to_string())
        .fetch_one(&st.db_work)
        .await
        .map_err(internal)?;
        let version: i64 = row.try_get("config_version").map_err(internal)?;
        let agent_version: String = row.try_get("agent_version").map_err(internal)?;
        let arch: String = row.try_get("arch").map_err(internal)?;
        if st.agents.mark_online(agent.agent_id) {
            st.bus.publish(DomainEvent::AgentOnline { agent_id: agent.agent_id });
        }
        crate::host_actions::note_health(st, agent.agent_id, &health).await.map_err(internal)?;
        let orders = crate::host_actions::due(st, agent.agent_id).await.map_err(internal)?;
        let update_available = !agent_version.is_empty()
            && find_update(st, agent.agent_id, agent.os, &arch, None, &agent_version).await.map_err(internal)?.is_some();
        Ok(Response::new(HeartbeatResponse {
            server_time_unix_ms: Utc::now().timestamp_millis(),
            config_version: version,
            renew_certificate: should_renew(agent.cert_not_before, agent.cert_not_after, Utc::now()),
            update_available,
            resend_hello: !st.agents.hello_seen(agent.agent_id),
            orders,
        }))
    }

    async fn send_events(&self, request: Request<EventBatch>) -> Result<Response<BatchAck>, Status> {
        let st = &self.state;
        let (agent, _) = identify(st, &request).await?;
        let batch = request.into_inner();
        let max = st.settings.get_i64("ingest.max_batch_events").max(1) as usize;
        if batch.events.len() > max {
            return Err(Status::invalid_argument(format!("batch has {} events; the maximum is {max}", batch.events.len())));
        }
        let envelopes = batch.events.into_iter().map(|e| (e.id, e.event_json)).collect();
        let out = crate::ingest::ingest(st, &agent, envelopes).await.map_err(|e| {
            let id = Uuid::new_v4();
            tracing::error!(error_id = %id, agent_id = %agent.agent_id, "ingest failed: {e}");
            Status::unavailable(format!("events could not be stored, retry later ({id})"))
        })?;
        Ok(Response::new(BatchAck {
            seq: batch.seq,
            accepted: out.accepted,
            duplicates: out.duplicates,
            rejected: out.rejected.into_iter().map(|(id, reason)| RejectedEvent { id, reason }).collect(),
        }))
    }

    async fn get_config(&self, request: Request<GetConfigRequest>) -> Result<Response<ConfigResponse>, Status> {
        let st = &self.state;
        let (agent, _) = identify(st, &request).await?;
        let mut conn = st.db_work.acquire().await.map_err(internal)?;
        let mut eff = crate::agents::config::effective(&mut conn, agent.agent_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("agent not found"))?;
        clamp_config(st, &mut eff.config);
        st.agents.set_heartbeat_interval(agent.agent_id, eff.config.heartbeat_interval_secs);
        Ok(Response::new(ConfigResponse { version: eff.config.version, config_json: serde_json::to_vec(&eff.config).map_err(internal)? }))
    }

    async fn renew_certificate(&self, request: Request<RenewCertificateRequest>) -> Result<Response<RenewCertificateResponse>, Status> {
        let st = &self.state;
        let (agent, peer) = identify(st, &request).await?;
        let csr = &request.get_ref().csr_pem;
        if csr.is_empty() || csr.len() > 16 * 1024 {
            return Err(Status::invalid_argument("csr_pem missing or too large"));
        }
        let recent: i64 =
            sqlx::query_scalar("SELECT count(*) FROM agent_certificates WHERE agent_id = $1 AND issued_at > now() - interval '1 hour'")
                .bind(agent.agent_id)
                .fetch_one(&st.db_work)
                .await
                .map_err(internal)?;
        if recent >= MAX_RENEWALS_PER_HOUR {
            return Err(Status::resource_exhausted("too many certificate renewals, retry in an hour"));
        }
        let days = st.settings.get_i64("agents.certificate_days").clamp(1, 825) as u32;
        let cert =
            st.pki.issue_agent_cert(agent.agent_id, csr, days).map_err(|e| Status::invalid_argument(format!("csr_pem rejected: {e}")))?;
        let mut tx = st.db_work.begin().await.map_err(internal)?;
        sqlx::query("INSERT INTO agent_certificates (serial, agent_id, fingerprint, not_before, not_after) VALUES ($1, $2, $3, $4, $5)")
            .bind(&cert.serial_hex)
            .bind(agent.agent_id)
            .bind(&cert.fingerprint)
            .bind(cert.not_before)
            .bind(cert.not_after)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        // The one in use stays valid until the agent has stored the new one; everything older ends
        // here, so renewing cannot collect a stock of valid certificates.
        sqlx::query(
            "UPDATE agent_certificates SET revoked_at = now(), revoke_reason = 'superseded by renewal'
             WHERE agent_id = $1 AND revoked_at IS NULL AND serial <> $2 AND serial <> $3",
        )
        .bind(agent.agent_id)
        .bind(&agent.serial)
        .bind(&cert.serial_hex)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        let e = AuditEntry::new("agent.certificate_renew")
            .actor(ActorType::Agent, Some(agent.agent_id.to_string()), agent.name.clone())
            .target("agent", agent.agent_id)
            .ip(Some(peer.remote.ip().to_string()))
            .details(json!({ "old_serial": agent.serial, "new_serial": cert.serial_hex, "not_after": cert.not_after }));
        audit::append(&mut tx, &e).await.map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(RenewCertificateResponse {
            certificate_pem: cert.cert_pem,
            ca_chain_pem: st.pki.ca_pem().to_string(),
            not_after_unix: cert.not_after.timestamp(),
        }))
    }

    async fn retire(&self, request: Request<RetireRequest>) -> Result<Response<RetireResponse>, Status> {
        let st = &self.state;
        // Only an active agent with a valid certificate gets here, and only for itself.
        let (agent, peer) = identify(st, &request).await?;
        let successor: Uuid = request.get_ref().replaced_by.parse().map_err(|_| Status::invalid_argument("replaced_by is not a UUID"))?;
        if successor == agent.agent_id {
            return Err(Status::invalid_argument("an agent cannot replace itself"));
        }
        let mut tx = st.db_work.begin().await.map_err(internal)?;
        // The successor must be what the caller says: a working agent of the same system that enrolled just now.
        let successor_name: Option<String> = sqlx::query_scalar(
            "SELECT name FROM agents
             WHERE id = $1 AND system_id = $2 AND kind = 'agent' AND status = 'active' AND enrolled_at > now() - interval '15 minutes'",
        )
        .bind(successor)
        .bind(agent.system_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        let Some(successor_name) = successor_name else {
            return Err(Status::failed_precondition("replaced_by is not an agent of this system that enrolled in the last 15 minutes"));
        };
        let was_active: Option<bool> = sqlx::query_scalar("SELECT status = 'active' FROM agents WHERE id = $1 FOR UPDATE")
            .bind(agent.agent_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(internal)?;
        if was_active != Some(true) {
            return Err(Status::permission_denied("agent is not active"));
        }
        sqlx::query("UPDATE agents SET status = 'revoked', updated_at = now() WHERE id = $1")
            .bind(agent.agent_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        sqlx::query("UPDATE agent_certificates SET revoked_at = now(), revoke_reason = $2 WHERE agent_id = $1 AND revoked_at IS NULL")
            .bind(agent.agent_id)
            .bind(format!("replaced by agent {successor} (the computer enrolled anew)"))
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let e = AuditEntry::new("agent.replace")
            .actor(ActorType::Agent, Some(agent.agent_id.to_string()), agent.name.clone())
            .target("agent", agent.agent_id)
            .ip(Some(peer.remote.ip().to_string()))
            .details(json!({ "from": "active", "to": "revoked", "replaced_by": successor, "replaced_by_name": successor_name }));
        audit::append(&mut tx, &e).await.map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        st.agents.invalidate_agent(agent.agent_id);
        st.bus.publish(DomainEvent::AgentUpdated { agent_id: agent.agent_id });
        Ok(Response::new(RetireResponse {}))
    }

    async fn check_update(&self, request: Request<UpdateCheckRequest>) -> Result<Response<UpdateCheckResponse>, Status> {
        let st = &self.state;
        let (agent, _) = identify(st, &request).await?;
        let r = request.get_ref();
        let package = (!r.package.is_empty()).then_some(r.package.as_str());
        // a heartbeat does not say it, but the choice of an update depends on it
        sqlx::query("UPDATE agents SET update_package = $2 WHERE id = $1 AND update_package IS DISTINCT FROM $2")
            .bind(agent.agent_id)
            .bind(package.map(|p| clip(p, 16)))
            .execute(&st.db_work)
            .await
            .map_err(internal)?;
        // the OS comes from the agent record, not from the request
        let found = find_update(st, agent.agent_id, agent.os, &r.arch, package, &r.current_version).await.map_err(internal)?;
        let Some(row) = found else {
            return Ok(Response::new(UpdateCheckResponse { available: false, ..Default::default() }));
        };
        let id: Uuid = row.try_get("id").map_err(internal)?;
        // Signed here rather than stored, so that updates published before this signature existed have one too.
        let (version, package): (String, String) = (row.try_get("version").map_err(internal)?, row.try_get("package").map_err(internal)?);
        let sha256: String = row.try_get("sha256").map_err(internal)?;
        let digest: [u8; 32] =
            hex::decode(&sha256).ok().and_then(|d| d.try_into().ok()).ok_or_else(|| Status::internal("invalid stored digest"))?;
        let info = ilios_pki::signing::UpdateInfo { version: &version, os: agent.os.as_str(), arch: &r.arch, package: &package };
        let signature_v2 = st.pki.sign_update_info(&info, &digest).map_err(internal)?;
        Ok(Response::new(UpdateCheckResponse {
            available: true,
            version: row.try_get("version").map_err(internal)?,
            artifact_id: id.to_string(),
            size_bytes: row.try_get::<i64, _>("size_bytes").map_err(internal)?.max(0) as u64,
            sha256: row.try_get("sha256").map_err(internal)?,
            signature: row.try_get("signature").map_err(internal)?,
            file_name: row.try_get("file_name").map_err(internal)?,
            release_notes: row.try_get("release_notes").map_err(internal)?,
            signature_v2,
        }))
    }

    type DownloadUpdateStream = ReceiverStream<Result<UpdateChunk, Status>>;

    async fn download_update(&self, request: Request<UpdateDownloadRequest>) -> Result<Response<Self::DownloadUpdateStream>, Status> {
        let st = &self.state;
        let (agent, _) = identify(st, &request).await?;
        let r = request.get_ref();
        let id: Uuid = r.artifact_id.parse().map_err(|_| Status::invalid_argument("invalid artifact_id"))?;
        let row = sqlx::query(sqlf!(
            "SELECT u.storage_path, u.size_bytes, u.os FROM agent_updates u LEFT JOIN agent_rollouts r ON r.update_id = u.id
             WHERE u.id = $2 AND u.enabled AND {}",
            crate::rollouts::OFFERED
        ))
        .bind(agent.agent_id)
        .bind(id)
        .fetch_optional(&st.db_work)
        .await
        .map_err(internal)?
        .ok_or_else(|| Status::not_found("update not found"))?;
        let os: String = row.try_get("os").map_err(internal)?;
        if os != agent.os.as_str() {
            return Err(Status::not_found("update not found"));
        }
        let size: i64 = row.try_get("size_bytes").map_err(internal)?;
        if r.offset > size.max(0) as u64 {
            return Err(Status::out_of_range("offset beyond end of artifact"));
        }
        let rel: String = row.try_get("storage_path").map_err(internal)?;
        let path = crate::api::agent_updates::storage_path(&st.config, &rel).ok_or_else(|| Status::internal("invalid storage path"))?;
        let mut file = tokio::fs::File::open(&path).await.map_err(internal)?;
        file.seek(std::io::SeekFrom::Start(r.offset)).await.map_err(internal)?;
        sqlx::query(
            "UPDATE agent_rollout_members m SET started_at = now(), state = 'installing' FROM agent_rollouts r
             WHERE r.id = m.rollout_id AND r.update_id = $1 AND m.agent_id = $2 AND m.started_at IS NULL",
        )
        .bind(id)
        .bind(agent.agent_id)
        .execute(&st.db_work)
        .await
        .map_err(internal)?;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let mut offset = r.offset;
        tokio::spawn(async move {
            let mut buf = vec![0u8; ilios_proto::UPDATE_CHUNK_BYTES];
            loop {
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk = UpdateChunk { offset, data: buf[..n].to_vec() };
                        offset += n as u64;
                        let send = tokio::time::timeout(Duration::from_secs(60), tx.send(Ok(chunk))).await;
                        if !matches!(send, Ok(Ok(()))) {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(internal(e))).await;
                        break;
                    }
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_threshold() {
        let nb = Utc::now() - chrono::Duration::days(10);
        let na = nb + chrono::Duration::days(90);
        assert!(!should_renew(nb, na, Utc::now()));
        assert!(should_renew(nb, na, na - chrono::Duration::days(29)));
    }
}
