//! `Enrollment.Enroll`: one-time token + CSR → agent identity certificate.
//! Strictly rate limited per client IP, token uses counted atomically, every
//! attempt audited.

use ilios_core::HostInfo;
use ilios_proto::v1::{EnrollRequest, EnrollResponse};
use serde_json::json;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::PeerInfo;
use crate::audit::{self, ActorType, AuditEntry, Outcome};
use crate::auth::ratelimit::Class;
use crate::bus::DomainEvent;
use crate::crypto::sha256;
use crate::state::AppState;

pub struct EnrollmentService {
    pub state: AppState,
}

fn clip(s: &str, max: usize) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(max).collect()
}

#[tonic::async_trait]
impl ilios_proto::Enrollment for EnrollmentService {
    async fn enroll(&self, request: Request<EnrollRequest>) -> Result<Response<EnrollResponse>, Status> {
        let st = &self.state;
        let peer = request.extensions().get::<PeerInfo>().cloned();
        let ip = peer.as_ref().map(|p| p.remote.ip());
        if let Some(ip) = ip
            && st.rate.check(Class::Auth, ip).is_err()
        {
            return Err(Status::resource_exhausted("too many enrollment attempts, retry later"));
        }
        let ip_s = ip.map(|i| i.to_string());
        let req = request.into_inner();
        let fail = |reason: &str, status: Status| {
            let e = AuditEntry::new("agent.enroll")
                .actor(ActorType::Agent, None, "enrollment")
                .outcome(Outcome::Failure)
                .ip(ip_s.clone())
                .details(json!({ "reason": reason }));
            let db = st.db.clone();
            tokio::spawn(async move { audit::record_best_effort(&db, &e).await });
            status
        };
        if req.token.is_empty() || req.token.len() > 256 {
            return Err(fail("malformed token", Status::unauthenticated("invalid or expired enrollment token")));
        }
        if req.csr_pem.is_empty() || req.csr_pem.len() > 16 * 1024 {
            return Err(fail("malformed csr", Status::invalid_argument("csr_pem missing or too large")));
        }
        if req.host_info_json.len() > 256 * 1024 {
            return Err(fail("host info too large", Status::invalid_argument("host_info_json too large")));
        }
        let host: HostInfo = serde_json::from_slice(&req.host_info_json)
            .map_err(|e| fail("invalid host info", Status::invalid_argument(format!("host_info_json: {e}"))))?;
        let Some(os) = host.os_family else {
            return Err(fail("missing os_family", Status::invalid_argument("host_info_json.os_family is required")));
        };
        let hostname = clip(&host.hostname, 253);
        let name = {
            let n = clip(&req.agent_name, 128);
            if n.is_empty() { if hostname.is_empty() { "agent".to_string() } else { hostname.clone() } } else { n }
        };

        let mut tx = st.db.begin().await.map_err(internal)?;
        let tok = sqlx::query_as::<_, (Uuid, Uuid)>(
            "UPDATE enrollment_tokens SET uses = uses + 1
             WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses
             RETURNING id, system_id",
        )
        .bind(sha256(req.token.as_bytes()).to_vec())
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        let Some((token_id, system_id)) = tok else {
            drop(tx);
            return Err(fail("invalid, expired, revoked or used-up token", Status::unauthenticated("invalid or expired enrollment token")));
        };
        let agent_id = Uuid::now_v7();
        let days = st.settings.get_i64("agents.certificate_days").clamp(1, 825) as u32;
        let cert = match st.pki.issue_agent_cert(agent_id, &req.csr_pem, days) {
            Ok(c) => c,
            Err(e) => {
                drop(tx); // the token use is not consumed
                return Err(fail("invalid csr", Status::invalid_argument(format!("csr_pem rejected: {e}"))));
            }
        };
        sqlx::query(
            "INSERT INTO agents (id, system_id, name, hostname, os_family, os_name, os_version, kernel, arch, machine_id,
                                 ip_addresses, agent_version, host_info, remote_addr, enrolled_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now())",
        )
        .bind(agent_id)
        .bind(system_id)
        .bind(&name)
        .bind(&hostname)
        .bind(os.as_str())
        .bind(clip(&host.os_name, 256))
        .bind(clip(&host.os_version, 128))
        .bind(clip(&host.kernel, 256))
        .bind(clip(&host.arch, 32))
        .bind(host.machine_id.as_deref().map(|m| clip(m, 128)))
        .bind(host.ip_addresses.iter().take(64).map(|s| clip(s, 64)).collect::<Vec<_>>())
        .bind(clip(&req.agent_version, 64))
        .bind(serde_json::to_value(&host).unwrap_or(json!({})))
        .bind(peer.as_ref().map(|p| p.remote.to_string()))
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query("INSERT INTO agent_certificates (serial, agent_id, fingerprint, not_before, not_after) VALUES ($1, $2, $3, $4, $5)")
            .bind(&cert.serial_hex)
            .bind(agent_id)
            .bind(&cert.fingerprint)
            .bind(cert.not_before)
            .bind(cert.not_after)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        let entry = AuditEntry::new("agent.enroll")
            .actor(ActorType::Agent, Some(agent_id.to_string()), name.clone())
            .target("agent", agent_id)
            .ip(ip_s.clone())
            .details(json!({
                "token_id": token_id, "system_id": system_id, "hostname": hostname,
                "os": os.as_str(), "serial": cert.serial_hex, "not_after": cert.not_after,
            }));
        audit::append(&mut tx, &entry).await.map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        tracing::info!(%agent_id, %system_id, hostname = %hostname, "agent enrolled");
        st.bus.publish(DomainEvent::AgentEnrolled { agent_id });

        Ok(Response::new(EnrollResponse {
            agent_id: agent_id.to_string(),
            system_id: system_id.to_string(),
            certificate_pem: cert.cert_pem,
            ca_chain_pem: st.pki.ca_pem().to_string(),
            not_after_unix: cert.not_after.timestamp(),
            update_public_key: st.pki.update_public_key.clone(),
        }))
    }
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Status {
    let id = Uuid::new_v4();
    tracing::error!(error_id = %id, "gRPC internal error: {e}");
    Status::internal(format!("internal error ({id})"))
}
