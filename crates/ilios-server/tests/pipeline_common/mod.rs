//! Shared helpers for the pipeline integration tests (`tests/pipeline_*.rs`):
//! the foundation harness (`tests/integration/common.rs`) plus agent
//! enrollment, event sending and polling helpers.

#![allow(dead_code)]

#[path = "../integration/common.rs"]
pub mod common;

use std::time::Duration;

use ilios_core::{AuthInfo, Event, EventCategory, NetworkInfo};
use ilios_proto::v1::*;
use ilios_proto::{AgentLinkClient, EnrollmentClient};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;

pub use common::{Client, TestServer};

pub const OS: &str = if cfg!(windows) { "windows" } else { "linux" };

pub async fn channel(srv: &TestServer, identity: Option<(&str, &str)>) -> Result<Channel, tonic::transport::Error> {
    let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(srv.grpc_ca_pem())).domain_name("localhost");
    if let Some((cert, key)) = identity {
        tls = tls.identity(Identity::from_pem(cert, key));
    }
    Endpoint::from_shared(format!("https://127.0.0.1:{}", srv.grpc.port()))?.tls_config(tls)?.connect().await
}

/// An enrolled agent with an open AgentLink.
pub struct Agent {
    pub id: Uuid,
    pub system_id: Uuid,
    pub link: AgentLinkClient<Channel>,
    seq: u64,
}

pub fn host_info(hostname: &str) -> Value {
    json!({ "hostname": hostname, "os_family": OS, "os_name": "TestOS", "os_version": "1.0", "kernel": "1.2.3",
            "arch": "x86_64", "ip_addresses": ["10.1.2.3"], "machine_id": format!("m-{hostname}") })
}

pub fn hello_json(hostname: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "agent_version": "0.1.0",
        "contract_version": ilios_core::CONTRACT_VERSION,
        "host": host_info(hostname),
        "privilege": "full",
        "privilege_separated": false,
        "modules": []
    }))
    .unwrap()
}

/// Create a system (or reuse `system_id`), enroll an agent and say hello.
pub async fn enroll(srv: &TestServer, admin: &Client, system_id: Option<Uuid>, hostname: &str) -> Agent {
    let system_id = match system_id {
        Some(s) => s,
        None => {
            let (s, sys) = admin.post("/systems", json!({ "name": format!("sys-{hostname}") })).await;
            assert_eq!(s, StatusCode::CREATED, "{sys}");
            sys["id"].as_str().unwrap().parse().unwrap()
        }
    };
    let (s, t) = admin.post("/enrollment-tokens", json!({ "system_id": system_id, "name": hostname })).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let bundle = ilios_pki::EnrollmentBundle::decode(t["bundle"].as_str().unwrap()).expect("bundle decodes");
    let (key, csr) = ilios_pki::generate_key_and_csr("ilios-agent-pending").unwrap();
    let mut c = EnrollmentClient::new(channel(srv, None).await.unwrap());
    let r = c
        .enroll(EnrollRequest {
            token: bundle.token,
            csr_pem: csr,
            host_info_json: serde_json::to_vec(&host_info(hostname)).unwrap(),
            agent_version: "0.1.0".into(),
            agent_name: hostname.into(),
        })
        .await
        .expect("enroll")
        .into_inner();
    let key = key.to_string();
    let mut link = AgentLinkClient::new(channel(srv, Some((&r.certificate_pem, &key))).await.expect("mTLS connect"));
    link.hello(HelloRequest { hello_json: hello_json(hostname) }).await.expect("hello");
    Agent { id: r.agent_id.parse().unwrap(), system_id, link, seq: 0 }
}

impl Agent {
    /// Send events; panics unless every one is accepted.
    pub async fn send(&mut self, events: &[Event]) {
        self.seq += 1;
        let envs = events.iter().map(|e| EventEnvelope { id: e.id.to_string(), event_json: serde_json::to_vec(e).unwrap() }).collect();
        let ack = self.link.send_events(EventBatch { seq: self.seq, events: envs }).await.expect("send").into_inner();
        assert_eq!(ack.accepted as usize, events.len(), "{ack:?}");
    }

    pub async fn heartbeat(&mut self) -> Result<HeartbeatResponse, tonic::Status> {
        let health = serde_json::to_vec(&ilios_core::AgentHealth::default()).unwrap();
        self.link
            .heartbeat(HeartbeatRequest { health_json: health, agent_time_unix_ms: chrono::Utc::now().timestamp_millis() })
            .await
            .map(|r| r.into_inner())
    }
}

pub fn login_failed(user: &str, ip: &str) -> Event {
    let mut e = Event::new("test.auth", EventCategory::Authentication, "login_failed");
    e.auth = Some(AuthInfo { user: Some(user.into()), service: Some("sshd".into()), src_ip: Some(ip.into()), ..Default::default() });
    e.message = format!("failed login for {user} from {ip}");
    e
}

pub fn login_success(user: &str, ip: &str) -> Event {
    let mut e = Event::new("test.auth", EventCategory::Authentication, "login_success");
    e.auth = Some(AuthInfo { user: Some(user.into()), service: Some("sshd".into()), src_ip: Some(ip.into()), ..Default::default() });
    e
}

pub fn failures(n: usize, user: &str, ip: &str) -> Vec<Event> {
    (0..n).map(|_| login_failed(user, ip)).collect()
}

pub fn connection(dst_ip: &str) -> Event {
    let mut e = Event::new("test.net", EventCategory::Network, "connection_opened");
    e.network =
        Some(NetworkInfo { direction: Some("outbound".into()), dst_ip: Some(dst_ip.into()), dst_port: Some(443), ..Default::default() });
    e
}

pub fn marker(action: &str) -> Event {
    let mut e = Event::new("test.app", EventCategory::Application, action);
    e.message = format!("marker {action}");
    e
}

/// Poll `f` for up to `secs` seconds.
pub async fn wait_for<T, F, Fut>(secs: u64, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if std::time::Instant::now() > deadline {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Incidents (list items) matching a query string.
pub async fn incidents(c: &Client, query: &str) -> Vec<Value> {
    let (s, b) = c.get(&format!("/incidents?{query}")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["items"].as_array().cloned().unwrap_or_default()
}

/// Wait until the pipeline has processed at least `n` events in total.
pub async fn processed(c: &Client, n: u64) {
    wait_for(20, "pipeline progress", || async {
        let (_, s) = c.get("/pipeline/stats").await;
        (s["queue"]["events_processed"].as_u64().unwrap_or(0) >= n).then_some(())
    })
    .await
}

pub async fn audit_actions(srv: &TestServer) -> Vec<String> {
    sqlx::query_scalar("SELECT action FROM audit_log ORDER BY id").fetch_all(&srv.state.db).await.unwrap()
}
