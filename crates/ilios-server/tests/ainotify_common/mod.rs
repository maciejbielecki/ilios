//! Shared helpers for the AI-NOTIFY integration tests (`tests/ainotify_*.rs`):
//! in-process mock LLM servers (OpenAI-compatible), mock notification
//! receivers (webhook / ntfy style) and incident seeding.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use ilios_core::{Event, EventCategory};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::{Client, TestServer};

// ---------------------------------------------------------------- mock LLM

/// What the mock answers for one chat request: the assistant content.
pub type Responder = Arc<dyn Fn(&Value) -> String + Send + Sync>;

#[derive(Clone)]
pub struct Recorded {
    pub path: String,
    pub headers: HeaderMap,
    pub body: Value,
}

#[derive(Clone)]
struct LlmState {
    reqs: Arc<Mutex<Vec<Recorded>>>,
    responder: Arc<Mutex<Responder>>,
    models: Arc<Mutex<Vec<String>>>,
}

pub struct MockLlm {
    pub url: String,
    state: LlmState,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockLlm {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn llm_models(State(s): State<LlmState>, uri: Uri, headers: HeaderMap) -> impl IntoResponse {
    s.reqs.lock().unwrap().push(Recorded { path: uri.path().to_string(), headers, body: Value::Null });
    let data: Vec<Value> = s.models.lock().unwrap().iter().map(|m| json!({ "id": m, "object": "model" })).collect();
    axum::Json(json!({ "object": "list", "data": data }))
}

async fn llm_chat(State(s): State<LlmState>, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    s.reqs.lock().unwrap().push(Recorded { path: uri.path().to_string(), headers, body: body.clone() });
    let responder = s.responder.lock().unwrap().clone();
    let content = responder(&body);
    axum::Json(json!({
        "id": "chatcmpl-mock", "object": "chat.completion", "created": 1765000000, "model": body["model"],
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": content }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160 }
    }))
}

impl MockLlm {
    pub async fn start(models: &[&str], responder: Responder) -> MockLlm {
        let state = LlmState {
            reqs: Arc::default(),
            responder: Arc::new(Mutex::new(responder)),
            models: Arc::new(Mutex::new(models.iter().map(|m| m.to_string()).collect())),
        };
        let app =
            Router::new().route("/v1/models", get(llm_models)).route("/v1/chat/completions", post(llm_chat)).with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockLlm { url: format!("http://{addr}/v1"), state, task }
    }

    pub fn set_responder(&self, r: Responder) {
        *self.state.responder.lock().unwrap() = r;
    }

    pub fn set_models(&self, models: &[&str]) {
        *self.state.models.lock().unwrap() = models.iter().map(|m| m.to_string()).collect();
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.state.reqs.lock().unwrap().clone()
    }

    pub fn chats(&self) -> Vec<Recorded> {
        self.requests().into_iter().filter(|r| r.path.ends_with("/chat/completions")).collect()
    }

    pub fn count(&self) -> usize {
        self.state.reqs.lock().unwrap().len()
    }
}

/// All message contents of a chat request, concatenated.
pub fn prompt_text(body: &Value) -> String {
    body["messages"].as_array().map(|m| m.iter().filter_map(|x| x["content"].as_str()).collect::<Vec<_>>().join("\n")).unwrap_or_default()
}

pub fn is_verification(body: &Value) -> bool {
    prompt_text(body).contains("PRIMARY ANALYSIS")
}

pub fn is_report(body: &Value) -> bool {
    prompt_text(body).to_lowercase().contains("security report")
}

pub fn analysis(verdict: &str, confidence: f64, remediations: Value) -> String {
    json!({
        "verdict": verdict,
        "severity": "high",
        "confidence": confidence,
        "summary": format!("Mock analysis: {verdict}."),
        "potential_impact": "Account takeover of the targeted user.",
        "recommended_actions": ["Reset the password", "Review active sessions"],
        "reasoning": "Repeated failures followed by activity.",
        "mitre": ["T1110"],
        "false_positive_likelihood": 0.1,
        "key_findings": ["Failures from one source followed by a success"],
        "proposed_remediations": remediations,
    })
    .to_string()
}

pub fn verification(agree: bool, verdict: &str) -> String {
    json!({
        "agreement": if agree { "agree" } else { "disagree" },
        "verdict": verdict,
        "severity": "high",
        "confidence": 0.7,
        "reasoning": if agree { "The evidence supports the primary analysis." } else { "The evidence points to benign admin activity." },
    })
    .to_string()
}

pub fn report_answer() -> String {
    json!({ "title": "Mock report", "markdown": "# Narrative\n\nThe period was quiet apart from one incident." }).to_string()
}

/// A responder that answers analysis, verification and report prompts.
pub fn standard(verdict: &'static str, agree: bool) -> Responder {
    Arc::new(move |b: &Value| {
        if is_verification(b) {
            verification(agree, if agree { verdict } else { "benign" })
        } else if is_report(b) {
            report_answer()
        } else {
            analysis(verdict, 0.8, json!([]))
        }
    })
}

// ---------------------------------------------------------------- mock notification receiver

#[derive(Clone)]
struct RecvState {
    reqs: Arc<Mutex<Vec<Recorded>>>,
    raw: Arc<Mutex<Vec<String>>>,
    status: Arc<AtomicU16>,
}

/// Accepts any request on any path (webhook endpoint or ntfy server).
pub struct MockReceiver {
    pub url: String,
    state: RecvState,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockReceiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn recv_any(State(s): State<RecvState>, uri: Uri, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let text = String::from_utf8_lossy(&body).to_string();
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    s.reqs.lock().unwrap().push(Recorded { path: uri.path().to_string(), headers, body: v });
    s.raw.lock().unwrap().push(text);
    let code = StatusCode::from_u16(s.status.load(Ordering::SeqCst)).unwrap_or(StatusCode::OK);
    (code, axum::Json(json!({ "id": "msg-1" })))
}

impl MockReceiver {
    pub async fn start() -> MockReceiver {
        let state = RecvState { reqs: Arc::default(), raw: Arc::default(), status: Arc::new(AtomicU16::new(200)) };
        let app = Router::new().route("/{*path}", any(recv_any)).with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockReceiver { url: format!("http://{addr}"), state, task }
    }

    pub fn set_status(&self, s: u16) {
        self.state.status.store(s, Ordering::SeqCst);
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.state.reqs.lock().unwrap().clone()
    }

    pub fn raw(&self) -> Vec<String> {
        self.state.raw.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.state.reqs.lock().unwrap().len()
    }
}

// ---------------------------------------------------------------- seeding

pub async fn create_system(srv: &TestServer, name: &str, criticality: i16) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO systems (id, name, criticality) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(name)
        .bind(criticality)
        .execute(&srv.state.db)
        .await
        .unwrap();
    id
}

pub fn auth_event(message: &str) -> Event {
    let mut e = Event::new("linux.auth", EventCategory::Authentication, "login_failed");
    e.message = message.to_string();
    e.host = "web-01".into();
    e
}

/// Store the intent of a notification about a seeded incident.
pub async fn announce(srv: &TestServer, incident: Uuid) {
    let mut c = srv.state.db.acquire().await.unwrap();
    ilios_server::notify_service::outbox::enqueue(&mut c, ilios_notify::Trigger::IncidentCreated, incident, json!({})).await.unwrap();
    ilios_server::notify_service::wake(&srv.state);
}

/// Insert an incident with one detection and event snapshots (no bus event).
pub async fn seed_incident(srv: &TestServer, system: Uuid, severity: i16, title: &str, category: &str, messages: &[&str]) -> Uuid {
    let db = &srv.state.db;
    let id = Uuid::now_v7();
    let now = chrono::Utc::now();
    sqlx::query(
        "INSERT INTO incidents (id, title, description, severity, confidence, category, system_id, host, source, rule_id, group_key,
            event_count, detection_count, first_event_at, last_event_at)
         VALUES ($1, $2, 'Seeded by the test', $3, 0.6, $4, $5, 'web-01', 'rule', 'test.rule', $6, $7, 1, $8, $8)",
    )
    .bind(id)
    .bind(title)
    .bind(severity)
    .bind(category)
    .bind(system)
    .bind(format!("test:{id}"))
    .bind(messages.len() as i32)
    .bind(now)
    .execute(db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO detections (id, rule_id, rule_name, severity, confidence, system_id, host, group_key, title, summary, incident_id)
         VALUES ($1, 'test.rule', 'Test rule', $2, 0.6, $3, 'web-01', $4, $5, 'seeded detection', $6)",
    )
    .bind(Uuid::now_v7())
    .bind(severity)
    .bind(system)
    .bind(format!("test:{id}"))
    .bind(title)
    .bind(id)
    .execute(db)
    .await
    .unwrap();
    for m in messages {
        let e = auth_event(m);
        sqlx::query("INSERT INTO incident_events (incident_id, event_id, event_ts, snapshot) VALUES ($1, $2, $3, $4)")
            .bind(id)
            .bind(e.id)
            .bind(e.ts)
            .bind(serde_json::to_value(&e).unwrap())
            .execute(db)
            .await
            .unwrap();
    }
    id
}

// ---------------------------------------------------------------- AI configuration through the API

pub async fn add_provider(c: &Client, name: &str, url: &str, is_local: bool) -> String {
    let (s, b) = c
        .post("/ai/providers", json!({ "name": name, "kind": "openai_compatible", "base_url": url, "is_local": is_local, "max_retries": 0, "timeout_secs": 10 }))
        .await;
    assert_eq!(s, reqwest::StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

pub async fn add_model(c: &Client, provider: &str, model: &str) -> String {
    let (s, b) = c.post("/ai/models", json!({ "provider_id": provider, "model": model, "context_tokens": 32000 })).await;
    assert_eq!(s, reqwest::StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

pub async fn set_route(c: &Client, task: &str, model: &str, fallbacks: &[&str]) {
    let (s, b) = c.put(&format!("/ai/routes/{task}"), json!({ "enabled": true, "model_id": model, "fallback_model_ids": fallbacks })).await;
    assert_eq!(s, reqwest::StatusCode::OK, "{b}");
}

pub async fn set_policy(c: &Client, p: Value) -> Value {
    let (s, b) = c.put("/ai/policy", p).await;
    assert_eq!(s, reqwest::StatusCode::OK, "{b}");
    b
}

pub async fn incident_row(srv: &TestServer, id: Uuid) -> Value {
    let r: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('status', status, 'ai_status', ai_status, 'ai_summary', ai_summary, 'confidence', confidence,
            'potential_impact', potential_impact, 'recommended_response', recommended_response, 'severity', severity)
         FROM incidents WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&srv.state.db)
    .await
    .unwrap();
    r
}

pub async fn analyses(srv: &TestServer, incident: Uuid) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('id', id, 'task', task, 'status', status, 'provider_name', provider_name, 'model', model,
            'verdict', verdict, 'result', result, 'request_meta', request_meta, 'prompt_tokens', prompt_tokens, 'error', error,
            'requested_by', requested_by)
         FROM ai_analyses WHERE incident_id = $1 ORDER BY created_at",
    )
    .bind(incident)
    .fetch_all(&srv.state.db)
    .await
    .unwrap()
}

pub async fn timeline_kinds(srv: &TestServer, incident: Uuid) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM incident_timeline WHERE incident_id = $1 ORDER BY ts, id")
        .bind(incident)
        .fetch_all(&srv.state.db)
        .await
        .unwrap()
}

/// Poll `f` for up to `secs` seconds.
pub async fn wait<T, F, Fut>(secs: u64, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if std::time::Instant::now() > end {
            panic!("timed out waiting for {what}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
