//! In-process mock HTTP server (axum on an ephemeral port).
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use ilios_ai::{BuildOptions, RetryPolicy};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Value,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub delay: Option<Duration>,
}

impl MockResponse {
    pub fn json(status: u16, v: Value) -> Self {
        MockResponse { status, headers: vec![("content-type".into(), "application/json".into())], body: v.to_string(), delay: None }
    }
    pub fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn with_delay(mut self, d: Duration) -> Self {
        self.delay = Some(d);
        self
    }
}

type Handler = Arc<dyn Fn(&Recorded, usize) -> MockResponse + Send + Sync>;

struct Inner {
    requests: Mutex<Vec<Recorded>>,
    handler: Handler,
}

pub struct MockServer {
    pub url: String,
    inner: Arc<Inner>,
}

async fn handle(State(inner): State<Arc<Inner>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let rec = Recorded {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().map(|q| q.to_string()),
        headers: headers.iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or("").to_string())).collect(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    };
    let idx = {
        let mut r = inner.requests.lock().unwrap();
        r.push(rec.clone());
        r.len() - 1
    };
    let resp = (inner.handler)(&rec, idx);
    if let Some(d) = resp.delay {
        tokio::time::sleep(d).await;
    }
    let mut hm = HeaderMap::new();
    for (k, v) in &resp.headers {
        hm.insert(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
    }
    (StatusCode::from_u16(resp.status).unwrap(), hm, resp.body).into_response()
}

impl MockServer {
    pub async fn start(handler: impl Fn(&Recorded, usize) -> MockResponse + Send + Sync + 'static) -> MockServer {
        let inner = Arc::new(Inner { requests: Mutex::new(Vec::new()), handler: Arc::new(handler) });
        let app = axum::Router::new().fallback(handle).with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        MockServer { url: format!("http://{addr}"), inner }
    }

    /// Always answer with the same response.
    pub async fn fixed(resp: MockResponse) -> MockServer {
        MockServer::start(move |_, _| resp.clone()).await
    }

    /// Answer with the scripted responses in order (the last one repeats).
    pub async fn scripted(script: Vec<MockResponse>) -> MockServer {
        MockServer::start(move |_, i| script[i.min(script.len() - 1)].clone()).await
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.inner.requests.lock().unwrap().clone()
    }

    pub fn count(&self) -> usize {
        self.inner.requests.lock().unwrap().len()
    }
}

pub fn fast_retry() -> BuildOptions {
    BuildOptions {
        retry: Some(RetryPolicy {
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
            max_retry_after: Duration::from_secs(5),
        }),
        ..Default::default()
    }
}

/// A realistic OpenAI Chat Completions answer.
pub fn openai_answer(content: &str) -> Value {
    serde_json::json!({
        "id": "chatcmpl-123",
        "object": "chat.completion",
        "created": 1765000000,
        "model": "mock-model",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": content, "refusal": null},
            "logprobs": null,
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160}
    })
}

/// A valid analysis JSON answer.
pub fn valid_analysis(verdict: &str) -> Value {
    serde_json::json!({
        "verdict": verdict,
        "severity": "high",
        "confidence": 0.82,
        "summary": "Brute force against ssh followed by a successful login by user_1.",
        "potential_impact": "Account takeover of user_1 on host_1.",
        "recommended_actions": ["Reset the password of user_1", "Review sessions on host_1"],
        "reasoning": "Event 1-20 show failures from ip_1, then a success.",
        "mitre": ["T1110.001", "TA0006", "bogus"],
        "false_positive_likelihood": 0.1,
        "proposed_remediations": [
            {"action_type": "block_ip", "params": {"ip": "ip_1"}, "rationale": "source of brute force"},
            {"action_type": "run_shell", "params": {"cmd": "rm -rf /"}, "rationale": "cleanup"}
        ]
    })
}
