//! Routing: fallback order, circuit breaker, local-only mode, budget.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use ilios_ai::{
    AiTask, ChatRequest, ExecuteOptions, LlmError, ModelRef, ProviderConfig, ProviderKind, Route, Router, RouterConfig, TokenBudget,
    TokenUsage, build_provider_with,
};
use serde_json::json;
use uuid::Uuid;

async fn provider(router: &Router, srv: &MockServer, local: bool) -> Uuid {
    let id = Uuid::new_v4();
    let cfg =
        ProviderConfig::new(ProviderKind::OpenAiCompatible, format!("p-{id}")).with_base_url(&srv.url).with_local(local).with_retries(0);
    router.upsert_provider(id, build_provider_with(&cfg, fast_retry()).unwrap());
    id
}

fn build(c: &ilios_ai::Candidate) -> Result<ChatRequest, LlmError> {
    let mut r = ChatRequest::new(c.model.model.clone(), "sys", "hello");
    r.max_output_tokens = c.max_output_tokens;
    Ok(r)
}

#[tokio::test]
async fn falls_back_in_order() {
    let down = MockServer::fixed(MockResponse::json(500, json!({"error":{"message":"down"}}))).await;
    let bad_model = MockServer::fixed(MockResponse::json(404, json!({"error":{"message":"no such model"}}))).await;
    let good = MockServer::fixed(MockResponse::json(200, openai_answer("answer"))).await;
    let never = MockServer::fixed(MockResponse::json(200, openai_answer("never"))).await;
    let router = Router::default();
    let a = provider(&router, &down, false).await;
    let b = provider(&router, &bad_model, false).await;
    let c = provider(&router, &good, false).await;
    let d = provider(&router, &never, false).await;
    router.set_route(
        AiTask::Classification,
        Route::new(ModelRef::new(a, "m-a")).with_fallbacks(vec![ModelRef::new(b, "m-b"), ModelRef::new(c, "m-c"), ModelRef::new(d, "m-d")]),
    );
    let r = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(r.response.text, "answer");
    assert_eq!(r.candidate.provider_id, c);
    assert_eq!(r.candidate.model.model, "m-c");
    assert_eq!(r.candidate.position, 2);
    let outcomes: Vec<_> = r.attempts.iter().map(|a| (a.model.as_str(), a.outcome, a.error_kind)).collect();
    assert_eq!(outcomes, vec![("m-a", "error", Some("server")), ("m-b", "error", Some("model_not_found")), ("m-c", "ok", None)]);
    assert_eq!(never.count(), 0);
    assert_eq!(good.requests()[0].body["model"], "m-c");
}

#[tokio::test]
async fn different_tasks_use_different_providers_concurrently() {
    let s1 = MockServer::fixed(MockResponse::json(200, openai_answer("one"))).await;
    let s2 = MockServer::fixed(MockResponse::json(200, openai_answer("two"))).await;
    let router = Arc::new(Router::default());
    let a = provider(&router, &s1, true).await;
    let b = provider(&router, &s2, false).await;
    router.set_route(AiTask::Classification, Route::new(ModelRef::new(a, "small")));
    router.set_route(AiTask::Report, Route::new(ModelRef::new(b, "large")));
    let opts = ExecuteOptions::default();
    let (r1, r2) = tokio::join!(router.execute(AiTask::Classification, &opts, build), router.execute(AiTask::Report, &opts, build));
    assert_eq!(r1.unwrap().response.text, "one");
    assert_eq!(r2.unwrap().response.text, "two");
}

#[tokio::test]
async fn local_only_never_contacts_external_providers() {
    let external = MockServer::fixed(MockResponse::json(200, openai_answer("external"))).await;
    let local = MockServer::fixed(MockResponse::json(200, openai_answer("local"))).await;
    let router = Router::new(RouterConfig { local_only: true, ..Default::default() });
    let ext = provider(&router, &external, false).await;
    let loc = provider(&router, &local, true).await;
    router.set_route(AiTask::Investigation, Route::new(ModelRef::new(ext, "big")).with_fallbacks(vec![ModelRef::new(loc, "small")]));
    let r = router.execute(AiTask::Investigation, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(r.response.text, "local");
    assert_eq!(r.attempts[0].outcome, "skipped_local_only");
    assert_eq!(external.count(), 0, "external mock must receive zero requests");

    // Only an external provider configured → BlockedByPolicy, still zero requests.
    router.set_route(AiTask::Report, Route::new(ModelRef::new(ext, "big")));
    let f = router.execute(AiTask::Report, &ExecuteOptions::default(), build).await.unwrap_err();
    assert!(matches!(f.error, LlmError::BlockedByPolicy(_)), "{:?}", f.error);
    assert_eq!(external.count(), 0);

    // execute_on (repair path) also refuses.
    let cand = r.candidate.clone();
    let ext_cand = ilios_ai::Candidate { provider_id: ext, is_local: false, ..cand };
    let f = router.execute_on(AiTask::Report, &ext_cand, &ChatRequest::new("big", "s", "u")).await.unwrap_err();
    assert!(matches!(f.error, LlmError::BlockedByPolicy(_)));
    assert_eq!(external.count(), 0);

    // Switching local-only off at runtime allows it again.
    router.set_local_only(false);
    let r = router.execute(AiTask::Report, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(r.response.text, "external");
    assert_eq!(external.count(), 1);
}

#[tokio::test]
async fn circuit_breaker_opens_and_recovers() {
    let flaky = MockServer::fixed(MockResponse::json(503, json!({"error":{"message":"down"}}))).await;
    let backup = MockServer::fixed(MockResponse::json(200, openai_answer("backup"))).await;
    let router = Router::new(RouterConfig { local_only: false, breaker_threshold: 2, breaker_cooldown: Duration::from_millis(300) });
    let f = provider(&router, &flaky, false).await;
    let b = provider(&router, &backup, false).await;
    router.set_route(AiTask::Classification, Route::new(ModelRef::new(f, "x")).with_fallbacks(vec![ModelRef::new(b, "y")]));
    for _ in 0..2 {
        let r = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap();
        assert_eq!(r.response.text, "backup");
    }
    assert_eq!(flaky.count(), 2);
    assert!(router.breaker_status(f).open);
    // Open: skipped without a request.
    let r = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(r.attempts[0].outcome, "skipped_circuit_open");
    assert_eq!(flaky.count(), 2);
    // After the cooldown one trial request is made (half-open), fails, reopens.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let _ = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(flaky.count(), 3);
    assert!(router.breaker_status(f).open);
}

#[tokio::test]
async fn breaker_ignores_request_specific_errors() {
    let srv = MockServer::fixed(MockResponse::json(400, json!({"error":{"message":"bad"}}))).await;
    let router = Router::new(RouterConfig { local_only: false, breaker_threshold: 1, breaker_cooldown: Duration::from_secs(60) });
    let p = provider(&router, &srv, false).await;
    router.set_route(AiTask::Classification, Route::new(ModelRef::new(p, "x")));
    for _ in 0..3 {
        let f = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap_err();
        assert_eq!(f.error.kind(), "bad_request");
    }
    assert_eq!(srv.count(), 3);
    assert!(!router.breaker_status(p).open);
}

struct Budget {
    remaining: AtomicU64,
    used: AtomicU64,
}

impl TokenBudget for Budget {
    fn check(&self, _t: AiTask, est: u64) -> Result<(), String> {
        if est <= self.remaining.load(Ordering::SeqCst) { Ok(()) } else { Err("daily token budget exhausted".into()) }
    }
    fn record(&self, _t: AiTask, _p: Uuid, u: &TokenUsage) {
        self.used.fetch_add(u.total() as u64, Ordering::SeqCst);
        self.remaining.fetch_sub((u.total() as u64).min(self.remaining.load(Ordering::SeqCst)), Ordering::SeqCst);
    }
}

#[tokio::test]
async fn token_budget_blocks_before_contacting_provider() {
    let srv = MockServer::fixed(MockResponse::json(200, openai_answer("ok"))).await;
    let other = MockServer::fixed(MockResponse::json(200, openai_answer("other"))).await;
    let router = Router::default();
    let p = provider(&router, &srv, false).await;
    let q = provider(&router, &other, false).await;
    router.set_route(AiTask::Classification, Route::new(ModelRef::new(p, "x")).with_fallbacks(vec![ModelRef::new(q, "y")]));
    let budget = Arc::new(Budget { remaining: AtomicU64::new(2000), used: AtomicU64::new(0) });
    router.set_token_budget(Some(budget.clone()));
    let r = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap();
    assert_eq!(r.response.text, "ok");
    assert_eq!(budget.used.load(Ordering::SeqCst), 160);
    budget.remaining.store(10, Ordering::SeqCst);
    let f = router.execute(AiTask::Classification, &ExecuteOptions::default(), build).await.unwrap_err();
    assert!(matches!(f.error, LlmError::BlockedByPolicy(_)));
    assert_eq!(f.attempts.last().map(|a| a.outcome), Some("blocked_budget"));
    assert_eq!(srv.count(), 1);
    assert_eq!(other.count(), 0, "budget refusal does not fall through");
}

#[tokio::test]
async fn disabled_or_missing_route_is_policy_block() {
    let router = Router::default();
    let f = router.execute(AiTask::Correlation, &ExecuteOptions::default(), build).await.unwrap_err();
    assert!(matches!(f.error, LlmError::BlockedByPolicy(_)));
    let mut r = Route::new(ModelRef::new(Uuid::new_v4(), "m"));
    r.enabled = false;
    router.set_route(AiTask::Correlation, r);
    let f = router.execute(AiTask::Correlation, &ExecuteOptions::default(), build).await.unwrap_err();
    assert!(matches!(f.error, LlmError::BlockedByPolicy(_)));
}

#[tokio::test]
async fn excluded_model_is_skipped() {
    let s1 = MockServer::fixed(MockResponse::json(200, openai_answer("first"))).await;
    let s2 = MockServer::fixed(MockResponse::json(200, openai_answer("second"))).await;
    let router = Router::default();
    let a = provider(&router, &s1, false).await;
    let b = provider(&router, &s2, false).await;
    router.set_route(AiTask::Verification, Route::new(ModelRef::new(a, "m1")).with_fallbacks(vec![ModelRef::new(b, "m2")]));
    let opts = ExecuteOptions { exclude: vec![ModelRef::new(a, "m1")] };
    let r = router.execute(AiTask::Verification, &opts, build).await.unwrap();
    assert_eq!(r.response.text, "second");
    assert_eq!(s1.count(), 0);
}
