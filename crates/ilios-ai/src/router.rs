//! Task routing with ordered fallbacks, per-provider circuit breakers,
//! local-only mode and a token-budget hook.

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::ProviderKind;
use crate::error::LlmError;
use crate::provider::{ChatRequest, ChatResponse, LlmProvider, TokenUsage};

/// Analysis tasks; values match `llm_routes.task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiTask {
    Classification,
    Investigation,
    Verification,
    Correlation,
    RiskAssessment,
    FalsePositive,
    Explanation,
    Recommendation,
    Report,
}

impl AiTask {
    pub const ALL: [AiTask; 9] = [
        AiTask::Classification,
        AiTask::Investigation,
        AiTask::Verification,
        AiTask::Correlation,
        AiTask::RiskAssessment,
        AiTask::FalsePositive,
        AiTask::Explanation,
        AiTask::Recommendation,
        AiTask::Report,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            AiTask::Classification => "classification",
            AiTask::Investigation => "investigation",
            AiTask::Verification => "verification",
            AiTask::Correlation => "correlation",
            AiTask::RiskAssessment => "risk_assessment",
            AiTask::FalsePositive => "false_positive",
            AiTask::Explanation => "explanation",
            AiTask::Recommendation => "recommendation",
            AiTask::Report => "report",
        }
    }
}

impl fmt::Display for AiTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AiTask {
    type Err = LlmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        AiTask::ALL.iter().copied().find(|t| t.as_str() == s.trim()).ok_or_else(|| LlmError::Config(format!("unknown AI task {s:?}")))
    }
}

/// A model on a provider (one row of `llm_models`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelRef {
    pub provider_id: Uuid,
    pub model: String,
    /// Context window, when known (used to size the evidence).
    #[serde(default)]
    pub context_tokens: Option<u32>,
}

impl ModelRef {
    pub fn new(provider_id: Uuid, model: impl Into<String>) -> Self {
        ModelRef { provider_id, model: model.into(), context_tokens: None }
    }
    pub fn with_context(mut self, tokens: u32) -> Self {
        self.context_tokens = Some(tokens);
        self
    }
    fn same_target(&self, o: &ModelRef) -> bool {
        self.provider_id == o.provider_id && self.model == o.model
    }
}

/// Route of one task (one row of `llm_routes`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub model: ModelRef,
    #[serde(default)]
    pub fallbacks: Vec<ModelRef>,
    pub temperature: f32,
    pub max_output_tokens: u32,
    pub enabled: bool,
}

impl Route {
    pub fn new(model: ModelRef) -> Self {
        Route { model, fallbacks: Vec::new(), temperature: 0.1, max_output_tokens: 1500, enabled: true }
    }
    pub fn with_fallbacks(mut self, f: Vec<ModelRef>) -> Self {
        self.fallbacks = f;
        self
    }
}

/// Token budget hook (e.g. the server's `daily_token_budget`).
pub trait TokenBudget: Send + Sync {
    /// Called before each provider call with the estimated total tokens
    /// (prompt + max output). `Err(reason)` refuses the call
    /// (`BlockedByPolicy`, the provider is not contacted).
    fn check(&self, task: AiTask, estimated_tokens: u64) -> Result<(), String>;
    /// Called after each successful call with the reported usage.
    fn record(&self, task: AiTask, provider_id: Uuid, usage: &TokenUsage);
}

/// Router settings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RouterConfig {
    pub local_only: bool,
    /// Consecutive failures that open a provider's circuit.
    pub breaker_threshold: u32,
    /// How long an open circuit skips the provider.
    pub breaker_cooldown: Duration,
}

impl Default for RouterConfig {
    fn default() -> Self {
        RouterConfig { local_only: false, breaker_threshold: 3, breaker_cooldown: Duration::from_secs(60) }
    }
}

/// Information about the candidate the prompt is built for. The prompt
/// depends on it (local vs external data policy, context size).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub provider_id: Uuid,
    pub provider_name: String,
    pub kind: ProviderKind,
    pub is_local: bool,
    pub model: ModelRef,
    pub temperature: f32,
    pub max_output_tokens: u32,
    /// 0 = primary, 1.. = fallbacks.
    pub position: usize,
}

/// Outcome of one routing step.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Attempt {
    pub provider_id: Uuid,
    pub provider_name: String,
    pub model: String,
    /// `ok`, `error`, `skipped_local_only`, `skipped_circuit_open`,
    /// `skipped_unknown_provider`, `skipped_excluded`, `blocked_budget`,
    /// `prompt_error`.
    pub outcome: &'static str,
    pub error_kind: Option<&'static str>,
    pub error: Option<String>,
    pub latency_ms: u64,
    /// HTTP attempts inside the provider (retries).
    pub http_attempts: u32,
}

/// Successful routed call.
#[derive(Debug, Clone)]
pub struct RoutedResponse {
    pub response: ChatResponse,
    pub candidate: Candidate,
    pub attempts: Vec<Attempt>,
    pub total_latency: Duration,
}

/// Failed routed call.
#[derive(Debug, Clone)]
pub struct RouteFailure {
    pub error: LlmError,
    pub attempts: Vec<Attempt>,
}

impl fmt::Display for RouteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({} attempt(s))", self.error, self.attempts.len())
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Breaker {
    failures: u32,
    open_until: Option<Instant>,
}

/// Snapshot of a provider's circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BreakerStatus {
    pub consecutive_failures: u32,
    pub open: bool,
}

/// The router. Cheap to share (`Arc<Router>`); all methods take `&self`.
pub struct Router {
    providers: RwLock<HashMap<Uuid, Arc<dyn LlmProvider>>>,
    routes: RwLock<HashMap<AiTask, Route>>,
    breakers: Mutex<HashMap<Uuid, Breaker>>,
    config: RwLock<RouterConfig>,
    budget: RwLock<Option<Arc<dyn TokenBudget>>>,
}

impl Default for Router {
    fn default() -> Self {
        Router::new(RouterConfig::default())
    }
}

/// Options for one execution.
#[derive(Debug, Clone, Default)]
pub struct ExecuteOptions {
    /// Models that must not be used (e.g. the model that produced the
    /// analysis being verified).
    pub exclude: Vec<ModelRef>,
}

impl Router {
    pub fn new(config: RouterConfig) -> Self {
        Router {
            providers: RwLock::new(HashMap::new()),
            routes: RwLock::new(HashMap::new()),
            breakers: Mutex::new(HashMap::new()),
            config: RwLock::new(config),
            budget: RwLock::new(None),
        }
    }

    /// Register or replace a provider.
    pub fn upsert_provider(&self, id: Uuid, provider: Arc<dyn LlmProvider>) {
        if let Ok(mut p) = self.providers.write() {
            p.insert(id, provider);
        }
        if let Ok(mut b) = self.breakers.lock() {
            b.remove(&id);
        }
    }

    pub fn remove_provider(&self, id: Uuid) {
        if let Ok(mut p) = self.providers.write() {
            p.remove(&id);
        }
    }

    pub fn provider(&self, id: Uuid) -> Option<Arc<dyn LlmProvider>> {
        self.providers.read().ok().and_then(|p| p.get(&id).cloned())
    }

    pub fn set_route(&self, task: AiTask, route: Route) {
        if let Ok(mut r) = self.routes.write() {
            r.insert(task, route);
        }
    }

    pub fn remove_route(&self, task: AiTask) {
        if let Ok(mut r) = self.routes.write() {
            r.remove(&task);
        }
    }

    pub fn route(&self, task: AiTask) -> Option<Route> {
        self.routes.read().ok().and_then(|r| r.get(&task).cloned())
    }

    pub fn set_local_only(&self, on: bool) {
        if let Ok(mut c) = self.config.write() {
            c.local_only = on;
        }
    }

    pub fn config(&self) -> RouterConfig {
        self.config.read().map(|c| *c).unwrap_or_default()
    }

    pub fn set_config(&self, cfg: RouterConfig) {
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
    }

    pub fn set_token_budget(&self, budget: Option<Arc<dyn TokenBudget>>) {
        if let Ok(mut b) = self.budget.write() {
            *b = budget;
        }
    }

    pub fn breaker_status(&self, provider_id: Uuid) -> BreakerStatus {
        let now = Instant::now();
        self.breakers
            .lock()
            .ok()
            .and_then(|b| b.get(&provider_id).copied())
            .map(|b| BreakerStatus { consecutive_failures: b.failures, open: b.open_until.is_some_and(|t| t > now) })
            .unwrap_or(BreakerStatus { consecutive_failures: 0, open: false })
    }

    fn circuit_open(&self, id: Uuid) -> bool {
        let now = Instant::now();
        self.breakers.lock().ok().and_then(|b| b.get(&id).and_then(|x| x.open_until)).is_some_and(|t| t > now)
    }

    fn record_result(&self, id: Uuid, err: Option<&LlmError>) {
        let cfg = self.config();
        if let Ok(mut map) = self.breakers.lock() {
            let b = map.entry(id).or_default();
            match err {
                None => *b = Breaker::default(),
                Some(e) if e.counts_for_breaker() => {
                    b.failures += 1;
                    if b.failures >= cfg.breaker_threshold.max(1) {
                        b.open_until = Some(Instant::now() + cfg.breaker_cooldown);
                        tracing::warn!(provider = %id, failures = b.failures, "llm provider circuit opened");
                    }
                }
                Some(_) => {}
            }
        }
    }

    fn budget(&self) -> Option<Arc<dyn TokenBudget>> {
        self.budget.read().ok().and_then(|b| b.clone())
    }

    /// Execute `task` on its route: primary model, then the fallbacks in
    /// order. `build` produces the request for each candidate (the prompt
    /// depends on locality and context size).
    pub async fn execute<F>(&self, task: AiTask, opts: &ExecuteOptions, mut build: F) -> Result<RoutedResponse, RouteFailure>
    where
        F: FnMut(&Candidate) -> Result<ChatRequest, LlmError> + Send,
    {
        let Some(route) = self.route(task) else {
            return Err(RouteFailure {
                error: LlmError::BlockedByPolicy(format!("no route configured for task {task}")),
                attempts: Vec::new(),
            });
        };
        if !route.enabled {
            return Err(RouteFailure {
                error: LlmError::BlockedByPolicy(format!("route for task {task} is disabled")),
                attempts: Vec::new(),
            });
        }
        let mut targets = vec![route.model.clone()];
        for f in &route.fallbacks {
            if !targets.iter().any(|t| t.same_target(f)) {
                targets.push(f.clone());
            }
        }
        let start = Instant::now();
        let mut attempts = Vec::new();
        let mut last_error: Option<LlmError> = None;
        let local_only = self.config().local_only;

        for (position, target) in targets.into_iter().enumerate() {
            let skip = |outcome: &'static str, name: String, err: Option<LlmError>| Attempt {
                provider_id: target.provider_id,
                provider_name: name,
                model: target.model.clone(),
                outcome,
                error_kind: err.as_ref().map(|e| e.kind()),
                error: err.map(|e| e.to_string()),
                latency_ms: 0,
                http_attempts: 0,
            };
            if opts.exclude.iter().any(|e| e.same_target(&target)) {
                attempts.push(skip("skipped_excluded", String::new(), None));
                continue;
            }
            let Some(provider) = self.provider(target.provider_id) else {
                attempts.push(skip("skipped_unknown_provider", String::new(), None));
                continue;
            };
            let name = provider.name().to_string();
            if local_only && !provider.is_local() {
                let e = LlmError::BlockedByPolicy(format!("local-only mode: provider {name:?} is not local"));
                attempts.push(skip("skipped_local_only", name, Some(e.clone())));
                if last_error.is_none() {
                    last_error = Some(e);
                }
                continue;
            }
            if self.circuit_open(target.provider_id) {
                let e = LlmError::Connection(format!("provider {name:?} skipped: circuit open after repeated failures"));
                attempts.push(skip("skipped_circuit_open", name, Some(e.clone())));
                last_error = Some(e);
                continue;
            }
            let cand = Candidate {
                provider_id: target.provider_id,
                provider_name: name.clone(),
                kind: provider.kind(),
                is_local: provider.is_local(),
                model: target.clone(),
                temperature: route.temperature,
                max_output_tokens: route.max_output_tokens,
                position,
            };
            let req = match build(&cand) {
                Ok(r) => r,
                Err(e) => {
                    attempts.push(skip("prompt_error", name, Some(e.clone())));
                    last_error = Some(e);
                    continue;
                }
            };
            match self.call(task, &cand, provider.as_ref(), &req).await {
                Ok(resp) => {
                    attempts.push(Attempt {
                        provider_id: cand.provider_id,
                        provider_name: name,
                        model: target.model.clone(),
                        outcome: "ok",
                        error_kind: None,
                        error: None,
                        latency_ms: resp.latency.as_millis() as u64,
                        http_attempts: resp.http_attempts,
                    });
                    return Ok(RoutedResponse { response: resp, candidate: cand, attempts, total_latency: start.elapsed() });
                }
                Err((e, latency, outcome)) => {
                    attempts.push(Attempt {
                        provider_id: cand.provider_id,
                        provider_name: name,
                        model: target.model.clone(),
                        outcome,
                        error_kind: Some(e.kind()),
                        error: Some(e.to_string()),
                        latency_ms: latency.as_millis() as u64,
                        http_attempts: if outcome == "blocked_budget" { 0 } else { 1 },
                    });
                    if outcome == "blocked_budget" {
                        // The budget is global: other models would be refused too.
                        return Err(RouteFailure { error: e, attempts });
                    }
                    last_error = Some(e);
                }
            }
        }
        Err(RouteFailure {
            error: last_error
                .unwrap_or_else(|| LlmError::BlockedByPolicy(format!("no usable model for task {task} (all candidates skipped)"))),
            attempts,
        })
    }

    /// Execute one request on a specific candidate (used for the repair
    /// retry). Applies local-only mode, circuit breaker and token budget.
    pub async fn execute_on(&self, task: AiTask, cand: &Candidate, req: &ChatRequest) -> Result<(ChatResponse, Attempt), RouteFailure> {
        let fail = |e: LlmError, outcome: &'static str| RouteFailure {
            attempts: vec![Attempt {
                provider_id: cand.provider_id,
                provider_name: cand.provider_name.clone(),
                model: cand.model.model.clone(),
                outcome,
                error_kind: Some(e.kind()),
                error: Some(e.to_string()),
                latency_ms: 0,
                http_attempts: 0,
            }],
            error: e,
        };
        let Some(provider) = self.provider(cand.provider_id) else {
            return Err(fail(LlmError::Config("provider no longer configured".into()), "skipped_unknown_provider"));
        };
        if self.config().local_only && !provider.is_local() {
            return Err(fail(
                LlmError::BlockedByPolicy(format!("local-only mode: provider {:?} is not local", provider.name())),
                "skipped_local_only",
            ));
        }
        if self.circuit_open(cand.provider_id) {
            return Err(fail(LlmError::Connection("circuit open".into()), "skipped_circuit_open"));
        }
        match self.call(task, cand, provider.as_ref(), req).await {
            Ok(resp) => {
                let a = Attempt {
                    provider_id: cand.provider_id,
                    provider_name: cand.provider_name.clone(),
                    model: cand.model.model.clone(),
                    outcome: "ok",
                    error_kind: None,
                    error: None,
                    latency_ms: resp.latency.as_millis() as u64,
                    http_attempts: resp.http_attempts,
                };
                Ok((resp, a))
            }
            Err((e, latency, outcome)) => {
                let mut f = fail(e, outcome);
                if let Some(a) = f.attempts.first_mut() {
                    a.latency_ms = latency.as_millis() as u64;
                }
                Err(f)
            }
        }
    }

    async fn call(
        &self,
        task: AiTask,
        cand: &Candidate,
        provider: &dyn LlmProvider,
        req: &ChatRequest,
    ) -> Result<ChatResponse, (LlmError, Duration, &'static str)> {
        if let Some(b) = self.budget() {
            let est = req.estimated_tokens() as u64 + req.max_output_tokens as u64;
            if let Err(reason) = b.check(task, est) {
                return Err((LlmError::BlockedByPolicy(format!("token budget: {reason}")), Duration::ZERO, "blocked_budget"));
            }
        }
        let start = Instant::now();
        let res = provider.chat(req).await;
        let latency = start.elapsed();
        match res {
            Ok(r) => {
                self.record_result(cand.provider_id, None);
                if let Some(b) = self.budget() {
                    b.record(task, cand.provider_id, &r.usage);
                }
                Ok(r)
            }
            Err(e) => {
                self.record_result(cand.provider_id, Some(&e));
                tracing::info!(task = %task, provider = %cand.provider_name, model = %cand.model.model, error = %e, "llm call failed");
                Err((e, latency, "error"))
            }
        }
    }
}
