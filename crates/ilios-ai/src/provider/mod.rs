//! Provider abstraction and the HTTP adapters.
//!
//! Every adapter talks the provider's own wire protocol over plain HTTP
//! (reqwest + rustls/ring). There is deliberately **no** way to pass tools or
//! function definitions: [`ChatRequest`] has no such field, so no adapter can
//! ever offer tools to a model.

pub(crate) mod anthropic;
pub(crate) mod custom;
pub(crate) mod gemini;
pub(crate) mod http;
pub(crate) mod ollama;
pub(crate) mod openai;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::config::{ProviderConfig, ProviderKind};
use crate::error::LlmError;

pub use http::RetryPolicy;

/// Role of a conversation message. The system prompt is separate
/// ([`ChatRequest::system`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    User,
    Assistant,
}

/// One conversation message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: Role,
    pub content: String,
}

impl ChatMessage {
    pub fn user(content: impl Into<String>) -> Self {
        ChatMessage { role: Role::User, content: content.into() }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        ChatMessage { role: Role::Assistant, content: content.into() }
    }
}

/// A provider-independent chat request. No tools, no function calling.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatRequest {
    /// Provider-side model id.
    pub model: String,
    /// Fixed system instructions (trusted).
    pub system: String,
    /// Conversation; the first message is from the user.
    pub messages: Vec<ChatMessage>,
    /// Sampling temperature. Adapters omit it where the provider no longer
    /// accepts it (Anthropic API version 2026-10-21).
    pub temperature: Option<f32>,
    /// Maximum output tokens.
    pub max_output_tokens: u32,
    /// Ask the provider for JSON output where it has a JSON mode.
    pub json_output: bool,
    /// Context window the prompt was sized for. Providers that allocate the
    /// window per request (Ollama) are told to use at least this much; without
    /// it they fall back to their own default and cut a longer prompt silently.
    pub context_tokens: Option<u32>,
}

impl ChatRequest {
    /// Single-turn request.
    pub fn new(model: impl Into<String>, system: impl Into<String>, user: impl Into<String>) -> Self {
        ChatRequest {
            model: model.into(),
            system: system.into(),
            messages: vec![ChatMessage::user(user)],
            temperature: None,
            max_output_tokens: 1024,
            json_output: false,
            context_tokens: None,
        }
    }

    /// Rough token estimate of the whole request (see [`crate::privacy::estimate_tokens`]).
    pub fn estimated_tokens(&self) -> usize {
        crate::privacy::estimate_tokens(&self.system)
            + self.messages.iter().map(|m| crate::privacy::estimate_tokens(&m.content)).sum::<usize>()
    }
}

/// Token usage reported by the provider (None = not reported).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: Option<u32>,
    pub completion_tokens: Option<u32>,
}

impl TokenUsage {
    pub fn total(&self) -> u32 {
        self.prompt_tokens.unwrap_or(0).saturating_add(self.completion_tokens.unwrap_or(0))
    }
    /// Sum of two usages.
    pub fn add(&self, o: &TokenUsage) -> TokenUsage {
        fn s(a: Option<u32>, b: Option<u32>) -> Option<u32> {
            match (a, b) {
                (None, None) => None,
                (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
            }
        }
        TokenUsage {
            prompt_tokens: s(self.prompt_tokens, o.prompt_tokens),
            completion_tokens: s(self.completion_tokens, o.completion_tokens),
        }
    }
}

/// Provider answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatResponse {
    /// Concatenated answer text (thinking/reasoning parts excluded).
    pub text: String,
    /// Model id as reported by the provider (falls back to the requested one).
    pub model: String,
    pub usage: TokenUsage,
    /// Provider-specific stop/finish reason, as reported.
    pub finish_reason: Option<String>,
    /// Wall-clock latency including retries.
    pub latency: Duration,
    /// HTTP attempts made (1 = no retry).
    pub http_attempts: u32,
}

/// A model offered by a provider.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelInfo {
    /// Provider-side id (what goes into [`ChatRequest::model`]).
    pub id: String,
    pub display_name: Option<String>,
    pub context_tokens: Option<u32>,
    pub max_output_tokens: Option<u32>,
}

impl ModelInfo {
    pub(crate) fn id_only(id: impl Into<String>) -> Self {
        ModelInfo { id: id.into(), display_name: None, context_tokens: None, max_output_tokens: None }
    }
}

/// Result of a connection test (`POST /ai/providers/{id}/test`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConnectionTest {
    pub ok: bool,
    pub detail: String,
    pub latency_ms: u64,
    pub models_found: Option<usize>,
    /// Error class when `ok == false`.
    pub error_kind: Option<&'static str>,
}

/// A configured LLM provider.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    /// Adapter kind.
    fn kind(&self) -> ProviderKind;
    /// Configured display name.
    fn name(&self) -> &str;
    /// Whether the provider runs inside the operator's infrastructure.
    fn is_local(&self) -> bool;
    /// Models offered by the provider.
    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError>;
    /// Execute one chat request (with the configured retries).
    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError>;
    /// Check connectivity and credentials. The default implementation lists
    /// the models, which every supported protocol authenticates.
    async fn test_connection(&self) -> ConnectionTest {
        let start = Instant::now();
        match self.list_models().await {
            Ok(models) => ConnectionTest {
                ok: true,
                detail: format!("connected; {} model(s) available", models.len()),
                latency_ms: start.elapsed().as_millis() as u64,
                models_found: Some(models.len()),
                error_kind: None,
            },
            Err(e) => ConnectionTest {
                ok: false,
                detail: e.to_string(),
                latency_ms: start.elapsed().as_millis() as u64,
                models_found: None,
                error_kind: Some(e.kind()),
            },
        }
    }
}

/// Options for [`build_provider_with`].
#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    /// Backoff policy; `None` = [`RetryPolicy::default`].
    pub retry: Option<RetryPolicy>,
    /// Restrict the addresses the client may connect to. When set, host
    /// names are resolved by a resolver that fails unless **every** resolved
    /// address passes the filter (so the connection only ever goes to
    /// checked addresses, also if DNS changes later), and system proxies are
    /// not used. Address literals are checked before every request.
    /// Link-local and cloud metadata addresses are refused with or without
    /// a filter.
    pub address_filter: Option<fn(std::net::IpAddr) -> bool>,
}

/// Build a provider from its configuration (validates it first).
///
/// Installs rustls' ring crypto provider as the process default if no
/// provider has been installed yet (reqwest is built without one).
pub fn build_provider(cfg: &ProviderConfig) -> Result<Arc<dyn LlmProvider>, LlmError> {
    build_provider_with(cfg, BuildOptions::default())
}

/// [`build_provider`] with explicit options (retry timing, used by tests).
pub fn build_provider_with(cfg: &ProviderConfig, opts: BuildOptions) -> Result<Arc<dyn LlmProvider>, LlmError> {
    cfg.validate()?;
    let core = http::HttpCore::new(cfg, opts.retry.unwrap_or_default(), opts.address_filter)?;
    Ok(match cfg.kind {
        ProviderKind::Anthropic => Arc::new(anthropic::AnthropicProvider::new(core)),
        ProviderKind::Gemini => Arc::new(gemini::GeminiProvider::new(core)),
        ProviderKind::Ollama => Arc::new(ollama::OllamaProvider::new(core)),
        ProviderKind::Custom => Arc::new(custom::CustomProvider::new(core)?),
        k if k.is_openai_like() => Arc::new(openai::OpenAiProvider::new(core)),
        k => return Err(LlmError::Config(format!("no adapter for kind {k}"))),
    })
}
