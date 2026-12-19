//! Ollama native API.
//!
//! * `POST {base}/api/chat` with `{model, messages:[{role, content}],
//!   stream:false, format:"json", options:{temperature, num_predict,
//!   num_ctx}, think}`.
//! * Answer: `message.content` (`message.thinking` ignored), `done_reason`,
//!   `prompt_eval_count`, `eval_count`. Errors: `{"error": "..."}`.
//! * Models: `GET {base}/api/tags` → `models[].name`.
//!
//! `options.num_ctx` is the provider setting `num_ctx` when present, otherwise
//! the context window the prompt was sized for (`ChatRequest::context_tokens`).
//! Ollama cuts a prompt that exceeds its window without reporting it, and its
//! own default window (4096 tokens on an 8 GB GPU) is smaller than an incident
//! prompt.
//!
//! Settings: `json_mode` (bool, default true), `num_ctx` (u64),
//! `think` (bool), `keep_alive` (string, e.g. `"5m"`). An API key, when
//! configured, is sent as `Authorization: Bearer` (for reverse proxies).

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, HeaderMap};
use serde_json::{Value, json};

use super::http::{HttpCore, join};
use super::openai::strip_think;
use super::{ChatRequest, ChatResponse, LlmProvider, ModelInfo, Role, TokenUsage};
use crate::config::ProviderKind;
use crate::error::LlmError;

pub(crate) struct OllamaProvider {
    core: HttpCore,
}

impl OllamaProvider {
    pub fn new(core: HttpCore) -> Self {
        OllamaProvider { core }
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut h = HeaderMap::new();
        if let Some(k) = self.core.key() {
            h.insert(AUTHORIZATION, HttpCore::secret_header("Bearer ", k)?);
        }
        Ok(h)
    }

    pub(crate) fn build_body(&self, req: &ChatRequest) -> Value {
        let mut messages = Vec::with_capacity(req.messages.len() + 1);
        if !req.system.is_empty() {
            messages.push(json!({"role": "system", "content": req.system}));
        }
        for m in &req.messages {
            let role = match m.role {
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            messages.push(json!({"role": role, "content": m.content}));
        }
        let mut options = json!({"num_predict": req.max_output_tokens});
        if let Some(o) = options.as_object_mut() {
            if let Some(t) = req.temperature {
                o.insert("temperature".into(), json!(t));
            }
            if let Some(n) = self.core.cfg.setting_u64("num_ctx").or(req.context_tokens.map(u64::from)) {
                o.insert("num_ctx".into(), json!(n));
            }
        }
        let mut body = json!({
            "model": req.model,
            "messages": messages,
            "stream": false,
            "options": options,
        });
        if let Some(b) = body.as_object_mut() {
            if req.json_output && self.core.cfg.setting_bool("json_mode").unwrap_or(true) {
                b.insert("format".into(), json!("json"));
            }
            if let Some(t) = self.core.cfg.setting_bool("think") {
                b.insert("think".into(), json!(t));
            }
            if let Some(k) = self.core.cfg.setting_str("keep_alive") {
                b.insert("keep_alive".into(), json!(k));
            }
        }
        body
    }
}

#[async_trait]
impl LlmProvider for OllamaProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }
    fn name(&self) -> &str {
        &self.core.cfg.name
    }
    fn is_local(&self) -> bool {
        self.core.cfg.is_local
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError> {
        let ok = self.core.get_json(&join(&self.core.base, "api/tags"), &self.headers()?).await?;
        let models = ok
            .json
            .get("models")
            .and_then(|m| m.as_array())
            .ok_or_else(|| LlmError::InvalidResponse("tags response has no models array".into()))?;
        Ok(models
            .iter()
            .filter_map(|m| m.get("name").or_else(|| m.get("model")).and_then(|n| n.as_str()))
            .map(ModelInfo::id_only)
            .collect())
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        let body = self.build_body(req);
        let ok = self.core.post_json(&join(&self.core.base, "api/chat"), &self.headers()?, &body).await?;
        let v = &ok.json;
        if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
            return Err(LlmError::InvalidResponse(self.core.scrub(e)));
        }
        let text = v
            .pointer("/message/content")
            .and_then(|c| c.as_str())
            .ok_or_else(|| LlmError::InvalidResponse("response has no message.content".into()))?;
        Ok(ChatResponse {
            text: strip_think(text),
            model: v.get("model").and_then(|m| m.as_str()).unwrap_or(&req.model).to_string(),
            usage: TokenUsage {
                prompt_tokens: v.get("prompt_eval_count").and_then(|x| x.as_u64()).map(|n| n as u32),
                completion_tokens: v.get("eval_count").and_then(|x| x.as_u64()).map(|n| n as u32),
            },
            finish_reason: v.get("done_reason").and_then(|d| d.as_str()).map(|s| s.to_string()),
            latency: ok.elapsed,
            http_attempts: ok.attempts,
        })
    }
}
