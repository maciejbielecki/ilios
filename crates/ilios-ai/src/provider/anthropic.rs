//! Anthropic Messages API (raw HTTP; followed the `claude-api` skill, API
//! version `2026-10-21`).
//!
//! * `POST {base}/messages`, headers `x-api-key`, `anthropic-version`,
//!   body `{model, max_tokens, system, messages:[{role, content}]}`.
//! * On API version `2026-10-21` a request carrying `temperature` / `top_p` /
//!   `top_k` is rejected with HTTP 400, so `temperature` is only sent when
//!   the admin pins an older `anthropic_version` **and** sets
//!   `send_temperature: true`.
//! * Answer: `content[]` blocks; only `type == "text"` blocks are used
//!   (`thinking` blocks are ignored). `stop_reason == "refusal"` is an error.
//!   Usage: `usage.input_tokens` / `usage.output_tokens`.
//! * Models: `GET {base}/models?limit=…&after_id=…` → `data[].id`,
//!   `display_name`, `max_input_tokens`, `max_tokens`; `has_more`, `last_id`.
//!
//! Settings: `anthropic_version` (default `2026-10-21`), `effort`
//! (`low`…`max`, sent as `output_config.effort`), `send_temperature`.

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::http::{HttpCore, join};
use super::{ChatRequest, ChatResponse, LlmProvider, ModelInfo, Role, TokenUsage};
use crate::config::ProviderKind;
use crate::error::LlmError;

/// API version sent by default.
pub const ANTHROPIC_API_VERSION: &str = "2026-10-21";

pub(crate) struct AnthropicProvider {
    core: HttpCore,
}

impl AnthropicProvider {
    pub fn new(core: HttpCore) -> Self {
        AnthropicProvider { core }
    }

    fn version(&self) -> String {
        self.core.cfg.setting_str("anthropic_version").unwrap_or_else(|| ANTHROPIC_API_VERSION.to_string())
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut h = HeaderMap::new();
        if let Some(k) = self.core.key() {
            h.insert("x-api-key", HttpCore::secret_header("", k)?);
        }
        let v = HeaderValue::from_str(&self.version()).map_err(|_| LlmError::Config("invalid anthropic_version".into()))?;
        h.insert("anthropic-version", v);
        Ok(h)
    }

    pub(crate) fn build_body(&self, req: &ChatRequest) -> Value {
        let messages: Vec<Value> = req
            .messages
            .iter()
            .map(|m| {
                let role = match m.role {
                    Role::User => "user",
                    Role::Assistant => "assistant",
                };
                json!({"role": role, "content": m.content})
            })
            .collect();
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_output_tokens,
            "messages": messages,
        });
        if let Some(obj) = body.as_object_mut() {
            if !req.system.is_empty() {
                obj.insert("system".into(), json!(req.system));
            }
            let version = self.version();
            let legacy = version.as_str() < ANTHROPIC_API_VERSION;
            if legacy
                && self.core.cfg.setting_bool("send_temperature").unwrap_or(false)
                && let Some(t) = req.temperature
            {
                obj.insert("temperature".into(), json!(t));
            }
            if let Some(effort) = self.core.cfg.setting_str("effort") {
                obj.insert("output_config".into(), json!({"effort": effort}));
            }
        }
        body
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }
    fn name(&self) -> &str {
        &self.core.cfg.name
    }
    fn is_local(&self) -> bool {
        self.core.cfg.is_local
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError> {
        let headers = self.headers()?;
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        for _page in 0..50 {
            let mut url =
                url::Url::parse(&join(&self.core.base, "models")).map_err(|e| LlmError::Config(format!("invalid base_url: {e}")))?;
            url.query_pairs_mut().append_pair("limit", "100");
            if let Some(a) = &after {
                url.query_pairs_mut().append_pair("after_id", a);
            }
            let ok = self.core.get_json(url.as_str(), &headers).await?;
            let data = ok
                .json
                .get("data")
                .and_then(|d| d.as_array())
                .ok_or_else(|| LlmError::InvalidResponse("models response has no data array".into()))?;
            for m in data {
                let Some(id) = m.get("id").and_then(|x| x.as_str()) else { continue };
                out.push(ModelInfo {
                    id: id.to_string(),
                    display_name: m.get("display_name").and_then(|x| x.as_str()).map(|s| s.to_string()),
                    context_tokens: m.get("max_input_tokens").and_then(|x| x.as_u64()).map(|n| n as u32),
                    max_output_tokens: m.get("max_tokens").and_then(|x| x.as_u64()).map(|n| n as u32),
                });
            }
            let more = ok.json.get("has_more").and_then(|x| x.as_bool()).unwrap_or(false);
            after = ok.json.get("last_id").and_then(|x| x.as_str()).map(|s| s.to_string());
            if !more || after.is_none() {
                break;
            }
        }
        Ok(out)
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        let body = self.build_body(req);
        let ok = self.core.post_json(&join(&self.core.base, "messages"), &self.headers()?, &body).await?;
        let v = &ok.json;
        let stop = v.get("stop_reason").and_then(|s| s.as_str()).map(|s| s.to_string());
        if stop.as_deref() == Some("refusal") {
            return Err(LlmError::InvalidResponse("model refused the request (stop_reason=refusal)".into()));
        }
        let blocks =
            v.get("content").and_then(|c| c.as_array()).ok_or_else(|| LlmError::InvalidResponse("response has no content array".into()))?;
        let text: Vec<&str> = blocks
            .iter()
            .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
            .filter_map(|b| b.get("text").and_then(|t| t.as_str()))
            .collect();
        if text.is_empty() {
            return Err(LlmError::InvalidResponse(format!("response has no text block (stop_reason {stop:?})")));
        }
        Ok(ChatResponse {
            text: text.join(""),
            model: v.get("model").and_then(|m| m.as_str()).unwrap_or(&req.model).to_string(),
            usage: TokenUsage {
                prompt_tokens: v.pointer("/usage/input_tokens").and_then(|x| x.as_u64()).map(|n| n as u32),
                completion_tokens: v.pointer("/usage/output_tokens").and_then(|x| x.as_u64()).map(|n| n as u32),
            },
            finish_reason: stop,
            latency: ok.elapsed,
            http_attempts: ok.attempts,
        })
    }
}
