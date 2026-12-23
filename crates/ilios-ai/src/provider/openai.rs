//! OpenAI Chat Completions protocol: `openai`, `openrouter`, `lmstudio`,
//! `vllm`, `localai`, `openai_compatible`.
//!
//! * `POST {base}/chat/completions` with `model`, `messages`
//!   (`system`/`user`/`assistant`), `temperature`, `max_completion_tokens`
//!   (OpenAI; `max_tokens` is deprecated there) or `max_tokens` (other
//!   servers), optional `response_format: {"type":"json_object"}`.
//! * Answer: `choices[0].message.content`, `choices[0].finish_reason`,
//!   `usage.prompt_tokens` / `usage.completion_tokens`.
//! * Models: `GET {base}/models` → `data[].id`.
//!
//! Settings: `json_mode` (`"json_object"` | `"none"`), `max_tokens_field`
//! (`"max_completion_tokens"` | `"max_tokens"`), `system_role`
//! (`"system"` | `"developer"`), `send_temperature` (bool); OpenRouter:
//! `http_referer`, `app_title`.

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::{Value, json};

use super::http::{HttpCore, join};
use super::{ChatRequest, ChatResponse, LlmProvider, ModelInfo, Role, TokenUsage};
use crate::config::ProviderKind;
use crate::error::{LlmError, classify_status};

pub(crate) struct OpenAiProvider {
    core: HttpCore,
}

impl OpenAiProvider {
    pub fn new(core: HttpCore) -> Self {
        OpenAiProvider { core }
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut h = HeaderMap::new();
        if let Some(k) = self.core.key() {
            h.insert(AUTHORIZATION, HttpCore::secret_header("Bearer ", k)?);
        }
        if self.core.cfg.kind == ProviderKind::OpenRouter {
            if let Some(r) = self.core.cfg.setting_str("http_referer")
                && let Ok(v) = HeaderValue::from_str(&r)
            {
                h.insert("HTTP-Referer", v);
            }
            if let Some(t) = self.core.cfg.setting_str("app_title")
                && let Ok(v) = HeaderValue::from_str(&t)
            {
                h.insert("X-OpenRouter-Title", v);
            }
        }
        Ok(h)
    }

    fn json_mode(&self) -> bool {
        match self.core.cfg.setting_str("json_mode").as_deref() {
            Some("json_object") => true,
            Some(_) => false,
            None => matches!(self.core.cfg.kind, ProviderKind::OpenAi | ProviderKind::OpenRouter | ProviderKind::Vllm),
        }
    }

    fn max_tokens_field(&self) -> String {
        self.core
            .cfg
            .setting_str("max_tokens_field")
            .unwrap_or_else(|| if self.core.cfg.kind == ProviderKind::OpenAi { "max_completion_tokens" } else { "max_tokens" }.to_string())
    }

    pub(crate) fn build_body(&self, req: &ChatRequest) -> Value {
        let system_role = match self.core.cfg.setting_str("system_role").as_deref() {
            Some("developer") => "developer",
            _ => "system",
        };
        let mut messages = Vec::with_capacity(req.messages.len() + 1);
        if !req.system.is_empty() {
            messages.push(json!({"role": system_role, "content": req.system}));
        }
        for m in &req.messages {
            let role = match m.role {
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            messages.push(json!({"role": role, "content": m.content}));
        }
        let mut body = json!({
            "model": req.model,
            "messages": messages,
            "stream": false,
        });
        if let Some(obj) = body.as_object_mut() {
            obj.insert(self.max_tokens_field(), json!(req.max_output_tokens));
            if let Some(t) = req.temperature
                && self.core.cfg.setting_bool("send_temperature").unwrap_or(true)
            {
                obj.insert("temperature".into(), json!(t));
            }
            if req.json_output && self.json_mode() {
                obj.insert("response_format".into(), json!({"type": "json_object"}));
            }
        }
        body
    }
}

/// Remove `<think>…</think>` sections some local reasoning models emit.
pub(crate) fn strip_think(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        match rest.find("<think>") {
            Some(start) => {
                out.push_str(&rest[..start]);
                match rest[start..].find("</think>") {
                    Some(end) => rest = &rest[start + end + "</think>".len()..],
                    None => break,
                }
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn u32_at(v: &Value, ptr: &str) -> Option<u32> {
    v.pointer(ptr).and_then(|x| x.as_u64()).map(|n| n.min(u32::MAX as u64) as u32)
}

#[async_trait]
impl LlmProvider for OpenAiProvider {
    fn kind(&self) -> ProviderKind {
        self.core.cfg.kind
    }
    fn name(&self) -> &str {
        &self.core.cfg.name
    }
    fn is_local(&self) -> bool {
        self.core.cfg.is_local
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError> {
        let ok = self.core.get_json(&join(&self.core.base, "models"), &self.headers()?).await?;
        let data = ok
            .json
            .get("data")
            .and_then(|d| d.as_array())
            .ok_or_else(|| LlmError::InvalidResponse("models response has no data array".into()))?;
        let mut out = Vec::new();
        for m in data {
            let Some(id) = m.get("id").and_then(|x| x.as_str()) else { continue };
            out.push(ModelInfo {
                id: id.to_string(),
                display_name: m.get("name").and_then(|x| x.as_str()).map(|s| s.to_string()),
                context_tokens: u32_at(m, "/context_length")
                    .or_else(|| u32_at(m, "/max_model_len"))
                    .or_else(|| u32_at(m, "/context_window")),
                max_output_tokens: u32_at(m, "/top_provider/max_completion_tokens"),
            });
        }
        Ok(out)
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        let body = self.build_body(req);
        let ok = self.core.post_json(&join(&self.core.base, "chat/completions"), &self.headers()?, &body).await?;
        let v = &ok.json;
        // OpenRouter reports some upstream errors inside a 200 body.
        if v.get("choices").is_none()
            && let Some(err) = v.get("error")
        {
            let code = err.get("code").and_then(|c| c.as_u64()).unwrap_or(502) as u16;
            let msg = err.get("message").and_then(|m| m.as_str()).unwrap_or("provider error");
            tracing::debug!(provider = %self.core.cfg.name, code, answer = %self.core.scrub(msg), "llm provider error");
            return Err(classify_status(code, msg, None, None));
        }
        let choice = v.pointer("/choices/0").ok_or_else(|| LlmError::InvalidResponse("response has no choices".into()))?;
        let finish = choice.get("finish_reason").and_then(|f| f.as_str()).map(|s| s.to_string());
        let content = choice.pointer("/message/content").and_then(|c| c.as_str());
        let text = match content {
            Some(t) => strip_think(t),
            None => {
                if let Some(r) = choice.pointer("/message/refusal").and_then(|r| r.as_str()) {
                    return Err(LlmError::InvalidResponse(format!("model refused: {}", self.core.scrub(r))));
                }
                return Err(LlmError::InvalidResponse(format!("response has no message content (finish_reason {:?})", finish)));
            }
        };
        Ok(ChatResponse {
            text,
            model: v.get("model").and_then(|m| m.as_str()).unwrap_or(&req.model).to_string(),
            usage: TokenUsage {
                prompt_tokens: u32_at(v, "/usage/prompt_tokens"),
                completion_tokens: u32_at(v, "/usage/completion_tokens"),
            },
            finish_reason: finish,
            latency: ok.elapsed,
            http_attempts: ok.attempts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn think_blocks_removed() {
        assert_eq!(strip_think("<think>{a}</think>{\"x\":1}"), "{\"x\":1}");
        assert_eq!(strip_think("no think"), "no think");
        assert_eq!(strip_think("a<think>unterminated"), "a");
    }
}
