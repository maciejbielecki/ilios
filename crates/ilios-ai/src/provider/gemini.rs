//! Google Gemini `generateContent` (REST, v1beta).
//!
//! * `POST {base}/models/{model}:generateContent`, header `x-goog-api-key`
//!   (the key is **never** put into the URL — the `?key=` form shown in some
//!   Google examples would leak it into logs and error messages).
//! * Body: `systemInstruction.parts[].text`, `contents[].role`
//!   (`user`/`model`) + `parts[].text`, `generationConfig.{temperature,
//!   maxOutputTokens, responseMimeType}`.
//! * Answer: `candidates[0].content.parts[].text` (parts with
//!   `thought: true` are skipped), `finishReason`, `promptFeedback.blockReason`,
//!   `usageMetadata.{promptTokenCount, candidatesTokenCount, thoughtsTokenCount}`.
//! * Models: `GET {base}/models?pageSize=…&pageToken=…` → `models[].name`
//!   (`models/{id}`), `inputTokenLimit`, `outputTokenLimit`,
//!   `supportedGenerationMethods`; `nextPageToken`.
//!
//! Settings: `json_mode` (bool, default true → `responseMimeType:
//! application/json`).

use async_trait::async_trait;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};

use super::http::{HttpCore, join};
use super::{ChatRequest, ChatResponse, LlmProvider, ModelInfo, Role, TokenUsage};
use crate::config::ProviderKind;
use crate::error::LlmError;

pub(crate) struct GeminiProvider {
    core: HttpCore,
}

/// Normalize and validate a model id for use as a URL path segment.
fn model_segment(model: &str) -> Result<String, LlmError> {
    let m = model.trim().trim_start_matches("models/");
    if m.is_empty() || !m.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(LlmError::BadRequest(format!("invalid Gemini model id {model:?}")));
    }
    Ok(m.to_string())
}

impl GeminiProvider {
    pub fn new(core: HttpCore) -> Self {
        GeminiProvider { core }
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut h = HeaderMap::new();
        if let Some(k) = self.core.key() {
            h.insert("x-goog-api-key", HttpCore::secret_header("", k)?);
        }
        Ok(h)
    }

    pub(crate) fn build_body(&self, req: &ChatRequest) -> Value {
        let contents: Vec<Value> = req
            .messages
            .iter()
            .map(|m| {
                let role = match m.role {
                    Role::User => "user",
                    Role::Assistant => "model",
                };
                json!({"role": role, "parts": [{"text": m.content}]})
            })
            .collect();
        let mut generation = json!({"maxOutputTokens": req.max_output_tokens});
        if let Some(obj) = generation.as_object_mut() {
            if let Some(t) = req.temperature {
                obj.insert("temperature".into(), json!(t));
            }
            if req.json_output && self.core.cfg.setting_bool("json_mode").unwrap_or(true) {
                obj.insert("responseMimeType".into(), json!("application/json"));
            }
        }
        let mut body = json!({"contents": contents, "generationConfig": generation});
        if !req.system.is_empty()
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("systemInstruction".into(), json!({"parts": [{"text": req.system}]}));
        }
        body
    }
}

#[async_trait]
impl LlmProvider for GeminiProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Gemini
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
        let mut token: Option<String> = None;
        for _page in 0..50 {
            let mut url =
                url::Url::parse(&join(&self.core.base, "models")).map_err(|e| LlmError::Config(format!("invalid base_url: {e}")))?;
            url.query_pairs_mut().append_pair("pageSize", "1000");
            if let Some(t) = &token {
                url.query_pairs_mut().append_pair("pageToken", t);
            }
            let ok = self.core.get_json(url.as_str(), &headers).await?;
            let models = ok.json.get("models").and_then(|d| d.as_array()).cloned().unwrap_or_default();
            for m in &models {
                let Some(name) = m.get("name").and_then(|x| x.as_str()) else { continue };
                if let Some(methods) = m.get("supportedGenerationMethods").and_then(|x| x.as_array())
                    && !methods.iter().any(|x| x.as_str() == Some("generateContent"))
                {
                    continue;
                }
                out.push(ModelInfo {
                    id: name.trim_start_matches("models/").to_string(),
                    display_name: m.get("displayName").and_then(|x| x.as_str()).map(|s| s.to_string()),
                    context_tokens: m.get("inputTokenLimit").and_then(|x| x.as_u64()).map(|n| n as u32),
                    max_output_tokens: m.get("outputTokenLimit").and_then(|x| x.as_u64()).map(|n| n as u32),
                });
            }
            token = ok.json.get("nextPageToken").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
            if token.is_none() {
                break;
            }
        }
        Ok(out)
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        let model = model_segment(&req.model)?;
        let url = join(&self.core.base, &format!("models/{model}:generateContent"));
        let body = self.build_body(req);
        let ok = self.core.post_json(&url, &self.headers()?, &body).await?;
        let v = &ok.json;
        if let Some(reason) = v.pointer("/promptFeedback/blockReason").and_then(|r| r.as_str()) {
            return Err(LlmError::InvalidResponse(format!("prompt blocked by provider safety filter: {reason}")));
        }
        let cand = v.pointer("/candidates/0").ok_or_else(|| LlmError::InvalidResponse("response has no candidates".into()))?;
        let finish = cand.get("finishReason").and_then(|f| f.as_str()).map(|s| s.to_string());
        let parts = cand.pointer("/content/parts").and_then(|p| p.as_array()).cloned().unwrap_or_default();
        let text: String = parts
            .iter()
            .filter(|p| !p.get("thought").and_then(|t| t.as_bool()).unwrap_or(false))
            .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
            .collect();
        if text.is_empty() {
            return Err(LlmError::InvalidResponse(format!("candidate has no text (finishReason {finish:?})")));
        }
        let prompt = v.pointer("/usageMetadata/promptTokenCount").and_then(|x| x.as_u64());
        let cand_tokens = v.pointer("/usageMetadata/candidatesTokenCount").and_then(|x| x.as_u64());
        let thoughts = v.pointer("/usageMetadata/thoughtsTokenCount").and_then(|x| x.as_u64());
        let completion = match (cand_tokens, thoughts) {
            (None, None) => None,
            (a, b) => Some((a.unwrap_or(0) + b.unwrap_or(0)) as u32),
        };
        Ok(ChatResponse {
            text,
            model: v.get("modelVersion").and_then(|m| m.as_str()).unwrap_or(&req.model).to_string(),
            usage: TokenUsage { prompt_tokens: prompt.map(|n| n as u32), completion_tokens: completion },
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
    fn model_segment_validation() {
        assert_eq!(model_segment("models/gemini-x-1.5").ok().as_deref(), Some("gemini-x-1.5"));
        assert!(model_segment("../../x").is_err());
        assert!(model_segment("a?key=1").is_err());
    }
}
