//! Admin-defined adapter.
//!
//! `base_url` is the full endpoint URL (POST). Settings:
//!
//! | key | meaning |
//! |---|---|
//! | `request_template` | JSON object (required). String values may contain the placeholders `{{model}}`, `{{system}}`, `{{prompt}}`, `{{temperature}}`, `{{max_tokens}}`, `{{messages}}`. A string that is exactly one placeholder is replaced by the typed JSON value (number, `null`, array for `{{messages}}`); placeholders inside longer strings are replaced textually. Substitution happens on the parsed JSON tree, so evidence can never break out of its string. |
//! | `response_text_pointer` | JSON pointer (RFC 6901) to the answer text, e.g. `/choices/0/message/content` (required) |
//! | `prompt_tokens_pointer`, `completion_tokens_pointer` | JSON pointers to token counts (optional) |
//! | `api_key_header` / `api_key_prefix` | where the API key goes (default `Authorization` / `Bearer `) |
//! | `models_url`, `models_pointer`, `model_id_field` | optional model listing: GET URL, pointer to the array (default `/data`), id field (default `id`) |
//! | `test_model` | model used by `test_connection` when there is no `models_url` |

use std::time::Instant;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName};
use serde_json::{Value, json};

use super::http::HttpCore;
use super::{ChatRequest, ChatResponse, ConnectionTest, LlmProvider, ModelInfo, Role, TokenUsage};
use crate::config::{ProviderConfig, ProviderKind};
use crate::error::LlmError;

const PLACEHOLDERS: [&str; 6] = ["{{model}}", "{{system}}", "{{prompt}}", "{{temperature}}", "{{max_tokens}}", "{{messages}}"];

/// Parsed and validated custom adapter settings.
#[derive(Debug, Clone)]
pub struct CustomSettings {
    pub request_template: Value,
    pub response_text_pointer: String,
    pub prompt_tokens_pointer: Option<String>,
    pub completion_tokens_pointer: Option<String>,
    pub api_key_header: String,
    pub api_key_prefix: String,
    pub models_url: Option<String>,
    pub models_pointer: String,
    pub model_id_field: String,
    pub test_model: Option<String>,
}

fn pointer_setting(cfg: &ProviderConfig, key: &str) -> Result<Option<String>, LlmError> {
    match cfg.setting_str(key) {
        Some(p) if p.starts_with('/') => Ok(Some(p)),
        Some(p) => Err(LlmError::Config(format!("{key} must be a JSON pointer starting with '/', got {p:?}"))),
        None => Ok(None),
    }
}

fn template_mentions(v: &Value, needle: &str) -> bool {
    match v {
        Value::String(s) => s.contains(needle),
        Value::Array(a) => a.iter().any(|x| template_mentions(x, needle)),
        Value::Object(o) => o.values().any(|x| template_mentions(x, needle)),
        _ => false,
    }
}

impl CustomSettings {
    /// Parse and validate the custom settings of a provider config.
    pub fn from_config(cfg: &ProviderConfig) -> Result<Self, LlmError> {
        let tpl = cfg
            .settings
            .get("request_template")
            .cloned()
            .ok_or_else(|| LlmError::Config("custom: settings.request_template is required".into()))?;
        if !tpl.is_object() {
            return Err(LlmError::Config("custom: request_template must be a JSON object".into()));
        }
        if !template_mentions(&tpl, "{{prompt}}") && !template_mentions(&tpl, "{{messages}}") {
            return Err(LlmError::Config("custom: request_template must use {{prompt}} or {{messages}}".into()));
        }
        let response_text_pointer = pointer_setting(cfg, "response_text_pointer")?
            .ok_or_else(|| LlmError::Config("custom: settings.response_text_pointer is required".into()))?;
        let api_key_header = cfg.setting_str("api_key_header").unwrap_or_else(|| "Authorization".into());
        HeaderName::from_bytes(api_key_header.as_bytes()).map_err(|_| LlmError::Config("custom: invalid api_key_header".into()))?;
        crate::config::check_header_allowed(&api_key_header)?;
        let models_url = cfg.setting_str("models_url");
        if let Some(u) = &models_url {
            let parsed = url::Url::parse(u).map_err(|e| LlmError::Config(format!("custom: invalid models_url: {e}")))?;
            if !matches!(parsed.scheme(), "http" | "https") || !parsed.username().is_empty() || parsed.password().is_some() {
                return Err(LlmError::Config("custom: models_url must be http(s) without credentials".into()));
            }
            // It receives the API key too, and only the base URL is checked for locality.
            if Some(parsed.origin().ascii_serialization()) != cfg.origin() {
                return Err(LlmError::Config("custom: models_url must have the same scheme, host and port as base_url".into()));
            }
        }
        Ok(CustomSettings {
            request_template: tpl,
            response_text_pointer,
            prompt_tokens_pointer: pointer_setting(cfg, "prompt_tokens_pointer")?,
            completion_tokens_pointer: pointer_setting(cfg, "completion_tokens_pointer")?,
            api_key_header,
            api_key_prefix: cfg
                .settings
                .get("api_key_prefix")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "Bearer ".into()),
            models_url,
            models_pointer: pointer_setting(cfg, "models_pointer")?.unwrap_or_else(|| "/data".into()),
            model_id_field: cfg.setting_str("model_id_field").unwrap_or_else(|| "id".into()),
            test_model: cfg.setting_str("test_model"),
        })
    }
}

/// Render the request template for a chat request.
pub(crate) fn render_template(tpl: &Value, req: &ChatRequest) -> Value {
    let prompt = if req.messages.len() == 1 {
        req.messages[0].content.clone()
    } else {
        req.messages
            .iter()
            .map(|m| {
                let r = match m.role {
                    Role::User => "USER",
                    Role::Assistant => "ASSISTANT",
                };
                format!("{r}:\n{}", m.content)
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    };
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|m| json!({"role": match m.role { Role::User => "user", Role::Assistant => "assistant" }, "content": m.content}))
        .collect();
    let typed = |ph: &str| -> Option<Value> {
        match ph {
            "{{model}}" => Some(json!(req.model)),
            "{{system}}" => Some(json!(req.system)),
            "{{prompt}}" => Some(json!(prompt)),
            "{{temperature}}" => Some(req.temperature.map(|t| json!(t)).unwrap_or(Value::Null)),
            "{{max_tokens}}" => Some(json!(req.max_output_tokens)),
            "{{messages}}" => Some(Value::Array(messages.clone())),
            _ => None,
        }
    };
    let textual = |ph: &str| -> String {
        match ph {
            "{{model}}" => req.model.clone(),
            "{{system}}" => req.system.clone(),
            "{{prompt}}" => prompt.clone(),
            "{{temperature}}" => req.temperature.map(|t| t.to_string()).unwrap_or_default(),
            "{{max_tokens}}" => req.max_output_tokens.to_string(),
            "{{messages}}" => Value::Array(messages.clone()).to_string(),
            _ => String::new(),
        }
    };
    fn walk(v: &Value, typed: &dyn Fn(&str) -> Option<Value>, textual: &dyn Fn(&str) -> String) -> Value {
        match v {
            Value::String(s) => {
                if let Some(t) = typed(s.as_str()) {
                    return t;
                }
                // Single left-to-right pass so substituted text (which may
                // contain "{{…}}" from untrusted evidence) is never re-expanded.
                let mut out = String::with_capacity(s.len());
                let mut rest = s.as_str();
                'outer: while !rest.is_empty() {
                    for ph in PLACEHOLDERS {
                        if rest.starts_with(ph) {
                            out.push_str(&textual(ph));
                            rest = &rest[ph.len()..];
                            continue 'outer;
                        }
                    }
                    let ch = rest.chars().next().unwrap_or(' ');
                    out.push(ch);
                    rest = &rest[ch.len_utf8()..];
                }
                Value::String(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| walk(x, typed, textual)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), walk(x, typed, textual))).collect()),
            other => other.clone(),
        }
    }
    walk(tpl, &typed, &textual)
}

pub(crate) struct CustomProvider {
    core: HttpCore,
    settings: CustomSettings,
}

impl CustomProvider {
    pub fn new(core: HttpCore) -> Result<Self, LlmError> {
        let settings = CustomSettings::from_config(&core.cfg)?;
        Ok(CustomProvider { core, settings })
    }

    fn headers(&self) -> Result<HeaderMap, LlmError> {
        let mut h = HeaderMap::new();
        if let Some(k) = self.core.key() {
            let name = HeaderName::from_bytes(self.settings.api_key_header.as_bytes())
                .map_err(|_| LlmError::Config("custom: invalid api_key_header".into()))?;
            h.insert(name, HttpCore::secret_header(&self.settings.api_key_prefix, k)?);
        }
        Ok(h)
    }
}

fn u32_ptr(v: &Value, p: &Option<String>) -> Option<u32> {
    p.as_ref().and_then(|p| v.pointer(p)).and_then(|x| x.as_u64()).map(|n| n.min(u32::MAX as u64) as u32)
}

#[async_trait]
impl LlmProvider for CustomProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Custom
    }
    fn name(&self) -> &str {
        &self.core.cfg.name
    }
    fn is_local(&self) -> bool {
        self.core.cfg.is_local
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, LlmError> {
        let Some(url) = &self.settings.models_url else {
            return Err(LlmError::Config("custom adapter has no models_url; model listing is not configured".into()));
        };
        let ok = self.core.get_json(url, &self.headers()?).await?;
        let arr = ok
            .json
            .pointer(&self.settings.models_pointer)
            .and_then(|a| a.as_array())
            .ok_or_else(|| LlmError::InvalidResponse(format!("no array at {}", self.settings.models_pointer)))?;
        Ok(arr
            .iter()
            .filter_map(|m| m.get(&self.settings.model_id_field).and_then(|x| x.as_str()).or_else(|| m.as_str()))
            .map(ModelInfo::id_only)
            .collect())
    }

    async fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
        let body = render_template(&self.settings.request_template, req);
        let ok = self.core.post_json(&self.core.base, &self.headers()?, &body).await?;
        let v = &ok.json;
        let text = v
            .pointer(&self.settings.response_text_pointer)
            .and_then(|t| t.as_str())
            .ok_or_else(|| LlmError::InvalidResponse(format!("no string at {}", self.settings.response_text_pointer)))?;
        Ok(ChatResponse {
            text: text.to_string(),
            model: req.model.clone(),
            usage: TokenUsage {
                prompt_tokens: u32_ptr(v, &self.settings.prompt_tokens_pointer),
                completion_tokens: u32_ptr(v, &self.settings.completion_tokens_pointer),
            },
            finish_reason: None,
            latency: ok.elapsed,
            http_attempts: ok.attempts,
        })
    }

    async fn test_connection(&self) -> ConnectionTest {
        let start = Instant::now();
        let result = if self.settings.models_url.is_some() {
            self.list_models().await.map(|m| (format!("connected; {} model(s) available", m.len()), Some(m.len())))
        } else if let Some(model) = &self.settings.test_model {
            let mut req = ChatRequest::new(model.clone(), "Reply with the single word OK.", "ping");
            req.max_output_tokens = 16;
            self.chat(&req).await.map(|_| ("connected; test request answered".to_string(), None))
        } else {
            Err(LlmError::Config("custom adapter: set settings.models_url or settings.test_model to enable connection tests".into()))
        };
        match result {
            Ok((detail, n)) => {
                ConnectionTest { ok: true, detail, latency_ms: start.elapsed().as_millis() as u64, models_found: n, error_kind: None }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_rendering_is_typed_and_injection_safe() {
        let tpl = json!({
            "model": "{{model}}",
            "input": {"sys": "{{system}}", "text": "Q: {{prompt}}"},
            "params": {"temperature": "{{temperature}}", "max_new_tokens": "{{max_tokens}}"}
        });
        let mut req = ChatRequest::new("m1", "sys", "evil \"}{{model}}");
        req.temperature = Some(0.5);
        req.max_output_tokens = 99;
        let out = render_template(&tpl, &req);
        assert_eq!(out["model"], "m1");
        assert_eq!(out["params"]["temperature"], 0.5);
        assert_eq!(out["params"]["max_new_tokens"], 99);
        // evidence containing a placeholder is not re-expanded
        assert_eq!(out["input"]["text"], "Q: evil \"}{{model}}");
    }
}
