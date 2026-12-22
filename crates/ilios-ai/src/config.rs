//! Provider configuration and the static provider catalog.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::LlmError;
use crate::secret::SecretString;

/// Supported provider adapters. Values match `llm_providers.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderKind {
    #[serde(rename = "openai")]
    OpenAi,
    #[serde(rename = "anthropic")]
    Anthropic,
    #[serde(rename = "openrouter")]
    OpenRouter,
    #[serde(rename = "gemini")]
    Gemini,
    #[serde(rename = "ollama")]
    Ollama,
    #[serde(rename = "lmstudio")]
    LmStudio,
    #[serde(rename = "vllm")]
    Vllm,
    #[serde(rename = "localai")]
    LocalAi,
    #[serde(rename = "openai_compatible")]
    OpenAiCompatible,
    #[serde(rename = "custom")]
    Custom,
}

impl ProviderKind {
    /// All kinds, in catalog order.
    pub const ALL: [ProviderKind; 10] = [
        ProviderKind::OpenAi,
        ProviderKind::Anthropic,
        ProviderKind::OpenRouter,
        ProviderKind::Gemini,
        ProviderKind::Ollama,
        ProviderKind::LmStudio,
        ProviderKind::Vllm,
        ProviderKind::LocalAi,
        ProviderKind::OpenAiCompatible,
        ProviderKind::Custom,
    ];

    /// Wire name (`llm_providers.kind`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ProviderKind::OpenAi => "openai",
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::OpenRouter => "openrouter",
            ProviderKind::Gemini => "gemini",
            ProviderKind::Ollama => "ollama",
            ProviderKind::LmStudio => "lmstudio",
            ProviderKind::Vllm => "vllm",
            ProviderKind::LocalAi => "localai",
            ProviderKind::OpenAiCompatible => "openai_compatible",
            ProviderKind::Custom => "custom",
        }
    }

    /// Catalog entry for this kind.
    pub fn info(self) -> ProviderKindInfo {
        let (label, url, key, local, notes): (&str, &str, bool, bool, &str) = match self {
            ProviderKind::OpenAi => (
                "OpenAI",
                "https://api.openai.com/v1",
                true,
                false,
                "Chat Completions API (POST /chat/completions) with JSON mode; models via GET /models.",
            ),
            ProviderKind::Anthropic => (
                "Anthropic (Claude)",
                "https://api.anthropic.com/v1",
                true,
                false,
                "Messages API (POST /messages, anthropic-version 2026-10-21); models via GET /models.",
            ),
            ProviderKind::OpenRouter => (
                "OpenRouter",
                "https://openrouter.ai/api/v1",
                true,
                false,
                "OpenAI-compatible; optional settings http_referer / app_title for app attribution.",
            ),
            ProviderKind::Gemini => (
                "Google Gemini",
                "https://generativelanguage.googleapis.com/v1beta",
                true,
                false,
                "generateContent API; key sent in the x-goog-api-key header (never in the URL).",
            ),
            ProviderKind::Ollama => {
                ("Ollama", "http://127.0.0.1:11434", false, true, "Native API: POST /api/chat (format=json), models via GET /api/tags.")
            }
            ProviderKind::LmStudio => (
                "LM Studio",
                "http://127.0.0.1:1234/v1",
                false,
                true,
                "OpenAI-compatible local server. JSON mode is off by default (LM Studio documents json_schema only).",
            ),
            ProviderKind::Vllm => (
                "vLLM",
                "http://127.0.0.1:8000/v1",
                false,
                true,
                "OpenAI-compatible server; API key only if the server was started with --api-key.",
            ),
            ProviderKind::LocalAi => ("LocalAI", "http://127.0.0.1:8080/v1", false, true, "OpenAI-compatible server; API key optional."),
            ProviderKind::OpenAiCompatible => (
                "OpenAI-compatible (generic)",
                "",
                false,
                false,
                "Any server speaking the OpenAI Chat Completions protocol; base URL required (…/v1). Models via GET /models.",
            ),
            ProviderKind::Custom => (
                "Custom adapter",
                "",
                false,
                false,
                "Admin-defined: endpoint URL, headers, JSON request template with {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} placeholders, JSON pointers for answer text and token usage.",
            ),
        };
        ProviderKindInfo { kind: self, label, default_base_url: url, needs_api_key: key, is_local_default: local, notes }
    }

    /// Whether the adapter speaks the OpenAI Chat Completions protocol.
    pub const fn is_openai_like(self) -> bool {
        matches!(
            self,
            ProviderKind::OpenAi
                | ProviderKind::OpenRouter
                | ProviderKind::LmStudio
                | ProviderKind::Vllm
                | ProviderKind::LocalAi
                | ProviderKind::OpenAiCompatible
        )
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderKind {
    type Err = LlmError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let l = s.trim().to_ascii_lowercase();
        ProviderKind::ALL.iter().copied().find(|k| k.as_str() == l).ok_or_else(|| LlmError::Config(format!("unknown provider kind {s:?}")))
    }
}

/// Static catalog entry (`GET /ai/provider-kinds`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderKindInfo {
    pub kind: ProviderKind,
    pub label: &'static str,
    /// Empty when the admin must supply a URL.
    pub default_base_url: &'static str,
    pub needs_api_key: bool,
    pub is_local_default: bool,
    pub notes: &'static str,
}

/// The static provider catalog the UI needs.
pub fn provider_kinds() -> Vec<ProviderKindInfo> {
    ProviderKind::ALL.iter().map(|k| k.info()).collect()
}

fn default_timeout() -> u64 {
    60
}
fn default_retries() -> u32 {
    2
}
fn default_settings() -> serde_json::Value {
    serde_json::json!({})
}

/// Configuration of one provider instance (one row of `llm_providers`).
///
/// `api_key` is never serialized (the type does not implement `Serialize`
/// and the field is skipped) and `Debug` masks it and all header values.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    /// Admin-chosen display name (unique).
    pub name: String,
    /// Empty = the kind's default (see [`ProviderKindInfo::default_base_url`]).
    /// For `custom` this is the full endpoint URL.
    #[serde(default)]
    pub base_url: String,
    #[serde(default, skip_serializing)]
    pub api_key: Option<SecretString>,
    /// Extra HTTP headers sent with every request (values may be secret;
    /// they are masked in `Debug`).
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_retries")]
    pub max_retries: u32,
    /// True = runs inside the operator's infrastructure. Only local providers
    /// are used in local-only mode, and they get the "local" data policy.
    #[serde(default)]
    pub is_local: bool,
    /// Kind-specific options (see the module docs / `ai_modules()` schemas).
    #[serde(default = "default_settings")]
    pub settings: serde_json::Value,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<&String> = self.extra_headers.keys().collect();
        f.debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "***"))
            .field("extra_headers(names)", &headers)
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .field("is_local", &self.is_local)
            .field("settings", &self.settings)
            .finish()
    }
}

/// Upper bounds accepted by [`ProviderConfig::validate`].
pub const MAX_TIMEOUT_SECS: u64 = 900;
pub const MAX_RETRIES: u32 = 10;

/// Host and port of an `http(s)` URL as the HTTP client reads them. A second
/// URL parser could disagree about which part of a crafted URL is the host.
pub fn url_host_port(url: &str) -> Option<(String, u16)> {
    let u = url::Url::parse(url).ok().filter(|u| matches!(u.scheme(), "http" | "https"))?;
    let host = u.host_str()?.trim_start_matches('[').trim_end_matches(']').to_string();
    Some((host, u.port_or_known_default()?)).filter(|(h, _)| !h.is_empty())
}

/// Refuse header names an administrator never needs for an LLM API: they
/// describe the connection itself (request smuggling, virtual host tricks) or
/// unlock cloud metadata services.
pub(crate) fn check_header_allowed(name: &str) -> Result<(), LlmError> {
    const CONNECTION: [&str; 14] = [
        "connection",
        "content-encoding",
        "content-length",
        "expect",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "via",
    ];
    let n = name.trim().to_ascii_lowercase();
    let metadata = matches!(n.as_str(), "metadata" | "metadata-flavor" | "x-google-metadata-request")
        || n.starts_with("x-aws-ec2-metadata")
        || n.starts_with("x-metadata-token");
    if metadata || CONNECTION.contains(&n.as_str()) {
        return Err(LlmError::Config(format!(
            "header {name:?} is not allowed: it is set by the HTTP client or addresses a metadata service"
        )));
    }
    Ok(())
}

impl ProviderConfig {
    /// New config with the kind's defaults (base URL, locality).
    pub fn new(kind: ProviderKind, name: impl Into<String>) -> Self {
        let info = kind.info();
        ProviderConfig {
            kind,
            name: name.into(),
            base_url: info.default_base_url.to_string(),
            api_key: None,
            extra_headers: BTreeMap::new(),
            timeout_secs: default_timeout(),
            max_retries: default_retries(),
            is_local: info.is_local_default,
            settings: default_settings(),
        }
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }
    pub fn with_api_key(mut self, key: impl Into<SecretString>) -> Self {
        self.api_key = Some(key.into());
        self
    }
    pub fn with_local(mut self, local: bool) -> Self {
        self.is_local = local;
        self
    }
    pub fn with_settings(mut self, settings: serde_json::Value) -> Self {
        self.settings = settings;
        self
    }
    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }
    pub fn with_retries(mut self, n: u32) -> Self {
        self.max_retries = n;
        self
    }
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.insert(name.into(), value.into());
        self
    }

    /// Base URL actually used: the configured one or the kind's default,
    /// without trailing slash.
    pub fn effective_base_url(&self) -> String {
        let b = if self.base_url.trim().is_empty() { self.kind.info().default_base_url } else { self.base_url.trim() };
        b.trim_end_matches('/').to_string()
    }

    /// Scheme, host and port the API key and the extra headers are sent to.
    pub fn origin(&self) -> Option<String> {
        url::Url::parse(&self.effective_base_url()).ok().map(|u| u.origin().ascii_serialization())
    }

    /// A non-empty API key, if configured.
    pub fn key(&self) -> Option<&SecretString> {
        self.api_key.as_ref().filter(|k| !k.is_empty())
    }

    /// Validate the configuration (trust boundary: admin input).
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(LlmError::Config("name must be 1..128 characters".into()));
        }
        let base = self.effective_base_url();
        if base.is_empty() {
            return Err(LlmError::Config(format!("base_url is required for provider kind {}", self.kind)));
        }
        let url = url::Url::parse(&base).map_err(|e| LlmError::Config(format!("invalid base_url: {e}")))?;
        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(LlmError::Config("base_url must use http or https".into()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(LlmError::Config("base_url must not contain credentials; use api_key or extra_headers".into()));
        }
        if url.query().is_some() && self.kind != ProviderKind::Custom {
            return Err(LlmError::Config("base_url must not contain a query string".into()));
        }
        if url.host_str().is_none() {
            return Err(LlmError::Config("base_url has no host".into()));
        }
        if url.fragment().is_some() {
            return Err(LlmError::Config("base_url must not contain a fragment (#)".into()));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(LlmError::Config(format!("timeout_secs must be 1..={MAX_TIMEOUT_SECS}")));
        }
        if self.max_retries > MAX_RETRIES {
            return Err(LlmError::Config(format!("max_retries must be 0..={MAX_RETRIES}")));
        }
        for (k, v) in &self.extra_headers {
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| LlmError::Config(format!("invalid header name {k:?}")))?;
            reqwest::header::HeaderValue::from_str(v).map_err(|_| LlmError::Config(format!("invalid value for header {k:?}")))?;
            check_header_allowed(k)?;
        }
        if !self.settings.is_object() {
            return Err(LlmError::Config("settings must be a JSON object".into()));
        }
        if self.kind.info().needs_api_key && self.key().is_none() {
            // Allowed (e.g. a gateway injecting the key), but almost certainly
            // a mistake for the hosted APIs.
            if !self.extra_headers.keys().any(|k| {
                let l = k.to_ascii_lowercase();
                l == "authorization" || l == "x-api-key" || l == "x-goog-api-key"
            }) {
                return Err(LlmError::Config(format!("provider kind {} requires an api_key", self.kind)));
            }
        }
        if self.kind == ProviderKind::Custom {
            crate::provider::custom::CustomSettings::from_config(self)?;
        }
        Ok(())
    }

    pub(crate) fn setting_str(&self, key: &str) -> Option<String> {
        self.settings.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty())
    }
    pub(crate) fn setting_bool(&self, key: &str) -> Option<bool> {
        self.settings.get(key).and_then(|v| v.as_bool())
    }
    pub(crate) fn setting_u64(&self, key: &str) -> Option<u64> {
        self.settings.get(key).and_then(|v| v.as_u64())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_complete() {
        let kinds = provider_kinds();
        assert_eq!(kinds.len(), 10);
        for k in &kinds {
            assert_eq!(k.kind.as_str().parse::<ProviderKind>().ok(), Some(k.kind));
        }
    }

    #[test]
    fn debug_masks_secrets() {
        let c = ProviderConfig::new(ProviderKind::OpenAi, "x").with_api_key("sk-secret-value").with_header("X-Token", "hdr-secret");
        let d = format!("{c:?}");
        assert!(!d.contains("sk-secret-value"));
        assert!(!d.contains("hdr-secret"));
        let j = serde_json::to_string(&c).unwrap_or_default();
        assert!(!j.contains("sk-secret-value"));
        assert!(!j.contains("api_key"));
    }

    #[test]
    fn deserialize_with_defaults() {
        let c: ProviderConfig = serde_json::from_value(serde_json::json!({"kind":"ollama","name":"local"})).unwrap();
        assert_eq!(c.timeout_secs, 60);
        assert_eq!(c.max_retries, 2);
        assert_eq!(c.effective_base_url(), "http://127.0.0.1:11434");
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validation_rejects_bad_urls() {
        let c = ProviderConfig::new(ProviderKind::OpenAiCompatible, "x");
        assert!(c.validate().is_err()); // no base url
        let c = c.with_base_url("http://user:pw@host/v1");
        assert!(c.validate().is_err());
        let c = ProviderConfig::new(ProviderKind::Gemini, "g").with_api_key("k").with_base_url("https://h/v1beta?key=abc");
        assert!(c.validate().is_err());
        let c = ProviderConfig::new(ProviderKind::OpenAi, "o");
        assert!(c.validate().is_err()); // key required
    }
}
