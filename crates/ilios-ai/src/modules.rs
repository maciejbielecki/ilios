//! Module manifests for the server's module registry.

use ilios_core::{ModuleKind, ModuleManifest};
use serde_json::{Value, json};

use crate::config::ProviderKind;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn policy_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "allow_cmdline": {"type": "boolean", "default": false},
            "allow_usernames": {"type": "boolean", "default": false},
            "allow_ips": {"type": "boolean", "default": false},
            "allow_hostnames": {"type": "boolean", "default": false},
            "allow_file_paths": {"type": "boolean", "default": false},
            "allow_raw": {"type": "boolean", "default": false}
        }
    })
}

fn kind_settings_schema(kind: ProviderKind) -> Value {
    let mut props = serde_json::Map::new();
    match kind {
        k if k.is_openai_like() => {
            props.insert("json_mode".into(), json!({"type": "string", "enum": ["json_object", "none"],
                "description": "Send response_format {type: json_object}. Default: json_object for openai/openrouter/vllm, none otherwise."}));
            props.insert(
                "max_tokens_field".into(),
                json!({"type": "string", "enum": ["max_completion_tokens", "max_tokens"],
                "description": "Default: max_completion_tokens for openai, max_tokens otherwise."}),
            );
            props.insert("system_role".into(), json!({"type": "string", "enum": ["system", "developer"], "default": "system"}));
            props.insert("send_temperature".into(), json!({"type": "boolean", "default": true}));
            if k == ProviderKind::OpenRouter {
                props.insert("http_referer".into(), json!({"type": "string", "description": "HTTP-Referer attribution header"}));
                props.insert("app_title".into(), json!({"type": "string", "description": "X-OpenRouter-Title attribution header"}));
            }
        }
        ProviderKind::Anthropic => {
            props.insert("anthropic_version".into(), json!({"type": "string", "default": "2026-10-21"}));
            props.insert(
                "effort".into(),
                json!({"type": "string", "enum": ["low", "medium", "high", "xhigh", "max"],
                "description": "Sent as output_config.effort when set."}),
            );
            props.insert(
                "send_temperature".into(),
                json!({"type": "boolean", "default": false,
                "description": "Only honoured with an anthropic_version older than 2026-10-21 (newer versions reject temperature)."}),
            );
        }
        ProviderKind::Gemini => {
            props.insert(
                "json_mode".into(),
                json!({"type": "boolean", "default": true,
                "description": "generationConfig.responseMimeType = application/json"}),
            );
        }
        ProviderKind::Ollama => {
            props.insert("json_mode".into(), json!({"type": "boolean", "default": true, "description": "format: json"}));
            props.insert("num_ctx".into(), json!({"type": "integer", "minimum": 512}));
            props.insert("think".into(), json!({"type": "boolean"}));
            props.insert("keep_alive".into(), json!({"type": "string"}));
        }
        ProviderKind::Custom => {
            props.insert(
                "request_template".into(),
                json!({"type": "object",
                "description": "JSON body; placeholders {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} {{messages}}"}),
            );
            props.insert("response_text_pointer".into(), json!({"type": "string", "pattern": "^/"}));
            props.insert("prompt_tokens_pointer".into(), json!({"type": "string", "pattern": "^/"}));
            props.insert("completion_tokens_pointer".into(), json!({"type": "string", "pattern": "^/"}));
            props.insert("api_key_header".into(), json!({"type": "string", "default": "Authorization"}));
            props.insert("api_key_prefix".into(), json!({"type": "string", "default": "Bearer "}));
            props.insert("models_url".into(), json!({"type": "string", "format": "uri"}));
            props.insert("models_pointer".into(), json!({"type": "string", "default": "/data"}));
            props.insert("model_id_field".into(), json!({"type": "string", "default": "id"}));
            props.insert("test_model".into(), json!({"type": "string"}));
        }
        _ => {}
    }
    let mut schema = json!({"type": "object", "additionalProperties": false, "properties": Value::Object(props)});
    if kind == ProviderKind::Custom {
        schema["required"] = json!(["request_template", "response_text_pointer"]);
    }
    schema
}

/// Manifests of the AI modules: one per provider kind (`ai.<kind>`) plus
/// `ai.analysis`.
pub fn ai_modules() -> Vec<ModuleManifest> {
    let mut out = Vec::new();
    for kind in ProviderKind::ALL {
        let info = kind.info();
        let mut m = ModuleManifest::new(
            format!("ai.{}", kind.as_str()),
            format!("LLM provider: {}", info.label),
            VERSION,
            ModuleKind::Ai,
            info.notes,
        );
        m.config_schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["name"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 128},
                "base_url": {"type": "string", "default": info.default_base_url},
                "api_key": {"type": "string", "writeOnly": true},
                "extra_headers": {"type": "object", "additionalProperties": {"type": "string"}, "writeOnly": true},
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 900, "default": 60},
                "max_retries": {"type": "integer", "minimum": 0, "maximum": 10, "default": 2},
                "is_local": {"type": "boolean", "default": info.is_local_default},
                "settings": kind_settings_schema(kind)
            }
        });
        m.default_settings = json!({});
        m.capabilities = vec!["llm.chat".into(), "llm.list_models".into()];
        m.permissions = if info.is_local_default { vec!["net:outbound:local".into()] } else { vec!["net:outbound".into()] };
        m.docs = format!(
            "{}\n\nDefault base URL: `{}`. API key: {}. Requests carry no tools; telemetry is sanitized per the data policy before sending.",
            info.notes,
            if info.default_base_url.is_empty() { "(required)" } else { info.default_base_url },
            if info.needs_api_key { "required" } else { "optional" }
        );
        out.push(m);
    }
    let mut a = ModuleManifest::new(
        "ai.analysis",
        "AI incident analysis",
        VERSION,
        ModuleKind::Ai,
        "Advisory LLM analysis of incidents: classification, investigation, verification, correlation, risk, false-positive, explanation, recommendation, reports.",
    );
    a.config_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "enabled": {"type": "boolean", "default": false},
            "local_only": {"type": "boolean", "default": false},
            "auto_analyze_min_severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"], "default": "high"},
            "verify_min_severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"], "default": "high"},
            "verify_with_different_model": {"type": "boolean", "default": true},
            "max_events_per_prompt": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
            "daily_token_budget": {"type": ["integer", "null"], "minimum": 0},
            "external": policy_schema(),
            "local": policy_schema()
        }
    });
    a.default_settings = json!({
        "enabled": false,
        "local_only": false,
        "auto_analyze_min_severity": "high",
        "verify_min_severity": "high",
        "verify_with_different_model": true,
        "max_events_per_prompt": 50,
        "daily_token_budget": null,
        "external": {"allow_cmdline": false, "allow_usernames": false, "allow_ips": false, "allow_hostnames": false, "allow_file_paths": false, "allow_raw": false},
        "local": {"allow_cmdline": true, "allow_usernames": true, "allow_ips": true, "allow_hostnames": true, "allow_file_paths": true, "allow_raw": false}
    });
    a.capabilities = crate::router::AiTask::ALL.iter().map(|t| format!("ai.task.{}", t.as_str())).collect();
    a.docs = "LLM output is advisory metadata: it never changes incident status and never executes anything. \
              Evidence is sanitized per data policy, fenced in a random-boundary data block, and the answer must be a single \
              schema-validated JSON object (otherwise `invalid_output`). No tools are offered to models."
        .into();
    out.push(a);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_validate() {
        let m = ai_modules();
        assert_eq!(m.len(), ProviderKind::ALL.len() + 1);
        for x in &m {
            assert!(x.validate().is_ok(), "{}: {:?}", x.id, x.validate());
        }
        assert!(m.iter().any(|x| x.id == "ai.openai_compatible"));
    }
}
