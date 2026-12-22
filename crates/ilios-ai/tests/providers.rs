//! Wire-protocol tests for every adapter against in-process mock servers.

mod common;

use std::time::{Duration, Instant};

use common::*;
use ilios_ai::{ChatMessage, ChatRequest, LlmError, ProviderConfig, ProviderKind, build_provider_with};
use serde_json::json;

fn req() -> ChatRequest {
    ChatRequest {
        model: "m-1".into(),
        system: "SYSTEM TEXT".into(),
        messages: vec![ChatMessage::user("USER TEXT")],
        temperature: Some(0.2),
        max_output_tokens: 321,
        json_output: true,
        context_tokens: None,
    }
}

const KEY: &str = "sk-test-SECRETKEY-0123456789";

// ---------------------------------------------------------------- OpenAI ---

#[tokio::test]
async fn openai_request_shape_and_parse() {
    let srv = MockServer::start(|r, _| {
        if r.path == "/v1/models" {
            MockResponse::json(200, json!({"object":"list","data":[{"id":"gpt-a","object":"model","created":1,"owned_by":"x"},{"id":"gpt-b","object":"model","created":1,"owned_by":"x"}]}))
        } else {
            MockResponse::json(200, openai_answer("{\"ok\":true}"))
        }
    })
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAi, "oa").with_base_url(format!("{}/v1", srv.url)).with_api_key(KEY);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "{\"ok\":true}");
    assert_eq!(r.usage.prompt_tokens, Some(120));
    assert_eq!(r.usage.completion_tokens, Some(40));
    assert_eq!(r.finish_reason.as_deref(), Some("stop"));

    let rec = &srv.requests()[0];
    assert_eq!(rec.method, "POST");
    assert_eq!(rec.path, "/v1/chat/completions");
    assert_eq!(rec.header("authorization"), Some(format!("Bearer {KEY}").as_str()));
    assert_eq!(rec.header("content-type"), Some("application/json"));
    let b = &rec.body;
    assert_eq!(b["model"], "m-1");
    assert_eq!(b["messages"][0], json!({"role":"system","content":"SYSTEM TEXT"}));
    assert_eq!(b["messages"][1], json!({"role":"user","content":"USER TEXT"}));
    assert_eq!(b["max_completion_tokens"], 321);
    assert!(b.get("max_tokens").is_none());
    assert!((b["temperature"].as_f64().unwrap() - 0.2).abs() < 1e-6);
    assert_eq!(b["response_format"], json!({"type":"json_object"}));
    assert_eq!(b["stream"], false);
    assert!(b.get("tools").is_none() && b.get("functions").is_none() && b.get("tool_choice").is_none());

    let models = p.list_models().await.unwrap();
    assert_eq!(models.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), vec!["gpt-a", "gpt-b"]);
    let t = p.test_connection().await;
    assert!(t.ok);
    assert_eq!(t.models_found, Some(2));
}

#[tokio::test]
async fn openrouter_headers_and_in_body_error() {
    let srv = MockServer::scripted(vec![
        MockResponse::json(200, json!({"error": {"code": 429, "message": "upstream rate limited"}})),
        MockResponse::json(200, openai_answer("hi")),
    ])
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenRouter, "or")
        .with_base_url(format!("{}/api/v1", srv.url))
        .with_api_key(KEY)
        .with_retries(0)
        .with_settings(json!({"http_referer": "https://ilios.example", "app_title": "ILIOS"}));
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let e = p.chat(&req()).await.unwrap_err();
    assert_eq!(e.kind(), "rate_limited");
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "hi");
    let rec = &srv.requests()[1];
    assert_eq!(rec.path, "/api/v1/chat/completions");
    assert_eq!(rec.header("http-referer"), Some("https://ilios.example"));
    assert_eq!(rec.header("x-openrouter-title"), Some("ILIOS"));
    assert_eq!(rec.body["max_tokens"], 321);
    assert_eq!(rec.body["response_format"], json!({"type":"json_object"}));
}

#[tokio::test]
async fn local_openai_compatible_kinds() {
    for kind in [ProviderKind::LmStudio, ProviderKind::Vllm, ProviderKind::LocalAi, ProviderKind::OpenAiCompatible] {
        let srv = MockServer::start(|r, _| {
            if r.path.ends_with("/models") {
                MockResponse::json(200, json!({"object":"list","data":[{"id":"local-1","max_model_len":32768}]}))
            } else {
                MockResponse::json(200, openai_answer("<think>{draft}</think>{\"a\":1}"))
            }
        })
        .await;
        let cfg = ProviderConfig::new(kind, "l").with_base_url(format!("{}/v1", srv.url));
        let p = build_provider_with(&cfg, fast_retry()).unwrap();
        let r = p.chat(&req()).await.unwrap();
        assert_eq!(r.text, "{\"a\":1}", "{kind}");
        let rec = &srv.requests()[0];
        assert_eq!(rec.path, "/v1/chat/completions");
        assert!(rec.header("authorization").is_none(), "no key configured → no auth header");
        assert_eq!(rec.body["max_tokens"], 321);
        let expect_json_mode = kind == ProviderKind::Vllm;
        assert_eq!(rec.body.get("response_format").is_some(), expect_json_mode, "{kind}");
        let models = p.list_models().await.unwrap();
        assert_eq!(models[0].id, "local-1");
        assert_eq!(models[0].context_tokens, Some(32768));
    }
}

#[tokio::test]
async fn openai_refusal_and_missing_content_are_errors() {
    let srv = MockServer::fixed(MockResponse::json(
        200,
        json!({"choices":[{"index":0,"message":{"role":"assistant","content":null,"refusal":"I can't help"},"finish_reason":"stop"}]}),
    ))
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "invalid_response");
}

// ------------------------------------------------------------- Anthropic ---

#[tokio::test]
async fn anthropic_request_shape_and_parse() {
    let srv = MockServer::start(|r, _| {
        if r.path == "/v1/models" {
            if r.query.as_deref().unwrap_or("").contains("after_id=m2") {
                MockResponse::json(200, json!({"data":[{"type":"model","id":"m3","display_name":"M3","max_input_tokens":200000,"max_tokens":64000}],"has_more":false,"first_id":"m3","last_id":"m3"}))
            } else {
                MockResponse::json(200, json!({"data":[{"type":"model","id":"m1","display_name":"M1"},{"type":"model","id":"m2","display_name":"M2"}],"has_more":true,"first_id":"m1","last_id":"m2"}))
            }
        } else {
            MockResponse::json(200, json!({
                "id": "msg_01", "type": "message", "role": "assistant", "model": "claude-x",
                "content": [{"type":"thinking","thinking":"","signature":"sig"},{"type":"text","text":"{\"a\":"},{"type":"text","text":"1}"}],
                "stop_reason": "end_turn", "stop_details": null,
                "usage": {"input_tokens": 50, "output_tokens": 7}
            }))
        }
    })
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Anthropic, "an").with_base_url(format!("{}/v1", srv.url)).with_api_key(KEY);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "{\"a\":1}");
    assert_eq!(r.usage.prompt_tokens, Some(50));
    assert_eq!(r.usage.completion_tokens, Some(7));
    assert_eq!(r.model, "claude-x");
    let rec = &srv.requests()[0];
    assert_eq!(rec.path, "/v1/messages");
    assert_eq!(rec.header("x-api-key"), Some(KEY));
    assert_eq!(rec.header("anthropic-version"), Some("2026-10-21"));
    assert!(rec.header("authorization").is_none());
    let b = &rec.body;
    assert_eq!(b["model"], "m-1");
    assert_eq!(b["system"], "SYSTEM TEXT");
    assert_eq!(b["max_tokens"], 321);
    assert_eq!(b["messages"], json!([{"role":"user","content":"USER TEXT"}]));
    assert!(b.get("temperature").is_none(), "2026-10-21 rejects temperature");
    assert!(b.get("tools").is_none());

    let models = p.list_models().await.unwrap();
    assert_eq!(models.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), vec!["m1", "m2", "m3"]);
    assert_eq!(models[2].context_tokens, Some(200000));
    let q = srv.requests().iter().filter(|r| r.path == "/v1/models").map(|r| r.query.clone().unwrap_or_default()).collect::<Vec<_>>();
    assert!(q[0].contains("limit=100") && q[1].contains("after_id=m2"));
}

#[tokio::test]
async fn anthropic_refusal_and_overloaded() {
    let srv = MockServer::scripted(vec![
        MockResponse::json(200, json!({"type":"message","content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber"},"usage":{"input_tokens":1,"output_tokens":0}})),
        MockResponse::json(529, json!({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"},"request_id":"req_1"})),
    ])
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Anthropic, "an").with_base_url(format!("{}/v1", srv.url)).with_api_key(KEY).with_retries(0);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "invalid_response");
    let e = p.chat(&req()).await.unwrap_err();
    assert!(matches!(e, LlmError::Server { status: 529, .. }), "{e:?}");
}

// ---------------------------------------------------------------- Gemini ---

#[tokio::test]
async fn gemini_request_shape_key_in_header_not_url() {
    let srv = MockServer::start(|r, _| {
        if r.method == "GET" {
            MockResponse::json(200, json!({"models":[
                {"name":"models/gem-a","displayName":"Gem A","inputTokenLimit":1048576,"outputTokenLimit":65536,"supportedGenerationMethods":["generateContent","countTokens"]},
                {"name":"models/embed-1","supportedGenerationMethods":["embedContent"]}
            ]}))
        } else {
            MockResponse::json(200, json!({
                "candidates":[{"content":{"role":"model","parts":[{"text":"thinking...","thought":true},{"text":"{\"a\":2}"}]},"finishReason":"STOP","index":0}],
                "usageMetadata":{"promptTokenCount":11,"candidatesTokenCount":5,"thoughtsTokenCount":3,"totalTokenCount":19},
                "modelVersion":"gem-a-001"
            }))
        }
    })
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Gemini, "g").with_base_url(format!("{}/v1beta", srv.url)).with_api_key(KEY);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "{\"a\":2}");
    assert_eq!(r.usage.prompt_tokens, Some(11));
    assert_eq!(r.usage.completion_tokens, Some(8));
    let rec = &srv.requests()[0];
    assert_eq!(rec.path, "/v1beta/models/m-1:generateContent");
    assert!(rec.query.is_none(), "API key must never be in the URL");
    assert_eq!(rec.header("x-goog-api-key"), Some(KEY));
    let b = &rec.body;
    assert_eq!(b["systemInstruction"], json!({"parts":[{"text":"SYSTEM TEXT"}]}));
    assert_eq!(b["contents"], json!([{"role":"user","parts":[{"text":"USER TEXT"}]}]));
    assert_eq!(b["generationConfig"]["maxOutputTokens"], 321);
    assert_eq!(b["generationConfig"]["responseMimeType"], "application/json");
    assert!(b.get("tools").is_none());

    let models = p.list_models().await.unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0].id, "gem-a");
    assert_eq!(models[0].context_tokens, Some(1048576));
    for r in srv.requests() {
        assert!(!r.query.unwrap_or_default().contains(KEY));
    }
}

#[tokio::test]
async fn gemini_blocked_prompt_and_rate_limit_hint() {
    let srv = MockServer::scripted(vec![
        MockResponse::json(200, json!({"promptFeedback":{"blockReason":"SAFETY"}})),
        MockResponse::json(
            429,
            json!({"error":{"code":429,"message":"Resource has been exhausted","status":"RESOURCE_EXHAUSTED",
            "details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"9s"}]}}),
        ),
    ])
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Gemini, "g").with_base_url(format!("{}/v1beta", srv.url)).with_api_key(KEY).with_retries(0);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "invalid_response");
    match p.chat(&req()).await.unwrap_err() {
        LlmError::RateLimited { retry_after, .. } => assert_eq!(retry_after, Some(Duration::from_secs(9))),
        e => panic!("unexpected {e:?}"),
    }
}

// ---------------------------------------------------------------- Ollama ---

#[tokio::test]
async fn ollama_native_protocol() {
    let srv = MockServer::start(|r, _| match r.path.as_str() {
        "/api/tags" => MockResponse::json(200, json!({"models":[{"name":"llama-x:8b","model":"llama-x:8b","modified_at":"2025-10-03T23:34:03Z","size":1,"digest":"d","details":{"format":"gguf","family":"llama","families":["llama"],"parameter_size":"8.0B","quantization_level":"Q4_K_M"}}]})),
        "/api/chat" => MockResponse::json(200, json!({
            "model":"llama-x:8b","created_at":"2025-10-17T00:00:00Z",
            "message":{"role":"assistant","content":"{\"a\":3}","thinking":"hmm"},
            "done":true,"done_reason":"stop","total_duration":1,"load_duration":1,
            "prompt_eval_count":33,"prompt_eval_duration":1,"eval_count":4,"eval_duration":1
        })),
        _ => MockResponse::json(404, json!({"error":"not found"})),
    })
    .await;
    let cfg =
        ProviderConfig::new(ProviderKind::Ollama, "o").with_base_url(&srv.url).with_settings(json!({"num_ctx": 16384, "think": false}));
    assert!(cfg.is_local);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "{\"a\":3}");
    assert_eq!(r.usage.prompt_tokens, Some(33));
    assert_eq!(r.usage.completion_tokens, Some(4));
    assert_eq!(r.finish_reason.as_deref(), Some("stop"));
    let b = &srv.requests()[0].body;
    assert_eq!(b["model"], "m-1");
    assert_eq!(b["stream"], false);
    assert_eq!(b["format"], "json");
    assert_eq!(b["think"], false);
    assert_eq!(b["options"]["num_predict"], 321);
    assert_eq!(b["options"]["num_ctx"], 16384);
    assert_eq!(b["messages"][0], json!({"role":"system","content":"SYSTEM TEXT"}));
    assert_eq!(b["messages"][1], json!({"role":"user","content":"USER TEXT"}));
    let models = p.list_models().await.unwrap();
    assert_eq!(models[0].id, "llama-x:8b");
}

/// Ollama sizes the context window per request and cuts a longer prompt
/// without saying so. The window the prompt was sized for must reach it.
#[tokio::test]
async fn ollama_is_told_the_context_window_the_prompt_was_sized_for() {
    let answer = json!({"model":"m-1","message":{"role":"assistant","content":"{}"},"done":true,"done_reason":"stop","prompt_eval_count":1,"eval_count":1});
    let srv = MockServer::fixed(MockResponse::json(200, answer)).await;
    let plain = build_provider_with(&ProviderConfig::new(ProviderKind::Ollama, "o").with_base_url(&srv.url), fast_retry()).unwrap();
    let mut sized = req();
    sized.context_tokens = Some(8000);
    plain.chat(&sized).await.unwrap();
    assert_eq!(srv.requests()[0].body["options"]["num_ctx"], 8000);

    // Nothing known about the window: leave the choice to Ollama.
    plain.chat(&req()).await.unwrap();
    assert!(srv.requests()[1].body["options"].get("num_ctx").is_none());

    // An explicit provider setting wins over the request.
    let cfg = ProviderConfig::new(ProviderKind::Ollama, "o").with_base_url(&srv.url).with_settings(json!({"num_ctx": 16384}));
    build_provider_with(&cfg, fast_retry()).unwrap().chat(&sized).await.unwrap();
    assert_eq!(srv.requests()[2].body["options"]["num_ctx"], 16384);
}

#[tokio::test]
async fn ollama_model_not_found() {
    let srv = MockServer::fixed(MockResponse::json(404, json!({"error":"model 'nope' not found"}))).await;
    let cfg = ProviderConfig::new(ProviderKind::Ollama, "o").with_base_url(&srv.url);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let e = p.chat(&req()).await.unwrap_err();
    assert_eq!(e.kind(), "model_not_found");
    assert_eq!(srv.count(), 1, "404 is not retried");
}

// ---------------------------------------------------------------- Custom ---

#[tokio::test]
async fn custom_adapter_template_and_pointers() {
    let srv = MockServer::start(|r, _| {
        if r.method == "GET" {
            MockResponse::json(200, json!({"result":{"models":[{"name":"c1"},{"name":"c2"}]}}))
        } else {
            MockResponse::json(200, json!({"output":{"text":"{\"a\":4}"},"meta":{"in":9,"out":2}}))
        }
    })
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Custom, "cu")
        .with_base_url(format!("{}/generate", srv.url))
        .with_api_key(KEY)
        .with_settings(json!({
            "request_template": {"engine": "{{model}}", "instructions": "{{system}}", "input": "Q: {{prompt}}",
                                 "cfg": {"temp": "{{temperature}}", "limit": "{{max_tokens}}"}},
            "response_text_pointer": "/output/text",
            "prompt_tokens_pointer": "/meta/in",
            "completion_tokens_pointer": "/meta/out",
            "api_key_header": "X-Api-Token",
            "api_key_prefix": "",
            "models_url": format!("{}/models", srv.url),
            "models_pointer": "/result/models",
            "model_id_field": "name"
        }));
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "{\"a\":4}");
    assert_eq!(r.usage.prompt_tokens, Some(9));
    let rec = &srv.requests()[0];
    assert_eq!(rec.path, "/generate");
    assert_eq!(rec.header("x-api-token"), Some(KEY));
    assert_eq!(rec.body["engine"], "m-1");
    assert_eq!(rec.body["instructions"], "SYSTEM TEXT");
    assert_eq!(rec.body["input"], "Q: USER TEXT");
    assert_eq!(rec.body["cfg"]["limit"], 321);
    assert!((rec.body["cfg"]["temp"].as_f64().unwrap() - 0.2).abs() < 1e-6);
    let t = p.test_connection().await;
    assert!(t.ok, "{}", t.detail);
    assert_eq!(t.models_found, Some(2));
}

#[tokio::test]
async fn custom_adapter_config_validation() {
    let bad = ProviderConfig::new(ProviderKind::Custom, "cu")
        .with_base_url("http://127.0.0.1:1/x")
        .with_settings(json!({"request_template": {"a": "{{model}}"}, "response_text_pointer": "/x"}));
    assert_eq!(build_provider_with(&bad, fast_retry()).err().map(|e| e.kind()), Some("config"));
}

// ------------------------------------------------- errors, retries, keys ---

#[tokio::test]
async fn auth_error_never_contains_key() {
    let srv = MockServer::fixed(MockResponse::json(
        401,
        json!({"error":{"message":format!("Incorrect API key provided: {KEY}"),"type":"invalid_request_error","code":"invalid_api_key"}}),
    ))
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAi, "oa").with_base_url(&srv.url).with_api_key(KEY);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let e = p.chat(&req()).await.unwrap_err();
    assert_eq!(e.kind(), "auth");
    let msg = format!("{e} {e:?}");
    assert!(!msg.contains(KEY), "{msg}");
    // the provider's text is not repeated at all, only its error code
    assert!(!msg.contains("Incorrect API key"), "{msg}");
    assert!(msg.contains("HTTP 401, invalid_api_key"), "{msg}");
    assert_eq!(srv.count(), 1, "auth errors are not retried");
    let t = p.test_connection().await;
    assert!(!t.ok);
    assert!(!t.detail.contains(KEY));
}

/// A base URL can point at any internal service: what it answers must not
/// come back through the error text, which people without the right to
/// configure providers can read.
#[tokio::test]
async fn upstream_answers_are_not_repeated() {
    for body in [json!({"error":{"message":"db password is hunter2"}}), json!({"secret":"hunter2"}), json!("hunter2")] {
        for status in [400, 401, 404, 418, 500] {
            let srv = MockServer::fixed(MockResponse::json(status, body.clone())).await;
            let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(0);
            let p = build_provider_with(&cfg, fast_retry()).unwrap();
            let e = p.chat(&req()).await.unwrap_err();
            assert!(!format!("{e} {e:?}").contains("hunter2"), "HTTP {status}: {e:?}");
            let t = p.test_connection().await;
            assert!(!t.ok && !t.detail.contains("hunter2"), "HTTP {status}: {}", t.detail);
        }
    }
}

#[tokio::test]
async fn metadata_addresses_are_never_contacted() {
    for url in ["http://169.254.169.254/latest", "http://[::ffff:169.254.169.254]/v1", "http://[fe80::1]/v1", "http://[fd00:ec2::254]/v1"] {
        let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(url).with_retries(0);
        let p = build_provider_with(&cfg, fast_retry()).unwrap();
        assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "blocked_by_policy", "{url}");
    }
}

#[tokio::test]
async fn connection_and_metadata_headers_are_refused() {
    for h in ["Host", "transfer-encoding", "Connection", "Metadata", "Metadata-Flavor", "X-aws-ec2-metadata-token"] {
        let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url("http://127.0.0.1:1/v1").with_header(h, "x");
        assert_eq!(cfg.validate().unwrap_err().kind(), "config", "{h}");
    }
    let ok = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url("http://127.0.0.1:1/v1").with_header("X-Org", "x");
    assert!(ok.validate().is_ok());
    let custom = ProviderConfig::new(ProviderKind::Custom, "cu").with_base_url("http://127.0.0.1:1/x").with_settings(
        json!({"request_template": {"a": "{{prompt}}"}, "response_text_pointer": "/x", "api_key_header": "Metadata-Flavor"}),
    );
    assert_eq!(custom.validate().unwrap_err().kind(), "config");
}

#[tokio::test]
async fn classification_of_statuses() {
    let cases = [
        (400, json!({"error":{"message":"invalid field"}}), "bad_request"),
        (400, json!({"error":{"message":"This model's maximum context length is 8192 tokens"}}), "context_too_long"),
        (403, json!({"error":{"message":"forbidden"}}), "auth"),
        (404, json!({"error":{"message":"The model `x` does not exist"}}), "model_not_found"),
        (413, json!({"error":{"message":"too large"}}), "context_too_long"),
        (500, json!({"error":{"message":"boom"}}), "server"),
    ];
    for (status, body, kind) in cases {
        let srv = MockServer::fixed(MockResponse::json(status, body)).await;
        let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(0);
        let p = build_provider_with(&cfg, fast_retry()).unwrap();
        assert_eq!(p.chat(&req()).await.unwrap_err().kind(), kind, "status {status}");
    }
}

#[tokio::test]
async fn retries_server_errors_with_backoff() {
    let srv = MockServer::scripted(vec![
        MockResponse::json(503, json!({"error":{"message":"unavailable"}})),
        MockResponse::json(502, json!({"error":{"message":"bad gateway"}})),
        MockResponse::json(200, openai_answer("ok")),
    ])
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(2);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "ok");
    assert_eq!(r.http_attempts, 3);
    assert_eq!(srv.count(), 3);
}

#[tokio::test]
async fn retries_exhausted_returns_last_error() {
    let srv = MockServer::fixed(MockResponse::json(500, json!({"error":{"message":"down"}}))).await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(2);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "server");
    assert_eq!(srv.count(), 3);
}

#[tokio::test]
async fn honours_retry_after() {
    let srv = MockServer::scripted(vec![
        MockResponse::json(429, json!({"error":{"message":"slow down"}})).with_header("retry-after", "1"),
        MockResponse::json(200, openai_answer("ok")),
    ])
    .await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(1);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let start = Instant::now();
    let r = p.chat(&req()).await.unwrap();
    assert_eq!(r.text, "ok");
    assert!(start.elapsed() >= Duration::from_millis(950), "waited {:?}", start.elapsed());
    assert_eq!(srv.count(), 2);
}

#[tokio::test]
async fn retry_after_too_long_is_not_waited_for() {
    let srv = MockServer::fixed(MockResponse::json(429, json!({"error":{"message":"quota"}})).with_header("retry-after", "3600")).await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_retries(3);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let start = Instant::now();
    match p.chat(&req()).await.unwrap_err() {
        LlmError::RateLimited { retry_after, .. } => assert_eq!(retry_after, Some(Duration::from_secs(3600))),
        e => panic!("{e:?}"),
    }
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn timeout_is_classified() {
    let srv = MockServer::fixed(MockResponse::json(200, openai_answer("late")).with_delay(Duration::from_secs(3))).await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_timeout(1).with_retries(0);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    let start = Instant::now();
    let e = p.chat(&req()).await.unwrap_err();
    assert_eq!(e.kind(), "timeout", "{e:?}");
    assert!(start.elapsed() < Duration::from_millis(2500));
}

#[tokio::test]
async fn connection_refused_is_classified() {
    // Bind and drop to get a port that is (very likely) closed.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let cfg = ProviderConfig::new(ProviderKind::Ollama, "o").with_base_url(format!("http://127.0.0.1:{port}")).with_retries(1);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "connection");
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let srv = MockServer::fixed(MockResponse {
        status: 307,
        headers: vec![("location".into(), "http://127.0.0.1:9/steal".into())],
        body: String::new(),
        delay: None,
    })
    .await;
    let cfg = ProviderConfig::new(ProviderKind::Anthropic, "an").with_base_url(&srv.url).with_api_key(KEY);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "invalid_response");
    assert_eq!(srv.count(), 1);
}

#[tokio::test]
async fn invalid_json_body_is_invalid_response() {
    let srv = MockServer::fixed(MockResponse { status: 200, headers: vec![], body: "<html>proxy</html>".into(), delay: None }).await;
    let cfg = ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url);
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    assert_eq!(p.chat(&req()).await.unwrap_err().kind(), "invalid_response");
}

#[tokio::test]
async fn extra_headers_are_sent_and_masked() {
    let srv = MockServer::fixed(MockResponse::json(200, openai_answer("ok"))).await;
    let cfg =
        ProviderConfig::new(ProviderKind::OpenAiCompatible, "c").with_base_url(&srv.url).with_header("X-Gateway-Token", "gw-secret-123456");
    assert!(!format!("{cfg:?}").contains("gw-secret-123456"));
    let p = build_provider_with(&cfg, fast_retry()).unwrap();
    p.chat(&req()).await.unwrap();
    assert_eq!(srv.requests()[0].header("x-gateway-token"), Some("gw-secret-123456"));
}
