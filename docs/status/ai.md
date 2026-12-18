# Status — work package AI (`crates/ilios-ai`)

Provider-independent LLM layer: provider adapters, routing, data policy /
pseudonymization, injection-hardened prompts, strictly validated analysis
tasks. Library only; the server persists the configuration
(`llm_providers`, `llm_models`, `llm_routes`, `ai_analyses`) and calls it.

**Important:** every provider adapter has been verified **only against
in-process mock servers** that replay the documented request/response shapes.
No adapter has been run against a real hosted API or a real local LLM in this
work package (no API keys available; no Ollama / LM Studio / vLLM / LocalAI
was running on the workstation — checked `127.0.0.1:11434` and `:1234`).
`examples/llm_check.rs` exists for that verification.

## Feature table

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| `LlmProvider` trait, `build_provider`, `ProviderConfig` (serde, validation, defaults per kind) | verified | unit tests (`config.rs`), all provider tests | `api_key` is `SecretString`: zeroized on drop, `***` in Debug/Display, not `Serialize`; `extra_headers` values masked in Debug |
| `provider_kinds()` catalog | verified | unit test | `{kind,label,default_base_url,needs_api_key,is_local_default,notes}` |
| OpenAI adapter (Chat Completions, JSON mode, `max_completion_tokens`, `/models`) | implemented, verified against mocks only | `tests/providers.rs::openai_request_shape_and_parse` | Followed developers.openai.com Chat Completions reference (fetched 2026-12-17; `max_tokens` deprecated → `max_completion_tokens`) |
| OpenRouter adapter (`/api/v1`, `HTTP-Referer`, `X-OpenRouter-Title`, errors in 200 bodies) | implemented, verified against mocks only | `openrouter_headers_and_in_body_error` | openrouter.ai API reference overview + errors page (fetched 2026-12-17) |
| Anthropic adapter (Messages API, `x-api-key`, `anthropic-version: 2026-10-21`, text blocks only, `refusal`, `/v1/models` pagination) | implemented, verified against mocks only | `anthropic_request_shape_and_parse`, `anthropic_refusal_and_overloaded` | Followed the `claude-api` skill (cURL reference, API version 2026-10-21: `temperature/top_p/top_k` → HTTP 400, so temperature is not sent; models list `after_id`/`has_more`/`last_id`). No model id hard-coded |
| Gemini adapter (`models/{m}:generateContent`, `x-goog-api-key` header — never `?key=`, thought parts skipped, `promptFeedback.blockReason`, `RetryInfo.retryDelay`, paginated `models`) | implemented, verified against mocks only | `gemini_request_shape_key_in_header_not_url`, `gemini_blocked_prompt_and_rate_limit_hint` | aistudio.google.com API reference (generate-content, models, list-models; fetched 2026-12-17). Google now promotes an "Interactions API"; `generateContent` is still listed |
| Ollama adapter (native `/api/chat` `format:"json"`, `options.num_predict/num_ctx`, `think`, `/api/tags`) | implemented, verified against mocks only | `ollama_native_protocol`, `ollama_model_not_found` | docs.ollama.com `/api/chat`, `/api/tags` (OpenAPI spec v0.1.0, fetched 2026-12-17) |
| LM Studio / vLLM / LocalAI / generic OpenAI-compatible | implemented, verified against mocks only | `local_openai_compatible_kinds` | LM Studio docs (default `localhost:1234/v1`; documents only `json_schema` → JSON mode off by default); vLLM latest docs (`/v1`, `--api-key`, examples on :8000; json_object supported); LocalAI: docs page moved, defaults (`:8080/v1`) **not verified against docs** |
| Custom adapter (URL, headers, JSON template with typed placeholders, JSON pointers for text/usage, optional model list) | verified (mock) | `custom_adapter_template_and_pointers`, `custom_adapter_config_validation`, unit test | Placeholders are substituted on the parsed JSON tree in one pass, evidence cannot break out of its string or re-expand placeholders |
| No tools / function calling | verified | every shape test asserts no `tools`/`tool_choice`/`functions` | `ChatRequest` has no such field |
| Error classification (Auth, RateLimited{retry_after}, Timeout, Connection, ModelNotFound, BadRequest, Server, InvalidResponse, ContextTooLong, BlockedByPolicy, InvalidOutput, + Config) | verified | `classification_of_statuses`, `timeout_is_classified`, `connection_refused_is_classified`, unit tests | 529 → Server; 413 / context phrases → ContextTooLong |
| Retries: exponential backoff + jitter, retryable classes only, `Retry-After` / `retry-after-ms` / Google `retryDelay` honoured, too-long `Retry-After` returned immediately | verified | `retries_server_errors_with_backoff`, `retries_exhausted_returns_last_error`, `honours_retry_after` (≥1 s measured), `retry_after_too_long_is_not_waited_for`, unit tests | |
| API keys never in errors / logs / URLs | verified | `auth_error_never_contains_key` (provider echoing the key), Gemini query assertion, config Debug/serde tests | Transport errors use `without_url()`; header values marked sensitive; redirects are not followed (`redirects_are_not_followed`) |
| Router: primary + ordered fallbacks, per-task routes, concurrent tasks | verified | `tests/router.rs` | `Attempt` records per step |
| Circuit breaker (N consecutive provider-health failures → skip for cooldown, half-open retry) | verified | `circuit_breaker_opens_and_recovers`, `breaker_ignores_request_specific_errors` | |
| Local-only mode | verified | `local_only_never_contacts_external_providers` (external mock: **0 requests**), `local_only_analysis_blocks_external` | Also applied on the repair path (`execute_on`) |
| Token-budget hook (`TokenBudget::check/record`) | verified | `token_budget_blocks_before_contacting_provider` | Refusal does not fall through to other models |
| Data policy, pseudonyms (`user_1`, `host_2`, `ip_3 (private)`, `path_4`, `id_5`), reverse map | verified | `tests/privacy.rs` (each flag separately, stability, restore) | Well-known system accounts/SIDs kept |
| Secret redaction (always) | verified | `secrets_redacted` unit test, `secrets_always_redacted_even_when_everything_allowed` | Heuristic patterns (see limitations) |
| Event selection (`max_events_per_prompt`: first, last, highest severity) and token fitting | verified | `max_events_keeps_first_last_and_highest_severity`, `token_budget_truncates_and_drops` | Token estimate = chars/3 (conservative heuristic, no tokenizer) |
| Injection-hardened prompts (fixed system part, random 128-bit boundary, neutralization, control/bidi/zero-width stripping, reminder) | verified | `prompt.rs` unit tests, `prompt_injection_stays_in_data_block_and_validation_holds` | |
| Injection heuristic → `meta.injection.suspected` + marker names | verified | same + `json_escaped_answer_detected`, `benign_evidence_not_flagged` | Data is not altered by the heuristic |
| Strict JSON output: extraction (fences, prose), required fields, enums, ranges, MITRE ids, remediation allow-list | verified | `tests/output.rs`, analysis tests | Ambiguous answers (2+ different objects) rejected |
| One repair retry, then `InvalidOutput` | verified | `repair_retry_fixes_invalid_answer`, `invalid_twice_is_invalid_output_never_a_guess`, `model_obeying_injection_with_fake_json_is_rejected` | |
| Tasks: classification, investigation, correlation, risk_assessment, false_positive, explanation, recommendation | implemented; classification/investigation verified end-to-end (mock) | `tests/analysis.rs` | Others share the same code path, task-specific required fields tested in `tests/output.rs` |
| Verification task (different model) + `combine()` → Consensus verified/disputed | verified (mock) | `verification_uses_different_model_and_combines`, `verification_and_consensus` | Primary output is restored, then re-sanitized under the verifier's policy |
| Report task (Markdown) | verified (mock) | `report_task_produces_markdown` | Markdown is untrusted model text: render with raw HTML disabled |
| `ai_modules()` manifests (`ai.<kind>` ×10 + `ai.analysis`) | verified | `manifests_validate` (core `ModuleManifest::validate`) | |
| `examples/llm_check.rs` | implemented, not verified against a real endpoint | compiles (`cargo test --all-targets`) | |
| TLS: rustls + ring only | verified | `cargo tree -p ilios-ai -e normal --prefix none` → no aws-lc / openssl / native-tls | `build_provider` installs ring as process default if none installed |

## Test counts

| OS | Command | Result |
|---|---|---|
| Windows 10 | `cargo test -p ilios-ai` | 81 passed (25 unit, 9 analysis, 7 output, 9 privacy, 23 providers, 8 router) |
| Linux (WSL Ubuntu) | `pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-ai` | 81 passed (same split) |

Both runs warning-free for `ilios-ai` (compiler and `cargo clippy --all-targets`).

## Reproduce

```
cargo test -p ilios-ai
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-ai
cargo clippy -p ilios-ai --all-targets
cargo tree -p ilios-ai -e normal --prefix none | Select-String "aws-lc|openssl|native-tls"   # must print nothing

# against a real endpoint (not yet done):
cargo run -p ilios-ai --example llm_check -- --kind ollama --base-url http://127.0.0.1:11434 --model <model>
cargo run -p ilios-ai --example llm_check -- --kind anthropic --model <model> --api-key-env ANTHROPIC_API_KEY
```

## Public API used by the server (summary)

* Config: `ProviderConfig`, `ProviderKind`, `provider_kinds()`, `SecretString`.
* Providers: `build_provider(&cfg) -> Arc<dyn LlmProvider>`; `list_models()`, `test_connection() -> ConnectionTest {ok, detail, latency_ms, models_found, error_kind}`, `chat()`.
* Routing: `Router` (`upsert_provider`, `remove_provider`, `set_route`, `set_local_only`, `set_config`, `set_token_budget`, `breaker_status`), `AiTask` (`FromStr` from `llm_routes.task`), `Route`, `ModelRef {provider_id, model, context_tokens}`, `TokenBudget`.
* Analysis: `Analyzer::new(Arc<Router>, AnalyzerOptions {policies: PolicySet{local, external}, max_events_per_prompt, …})`, `analyze(task, &AnalysisInput)`, `verify(&input, &primary_run, require_different_model)`, `report(&ReportInput)`, `combine(primary, verification) -> Consensus`.
* `AnalysisRun<T>`: `status.as_str()` (= `ai_analyses.status`), `output` (pseudonymized), `output_restored()` (display), `request_meta()` (= `ai_analyses.request_meta`), `meta.usage`, `meta.duration_ms`, `meta.provider_id/provider_name/model`, `error`.
* `ai_modules()`.

## Known limitations

* Not verified against any real provider (see top). Protocol details were taken from the docs listed above, fetched 2026-12-17.
* Secret redaction and the injection heuristic are pattern-based: they reduce, not eliminate, risk. Unknown secret formats in free text can pass.
* User/host names inside free text are replaced only when the same value also appears in a structured field of the same prompt; file paths inside an *allowed* command line are kept; IPs in free text are found by pattern (version strings like `1.2.3.4` are pseudonymized too — conservative).
* Token counts are estimated (chars/3), not tokenized; unknown context windows default to 8192 tokens (`AnalyzerOptions::default_context_tokens`).
* Gemini `temperature` is sent; Google documents that newer models ignore it silently.
* Anthropic: no structured-output (`output_config.format`) mode yet — JSON is enforced by prompt + validation. A provider refusal (`stop_reason: refusal`, OpenAI `refusal`, Gemini `blockReason`) is reported as `InvalidResponse`.
* No streaming; large `max_output_tokens` on slow models need a sufficient `timeout_secs`.
* `Retry-After` as an HTTP date is not parsed (seconds / ms only).
* The circuit-breaker state is in memory (per server process).

## Installed / environment

Nothing installed. No new workspace dependencies; crate-local: `url = "2"`, `zeroize = "1"` (both already in the lockfile tree). The crate now inherits `[lints] workspace = true`.

## Requests to MASTER

1. `llm_routes` has no per-route "require different model for verification" flag; the library takes it as an argument (`verify(.., require_different_model)`) — the server should read `ai_policy.verify_with_different_model`.
2. The pseudonym reverse map (`AnalysisRun::pseudonyms`, serde-serializable) contains real values; if the server wants to restore names later (not only at analysis time) it needs a place to store it with the same protection as `events` — e.g. an `ai_analyses.pseudonyms_enc bytea` column. Alternatively store `output_restored()` next to the pseudonymized `result`.
3. `ai_analyses.status` values match `AnalysisStatus::as_str()`; consider adding the error class (`LlmError::kind()`) as a column for statistics (`/ai/status` counts), today it is inside `request_meta.attempts[].error_kind`.
