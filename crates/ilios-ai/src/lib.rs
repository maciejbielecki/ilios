//! # ilios-ai — provider-independent LLM layer of ILIOS
//!
//! ## Architecture
//!
//! ```text
//!  AnalysisInput ──► Analyzer ──► Router ──► LlmProvider (openai | anthropic | gemini | ollama | … | custom)
//!                      │            │  ├─ primary model, then ordered fallbacks
//!                      │            │  ├─ per-provider circuit breaker
//!                      │            │  ├─ local-only mode (non-local providers never contacted)
//!                      │            │  └─ token-budget hook
//!                      │            └─ per candidate: Sanitizer (DataPolicy local/external) → hardened Prompt
//!                      └─ strict JSON validation, one repair retry → AnalysisRun { status, output, meta, pseudonyms }
//! ```
//!
//! * [`provider`] — the [`LlmProvider`] trait and HTTP adapters speaking each
//!   provider's own wire protocol (reqwest + rustls/ring, no vendor SDKs),
//!   with error classification ([`LlmError`]) and retries (exponential
//!   backoff + jitter, `Retry-After` honoured) for retryable classes only.
//! * [`router`] — [`AiTask`] → [`Route`] (model + fallbacks + parameters).
//! * [`privacy`] — [`DataPolicy`], [`sanitize_events`], pseudonyms with a
//!   reverse map, secret redaction, event selection and token fitting.
//! * [`prompt`] — prompt construction hardened against prompt injection.
//! * [`output`] — JSON extraction and schema validation of answers.
//! * [`tasks`] — the analysis tasks, verification + [`combine`], reports.
//! * [`modules`] — [`ai_modules`] manifests for the module registry.
//!
//! ## Safety model
//!
//! * **Advisory only.** The library returns data structures; it never acts.
//!   Remediation proposals are filtered against an allow-list supplied by the
//!   caller and still go through the server's remediation policies.
//! * **No tools.** [`ChatRequest`] has no field for tools/functions, so no
//!   adapter can offer them to a model.
//! * **Telemetry is untrusted.** Evidence is placed only in the user message,
//!   inside a data block with a random 128-bit boundary announced in the
//!   (fixed) system instructions; boundary look-alikes in the data are
//!   neutralized and control/bidi/zero-width characters stripped. A heuristic
//!   flags injection phrasing (`meta.injection`) without altering the data.
//! * **Strict output.** One JSON object, validated (required fields, enums,
//!   ranges); one repair retry; otherwise `invalid_output` — never a guess.
//! * **Data minimisation.** Per provider class (local / external) a
//!   [`DataPolicy`] decides which identifying fields leave the server;
//!   disallowed values become stable pseudonyms. Secrets are always redacted.
//!   In local-only mode non-local providers are refused with
//!   [`LlmError::BlockedByPolicy`] before any network activity.
//! * **Secrets.** API keys are [`SecretString`] (zeroized, `***` in `Debug`,
//!   never serialized), sent only in headers (also for Gemini), marked
//!   sensitive, scrubbed from provider error messages; transport errors are
//!   stripped of URLs; redirects are not followed (custom auth headers would
//!   otherwise be replayed to another host).
//!
//! ## TLS
//!
//! reqwest is built with `rustls-no-provider`; [`build_provider`] installs
//! rustls' **ring** provider as the process default if none is installed.

pub mod config;
pub mod error;
pub mod modules;
pub mod output;
pub mod privacy;
pub mod prompt;
pub mod provider;
pub mod router;
pub mod secret;
pub mod tasks;

pub use config::{ProviderConfig, ProviderKind, ProviderKindInfo, provider_kinds, url_host_port};
pub use error::{ErrorSummary, LlmError};
pub use modules::ai_modules;
pub use output::{
    Agreement, AnalysisOutput, AnalysisRequirements, ProposedRemediation, ReportOutput, Verdict, VerificationOutput, extract_json_object,
    parse_analysis, parse_report, parse_verification,
};
pub use privacy::{
    DataPolicy, PolicySet, PseudonymKind, PseudonymMap, Redactions, SanitizeOptions, Sanitized, Sanitizer, estimate_tokens, redact_secrets,
    sanitize_events, sanitize_events_with,
};
pub use prompt::{EvidenceSection, InjectionReport, Prompt, build_prompt, detect_injection};
pub use provider::{
    BuildOptions, ChatMessage, ChatRequest, ChatResponse, ConnectionTest, LlmProvider, ModelInfo, RetryPolicy, Role, TokenUsage,
    build_provider, build_provider_with,
};
pub use router::{
    AiTask, Attempt, BreakerStatus, Candidate, ExecuteOptions, ModelRef, Route, RouteFailure, RoutedResponse, Router, RouterConfig,
    TokenBudget,
};
pub use secret::SecretString;
pub use tasks::{
    AllowedAction, AnalysisInput, AnalysisRun, AnalysisStatus, Analyzer, AnalyzerOptions, Consensus, ConsensusStatus, DetectionSummary,
    IncidentContext, ReportInput, RunMeta, SystemContext, combine,
};
