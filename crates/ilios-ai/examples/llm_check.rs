//! Check a real LLM endpoint: connection test, model list, one sample
//! classification.
//!
//! ```text
//! cargo run -p ilios-ai --example llm_check -- --kind ollama --base-url http://127.0.0.1:11434 --model llama3.1:8b
//! cargo run -p ilios-ai --example llm_check -- --kind openai --model <model> --api-key-env OPENAI_API_KEY
//! ```
//!
//! Options: `--kind <kind>` (required), `--model <id>` (required for the
//! classification), `--base-url <url>`, `--api-key-env <VAR>` (the key is
//! read from that environment variable, never from the command line),
//! `--local <true|false>`, `--timeout <secs>`, `--settings <json>`,
//! `--context <tokens>`.

use std::process::ExitCode;
use std::sync::Arc;

use chrono::Utc;
use ilios_ai::{
    AiTask, AllowedAction, AnalysisInput, Analyzer, AnalyzerOptions, DetectionSummary, IncidentContext, ModelRef, ProviderConfig,
    ProviderKind, Route, Router, SecretString, build_provider,
};
use ilios_core::{AuthInfo, Event, EventCategory, Outcome, Severity};
use uuid::Uuid;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn sample_input() -> AnalysisInput {
    let now = Utc::now();
    let mut events = Vec::new();
    for i in 0..8 {
        let mut e = Event::new("linux.auth", EventCategory::Authentication, "login_failed")
            .at(now - chrono::Duration::seconds(60 - i))
            .severity(Severity::Low)
            .outcome(Outcome::Failure)
            .message(format!("Failed password for invalid user admin from 198.51.100.23 port {}", 50000 + i))
            .auth(AuthInfo {
                user: Some("admin".into()),
                src_ip: Some("198.51.100.23".into()),
                method: Some("password".into()),
                service: Some("sshd".into()),
                ..Default::default()
            });
        e.host = "web-01".into();
        events.push(e);
    }
    let mut ok = Event::new("linux.auth", EventCategory::Authentication, "login_success")
        .at(now)
        .severity(Severity::High)
        .outcome(Outcome::Success)
        .message("Accepted password for deploy from 198.51.100.23 port 50100")
        .auth(AuthInfo {
            user: Some("deploy".into()),
            src_ip: Some("198.51.100.23".into()),
            method: Some("password".into()),
            service: Some("sshd".into()),
            ..Default::default()
        });
    ok.host = "web-01".into();
    events.push(ok);
    AnalysisInput {
        incident: IncidentContext {
            title: "SSH brute force followed by successful login".into(),
            description: "8 failed SSH logins from one source, then a successful password login.".into(),
            severity: Severity::High,
            category: Some("authentication".into()),
            event_count: events.len() as u64,
            detections: vec![DetectionSummary {
                rule_id: "linux.ssh.bruteforce_success".into(),
                rule_name: "SSH brute force with success".into(),
                severity: Severity::High,
                description: ">=5 failures then success from the same IP within 5 minutes".into(),
                mitre: vec!["T1110".into()],
            }],
            ..Default::default()
        },
        events,
        allowed_actions: vec![
            AllowedAction { action_type: "block_ip".into(), description: "params: {\"ip\": string}".into() },
            AllowedAction { action_type: "disable_user".into(), description: "params: {\"user\": string}".into() },
        ],
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // CONTRIBUTING rule 1: ring provider (deprecated in rustls 0.23.48 for lack of PQ kx; mandated by policy).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let args: Vec<String> = std::env::args().collect();
    let Some(kind) = arg(&args, "--kind").and_then(|k| k.parse::<ProviderKind>().ok()) else {
        eprintln!(
            "usage: llm_check --kind <openai|anthropic|openrouter|gemini|ollama|lmstudio|vllm|localai|openai_compatible|custom> --model <id> [--base-url URL] [--api-key-env VAR] [--local true|false] [--timeout SECS] [--settings JSON] [--context TOKENS]"
        );
        return ExitCode::from(2);
    };
    let mut cfg = ProviderConfig::new(kind, "llm_check");
    if let Some(u) = arg(&args, "--base-url") {
        cfg.base_url = u;
    }
    if let Some(var) = arg(&args, "--api-key-env") {
        match std::env::var(&var) {
            Ok(v) if !v.is_empty() => cfg.api_key = Some(SecretString::new(v)),
            _ => {
                eprintln!("environment variable {var} is not set");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(l) = arg(&args, "--local") {
        cfg.is_local = l == "true";
    }
    if let Some(t) = arg(&args, "--timeout").and_then(|t| t.parse().ok()) {
        cfg.timeout_secs = t;
    }
    if let Some(s) = arg(&args, "--settings") {
        match serde_json::from_str(&s) {
            Ok(v) => cfg.settings = v,
            Err(e) => {
                eprintln!("--settings is not valid JSON: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let provider = match build_provider(&cfg) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::from(2);
        }
    };
    println!("provider: {} ({}), base_url {}, local {}", cfg.name, kind, cfg.effective_base_url(), cfg.is_local);

    let t = provider.test_connection().await;
    println!("\n== test_connection: ok={} latency={}ms detail={}", t.ok, t.latency_ms, t.detail);

    match provider.list_models().await {
        Ok(models) => {
            println!("\n== list_models: {} model(s)", models.len());
            for m in models.iter().take(30) {
                println!("  - {} (context {:?})", m.id, m.context_tokens);
            }
        }
        Err(e) => println!("\n== list_models: error [{}] {e}", e.kind()),
    }

    let Some(model) = arg(&args, "--model") else {
        println!("\n(no --model given: skipping sample classification)");
        return if t.ok { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    };
    let id = Uuid::new_v4();
    let router = Arc::new(Router::default());
    router.upsert_provider(id, provider);
    let mut mref = ModelRef::new(id, model);
    if let Some(c) = arg(&args, "--context").and_then(|c| c.parse().ok()) {
        mref = mref.with_context(c);
    }
    let mut route = Route::new(mref);
    route.max_output_tokens = 2000;
    router.set_route(AiTask::Classification, route);
    let analyzer = Analyzer::new(router, AnalyzerOptions::default());
    let run = analyzer.analyze(AiTask::Classification, &sample_input()).await;
    println!("\n== classification: status={} duration={}ms usage={:?}", run.status.as_str(), run.meta.duration_ms, run.meta.usage);
    println!("   repair_attempted={} validation_error={:?}", run.meta.repair_attempted, run.meta.validation_error);
    println!("   injection_suspected={} redactions={:?}", run.meta.injection.suspected, run.meta.redactions);
    if let Some(e) = &run.error {
        println!("   error [{}]: {e}", e.kind());
    }
    if let Some(out) = run.output_restored() {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    }
    if run.status == ilios_ai::AnalysisStatus::Ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
