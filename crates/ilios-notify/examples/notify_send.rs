//! Send a sample notification through a channel defined in a JSON file.
//!
//! ```text
//! cargo run -p ilios-notify --example notify_send -- <channel.json> [--test] [--severity high] [--title "..."]
//! ```
//!
//! `channel.json`:
//! ```json
//! { "kind": "telegram", "config": { "bot_token": "…", "chat_id": "-100…" } }
//! ```
//! Optional top-level `"allow_private_addresses": false` and `"timeout_secs": 15`.
//! Exit code 0 on success, 1 on delivery failure, 2 on usage/config errors.
//! Errors are printed redacted (the secrets in the file never reach the output).

use std::process::ExitCode;
use std::time::Duration;

use ilios_core::{OsFamily, Severity};
use ilios_notify::{AddressPolicy, ChannelOptions, Notification, Trigger, build_channel_with, validate_config};

fn usage() -> ExitCode {
    eprintln!("usage: notify_send <channel.json> [--test] [--severity info|low|medium|high|critical] [--title TEXT]");
    ExitCode::from(2)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    ilios_notify::ensure_crypto_provider();

    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else { return usage() };
    let mut test = false;
    let mut severity = Severity::High;
    let mut title = "Possible SSH brute force against web-1".to_string();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--test" => test = true,
            "--severity" => match args.next().and_then(|s| s.parse().ok()) {
                Some(s) => severity = s,
                None => return usage(),
            },
            "--title" => match args.next() {
                Some(t) => title = t,
                None => return usage(),
            },
            _ => return usage(),
        }
    }

    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let file: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{path} is not valid JSON: {e}");
            return ExitCode::from(2);
        }
    };
    let kind = file.get("kind").and_then(|k| k.as_str()).unwrap_or_default().to_string();
    let config = file.get("config").cloned().unwrap_or(serde_json::Value::Null);
    let opts = ChannelOptions {
        timeout: Duration::from_secs(file.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(15)),
        address_policy: AddressPolicy {
            allow_private_addresses: file.get("allow_private_addresses").and_then(|v| v.as_bool()).unwrap_or(true),
        },
        ..ChannelOptions::default()
    };
    if let Err(e) = validate_config(&kind, &config) {
        eprintln!("invalid channel config: {e}");
        return ExitCode::from(2);
    }
    let channel = match build_channel_with(&kind, &config, &opts) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot build channel: {e}");
            return ExitCode::from(2);
        }
    };

    let result = if test {
        channel.test().await
    } else {
        let mut n = Notification::new(
            Trigger::IncidentCreated,
            severity,
            title,
            "42 failed SSH logins for 'root' from 203.0.113.7 within 5 minutes.\n\
             Escaping check: <b>not bold</b> & *not italic* _x_ `code` @everyone [link](http://example.invalid)",
        )
        .with_field("Rule", "ssh-bruteforce")
        .with_field("Source IP", "203.0.113.7")
        .with_field("Count", "42");
        n.incident_ref = Some("INC-000042".into());
        n.system = Some("Production".into());
        n.host = Some("web-1".into());
        n.os = Some(OsFamily::Linux);
        n.url = Some("https://ilios.example.org/incidents/INC-000042".into());
        channel.send(&n).await
    };
    match result {
        Ok(r) => {
            println!("OK: {} via {kind} (attempts: {}, id: {})", r.detail, r.attempts, r.provider_message_id.unwrap_or_else(|| "-".into()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAILED [{}]: {e}", e.code());
            ExitCode::from(1)
        }
    }
}
