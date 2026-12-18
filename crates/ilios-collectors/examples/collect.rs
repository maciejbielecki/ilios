//! Run one collector standalone and print what it produces.
//!
//! ```text
//! cargo run -p ilios-collectors --example collect -- <module-id> [settings.json|-] [seconds] [state_dir]
//! ```
//!
//! Prints the capability report (one JSON line per capability, prefixed
//! `probe:`), every event as a JSON line, and the final health (`health:`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use ilios_collectors::{collectors, harness};
use ilios_core::{PrivacyPolicy, PrivilegeLevel, ProbeEnv};

#[tokio::main]
async fn main() -> ExitCode {
    ilios_collectors::healthcheck::ensure_crypto_provider();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let all = collectors();
    let Some(id) = args.first() else {
        eprintln!("usage: collect <module-id> [settings.json|-] [seconds] [state_dir]");
        eprintln!("modules: {}", all.iter().map(|c| c.manifest().id).collect::<Vec<_>>().join(", "));
        return ExitCode::from(2);
    };
    let Some(c) = all.into_iter().find(|c| c.manifest().id == *id) else {
        eprintln!("unknown module {id}");
        return ExitCode::from(2);
    };
    let settings = match args.get(1).map(String::as_str) {
        None | Some("-") => c.manifest().default_settings,
        Some(p) => {
            match std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string())) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("cannot read settings {p}: {e}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);
    let state_dir = args.get(3).map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join(format!("ilios-collect-{id}")));
    if let Err(e) = std::fs::create_dir_all(&state_dir) {
        eprintln!("cannot create state dir {}: {e}", state_dir.display());
        return ExitCode::from(2);
    }

    let env = ProbeEnv { host: harness::local_host(), privilege: PrivilegeLevel::default(), settings: settings.clone() };
    for cap in c.probe(&env).await {
        println!("probe: {}", serde_json::to_string(&cap).unwrap_or_default());
    }

    let mut run = harness::start(c, settings, state_dir, PrivacyPolicy::default());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            ev = run.rx.recv() => match ev {
                Some(ev) => println!("{}", serde_json::to_string(&ev).unwrap_or_default()),
                None => break,
            },
        }
    }
    let (result, health, rest) = run.stop().await;
    for ev in rest {
        println!("{}", serde_json::to_string(&ev).unwrap_or_default());
    }
    println!("health: {}", serde_json::to_string(&health).unwrap_or_default());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("collector error: {e}");
            ExitCode::FAILURE
        }
    }
}
