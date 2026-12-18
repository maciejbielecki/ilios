//! Live check of the Windows adapter.
//!
//! ```text
//! cargo run -p ilios-platform-windows --example win_probe -- [--run SECS] [--modules id,id,...]
//!     [--set id=JSON | --set id=@settings.json]... [--state DIR] [--all]
//! ```
//!
//! Prints host info, privileges and the capability table of every module;
//! with `--run` it runs the selected modules (default: all enabled by default,
//! `--all` adds the disabled ones) for SECS seconds and prints every event as
//! one JSON line on stdout. Diagnostics go to stderr.

#[cfg(windows)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::HashMap;
    use std::time::Duration;

    use ilios_core::{CapabilityStatus, CollectorContext, EventSink, HealthHandle, PrivacyPolicy, ProbeEnv};

    let mut run_secs: Option<u64> = None;
    let mut only: Option<Vec<String>> = None;
    let mut settings: HashMap<String, serde_json::Value> = HashMap::new();
    let mut state: Option<std::path::PathBuf> = None;
    let mut all = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--run" => run_secs = Some(args.next().ok_or("--run SECS")?.parse()?),
            "--modules" => only = Some(args.next().ok_or("--modules list")?.split(',').map(str::to_string).collect()),
            "--set" => {
                let v = args.next().ok_or("--set id=JSON")?;
                let (id, json) = v.split_once('=').ok_or("--set id=JSON")?;
                // `id=@file.json` reads the settings from a file.
                let text = match json.strip_prefix('@') {
                    Some(path) => std::fs::read_to_string(path)?,
                    None => json.to_string(),
                };
                settings.insert(id.to_string(), serde_json::from_str(&text)?);
            }
            "--state" => state = Some(args.next().ok_or("--state DIR")?.into()),
            "--all" => all = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }

    let adapter = ilios_platform_windows::adapter();
    let host = adapter.host_info();
    let p = ilios_platform_windows::privileges();
    eprintln!("== host\n{}", serde_json::to_string_pretty(&host)?);
    eprintln!(
        "== privilege: {:?} (elevated={}, local_system={}, admin_not_elevated={}, event_log_readers={}, performance_log_users={}, integrity={:?})",
        adapter.privilege(),
        p.elevated,
        p.local_system,
        p.admin_not_elevated,
        p.event_log_readers,
        p.performance_log_users,
        p.integrity
    );

    eprintln!("== capabilities");
    let collectors = adapter.collectors();
    for c in &collectors {
        let m = c.manifest();
        let env = ProbeEnv {
            host: host.clone(),
            privilege: adapter.privilege(),
            settings: settings.get(&m.id).cloned().unwrap_or(serde_json::json!({})),
        };
        eprintln!("-- {} (enabled_by_default={})", m.id, m.enabled_by_default);
        for cap in c.probe(&env).await {
            let st = match cap.status {
                CapabilityStatus::Supported => "supported",
                CapabilityStatus::Limited => "limited",
                CapabilityStatus::Unavailable => "unavailable",
                CapabilityStatus::NotImplemented => "not_implemented",
            };
            eprintln!(
                "   {:<52} {:<16} {:<28} {}{}",
                cap.id,
                st,
                cap.mechanism,
                if cap.requires_privilege { "[needs elevation] " } else { "" },
                cap.detail
            );
        }
    }

    let Some(secs) = run_secs else { return Ok(()) };
    let state_root = state.unwrap_or_else(|| std::env::temp_dir().join("ilios-win-probe"));
    let cancel = tokio_util::sync::CancellationToken::new();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    let mut tasks = Vec::new();
    let mut healths = Vec::new();
    for c in collectors {
        let m = c.manifest();
        let selected = match &only {
            Some(list) => list.contains(&m.id),
            None => all || m.enabled_by_default,
        };
        if !selected {
            continue;
        }
        let health = HealthHandle::new();
        let dir = state_root.join(&m.id);
        std::fs::create_dir_all(&dir)?;
        let ctx = CollectorContext {
            settings: settings.get(&m.id).cloned().unwrap_or(serde_json::json!({})),
            privacy: PrivacyPolicy::default(),
            sink: EventSink::new(tx.clone(), &m.id, &host.hostname, health.clone()),
            health: health.clone(),
            cancel: cancel.clone(),
            host: host.clone(),
            privilege: adapter.privilege(),
            state_dir: dir,
        };
        eprintln!("== starting {}", m.id);
        healths.push((m.id.clone(), health));
        tasks.push((m.id.clone(), tokio::spawn(async move { c.run(ctx).await })));
    }
    drop(tx);
    let deadline = tokio::time::sleep(Duration::from_secs(secs));
    tokio::pin!(deadline);
    let mut count = 0usize;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            ev = rx.recv() => match ev {
                Some(ev) => {
                    count += 1;
                    println!("{}", serde_json::to_string(&ev)?);
                }
                None => break,
            },
        }
    }
    cancel.cancel();
    for (id, t) in tasks {
        match tokio::time::timeout(Duration::from_secs(10), t).await {
            Ok(Ok(Ok(()))) => eprintln!("== {id}: stopped"),
            Ok(Ok(Err(e))) => eprintln!("== {id}: error: {e}"),
            Ok(Err(e)) => eprintln!("== {id}: panicked: {e}"),
            Err(_) => eprintln!("== {id}: did not stop within 10 s"),
        }
    }
    for (id, h) in healths {
        let s = h.snapshot();
        eprintln!("== health {id}: {:?} {}", s.state, s.detail);
    }
    eprintln!("== {count} events");
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("win_probe only runs on Windows");
}
