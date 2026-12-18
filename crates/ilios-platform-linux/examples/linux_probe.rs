//! Probe the Linux adapter and optionally run collectors, printing events as
//! JSON lines.
//!
//! ```text
//! linux_probe                       # host info, privilege, capability table
//! linux_probe --run all --secs 30   # also run every collector for 30 s
//! linux_probe --run linux.auth,linux.process --secs 60 --state /tmp/ilios-probe
//! linux_probe --run linux.filesystem --settings '{"paths":["/tmp/w"]}'
//! ```

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("linux_probe only runs on Linux");
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    use std::time::Duration;

    use ilios_core::{CollectorContext, EventSink, HealthHandle, PrivacyPolicy, ProbeEnv};
    use tokio_util::sync::CancellationToken;

    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let run = arg("--run");
    let secs: u64 = arg("--secs").and_then(|s| s.parse().ok()).unwrap_or(20);
    let state = arg("--state").unwrap_or_else(|| "/tmp/ilios-linux-probe".into());
    let settings_override: Option<serde_json::Value> = arg("--settings").map(|s| serde_json::from_str(&s)).transpose()?;
    let quiet = args.iter().any(|a| a == "--quiet");

    let adapter = ilios_platform_linux::adapter();
    let host = adapter.host_info();
    let privilege = adapter.privilege();
    eprintln!("== host\n{}", serde_json::to_string_pretty(&host)?);
    eprintln!("== privilege: {privilege:?}");
    eprintln!("== capabilities");
    eprintln!("{:<24} {:<30} {:<16} {:<14} detail", "module", "capability", "status", "mechanism");
    let collectors = adapter.collectors();
    for c in &collectors {
        let m = c.manifest();
        let env = ProbeEnv { host: host.clone(), privilege, settings: m.default_settings.clone() };
        for cap in c.probe(&env).await {
            eprintln!(
                "{:<24} {:<30} {:<16} {:<14} {}{}",
                m.id,
                cap.id,
                format!("{:?}", cap.status),
                cap.mechanism,
                cap.detail,
                if cap.requires_privilege { " [needs root]" } else { "" }
            );
        }
    }
    let Some(run) = run else { return Ok(()) };
    let selected: Vec<_> = collectors.into_iter().filter(|c| run == "all" || run.split(',').any(|r| r == c.manifest().id)).collect();
    if selected.is_empty() {
        return Err(format!("no collector matches {run}").into());
    }
    std::fs::create_dir_all(&state)?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(10_000);
    let cancel = CancellationToken::new();
    let mut tasks = Vec::new();
    for c in selected {
        let m = c.manifest();
        let settings = settings_override.clone().unwrap_or(m.default_settings.clone());
        let health = HealthHandle::new();
        let ctx = CollectorContext {
            settings,
            privacy: PrivacyPolicy::default(),
            sink: EventSink::new(tx.clone(), &m.id, &host.hostname, health.clone()),
            health: health.clone(),
            cancel: cancel.child_token(),
            host: host.clone(),
            privilege,
            state_dir: std::path::PathBuf::from(&state).join(&m.id),
        };
        std::fs::create_dir_all(&ctx.state_dir)?;
        let c: Arc<dyn ilios_core::Collector> = c.clone();
        eprintln!("== running {} for {secs}s", m.id);
        tasks.push((m.id.clone(), health, tokio::spawn(async move { c.run(ctx).await })));
    }
    drop(tx);
    let deadline = tokio::time::sleep(Duration::from_secs(secs));
    tokio::pin!(deadline);
    let mut n = 0u64;
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            ev = rx.recv() => match ev {
                Some(ev) => {
                    n += 1;
                    if !quiet {
                        println!("{}", serde_json::to_string(&ev)?);
                    }
                }
                None => break,
            }
        }
    }
    cancel.cancel();
    for (id, health, t) in tasks {
        let r = tokio::time::timeout(Duration::from_secs(5), t).await;
        let h = health.snapshot();
        eprintln!("== {id}: health {}, result {:?}", serde_json::to_string(&h)?, r.map(|j| j.map(|x| x.map_err(|e| e.to_string()))));
    }
    eprintln!("== {n} events");
    Ok(())
}
