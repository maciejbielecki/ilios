//! `ilios-agent` command line.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use ilios_agent::agent::{self, AgentOptions};
use ilios_agent::buffer::Buffer;
use ilios_agent::config::{AgentConfig, PrivilegeMode};
use ilios_agent::enroll::{self, EnrollParams, EnrollSource};
use ilios_agent::identity::Identity;
use ilios_agent::runtime::{PROBE_TIMEOUT, Registry, probe};
use ilios_agent::status::StatusSnapshot;
use ilios_core::{CollectorContext, EventSink, HealthHandle, ProbeEnv};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "ilios-agent", version, about = "ILIOS monitoring agent", propagate_version = true)]
struct Cli {
    /// Path of agent.toml (default: /etc/ilios/agent.toml or %ProgramData%\ILIOS\agent\agent.toml).
    #[arg(long, global = true, env = "ILIOS_AGENT_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent in the foreground.
    Run {
        /// Started by the service manager (Windows: SCM dispatcher).
        #[arg(long)]
        service: bool,
        /// Override `privilege_mode` from agent.toml.
        #[arg(long, value_parser = ["single", "separated"])]
        privilege_mode: Option<String>,
    },
    /// Run the privileged collector helper (root / LocalSystem; separated mode).
    Helper {
        #[arg(long)]
        service: bool,
    },
    /// Enroll this agent with an ILIOS server.
    Enroll(EnrollArgs),
    /// Show identity, connection, buffer and module health.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// List modules with manifests and a live capability probe.
    Modules {
        #[arg(long)]
        json: bool,
    },
    /// Run one collector locally and print its events as JSON lines (diagnostic).
    Collect {
        #[arg(long)]
        module: String,
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        /// JSON file with module settings (default: the manifest defaults).
        #[arg(long)]
        settings: Option<PathBuf>,
    },
    /// Let the privileged helper accept updates signed with the key of the
    /// server this agent is enrolled with (as administrator, after enrolling
    /// with another server).
    PinUpdateKey,
    /// Host actions ordered by the server (`[response]` in agent.toml), as
    /// administrator: say what would work on this computer, or end an isolation.
    Response {
        #[arg(value_parser = ["check", "release"])]
        action: String,
    },
    /// Manage the system service(s).
    Service {
        #[arg(value_parser = ["install", "uninstall", "start", "stop"])]
        action: String,
    },
    /// Print version information.
    Version,
    /// Started by the privileged helper outside its service: run the prepared
    /// package installer.
    #[command(hide = true)]
    InstallStaged { dir: PathBuf },
    /// Used by the Windows installer after it copied the files: start the
    /// services when this agent is enrolled and wait until they run.
    #[command(hide = true)]
    InstallerStart {
        /// Write the reason of a failure to this file (removed on success).
        #[arg(long, value_name = "PATH")]
        error_file: Option<PathBuf>,
    },
}

#[derive(Args)]
#[command(
    group(clap::ArgGroup::new("bundle_source").args(["bundle", "bundle_file", "bundle_stdin", "installer_answers"]).multiple(false)),
    after_help = "The bundle is a secret. Prefer --bundle-file or --bundle-stdin: a value given with --bundle \
                  is visible to other users in process listings and is kept in shell history.\n\
                  Examples:\n  ilios-agent enroll --bundle-file bundle.txt\n  \
                  Get-Content bundle.txt | ilios-agent enroll --bundle-stdin      (PowerShell)\n  \
                  ilios-agent enroll --bundle-stdin < bundle.txt                  (sh / cmd)"
)]
struct EnrollArgs {
    /// Read the enrollment bundle from this file (recommended). Surrounding
    /// whitespace, CR/LF and a byte-order mark are ignored; UTF-8 and UTF-16 are accepted.
    #[arg(long, value_name = "PATH", conflicts_with_all = ["server", "token", "ca_fingerprint", "ca_file"])]
    bundle_file: Option<PathBuf>,
    /// Read the enrollment bundle as one line from standard input (recommended).
    #[arg(long, conflicts_with_all = ["server", "token", "ca_fingerprint", "ca_file"])]
    bundle_stdin: bool,
    /// Used by the Windows installer: read `bundle=ILIOS1…` from this file
    /// and delete the file.
    #[arg(long, value_name = "PATH", hide = true, conflicts_with_all = ["server", "token", "ca_fingerprint", "ca_file"])]
    installer_answers: Option<PathBuf>,
    /// Write the reason of a failure to this file (removed on success); for
    /// installers, which cannot show this command's output.
    #[arg(long, value_name = "PATH", hide = true)]
    error_file: Option<PathBuf>,
    /// Enrollment bundle `ILIOS1.…` on the command line (visible in process
    /// listings and shell history; prefer --bundle-file or --bundle-stdin).
    #[arg(long, value_name = "ILIOS1...", conflicts_with_all = ["server", "token", "ca_fingerprint", "ca_file"])]
    bundle: Option<String>,
    /// gRPC URL of the server, e.g. https://ilios.example.org:8444
    #[arg(long, requires = "token")]
    server: Option<String>,
    /// One-time enrollment token.
    #[arg(long, requires = "server")]
    token: Option<String>,
    /// SHA-256 fingerprint of the ILIOS agent CA.
    #[arg(long)]
    ca_fingerprint: Option<String>,
    /// PEM file with the ILIOS agent CA certificate.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Friendly agent name (default: host name).
    #[arg(long)]
    name: Option<String>,
    /// Replace an existing identity.
    #[arg(long)]
    force: bool,
    /// Succeed without doing anything when this agent is enrolled already
    /// (installers: reinstalling or updating must not need a new bundle).
    #[arg(long, conflicts_with = "force")]
    keep_existing: bool,
}

fn init_logging(cfg: &AgentConfig, log_file: Option<PathBuf>) {
    ilios_agent::logging::init(cfg, log_file.as_deref());
}

/// The bundle from whichever of `--bundle`, `--bundle-file`, `--bundle-stdin`
/// was given (clap enforces that at most one is).
fn bundle_from_args(a: &EnrollArgs) -> Result<Option<String>> {
    if let Some(p) = &a.bundle_file {
        return enroll::read_bundle_file(p).map(Some);
    }
    if let Some(p) = &a.installer_answers {
        return enroll::read_installer_answers(p).map(Some);
    }
    if a.bundle_stdin {
        let stdin = std::io::stdin();
        if std::io::IsTerminal::is_terminal(&stdin) {
            eprintln!("Paste the enrollment bundle (ILIOS1…) and press Enter:");
        }
        return enroll::read_bundle_line(stdin.lock()).map(Some);
    }
    Ok(a.bundle.clone())
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        // Threads start on demand. Several collectors keep one for good (file
        // and process watchers), and a hanging probe cannot be taken back.
        .max_blocking_threads(16)
        .enable_all()
        .thread_name("ilios-agent")
        .build()
        .context("cannot start the async runtime")
}

fn main() {
    ilios_pki::tls::install_default_provider();
    let cli = Cli::parse();
    match real_main(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}

/// `ilios-agent enroll`: resolve the bundle or the manual parameters and enroll.
fn enroll_command(cfg: &AgentConfig, a: EnrollArgs) -> Result<i32> {
    if a.keep_existing && ilios_agent::identity::Identity::exists(&cfg.state_dir) {
        if let Some(p) = &a.installer_answers {
            let _ = std::fs::remove_file(p); // it may hold a bundle: do not leave it behind
        }
        println!("already enrolled: keeping the identity in {}", cfg.state_dir.display());
        return Ok(0);
    }
    let source = match bundle_from_args(&a)? {
        Some(b) => EnrollSource::Bundle(b),
        None => EnrollSource::Manual {
            server: a.server.ok_or_else(|| {
                anyhow!("an enrollment bundle (--bundle-file, --bundle-stdin or --bundle) or --server/--token is required")
            })?,
            token: a.token.ok_or_else(|| anyhow!("--token is required"))?,
            ca_fingerprint: a.ca_fingerprint,
            ca_file: a.ca_file,
        },
    };
    let admin = ilios_agent::platform::privilege() == ilios_core::PrivilegeLevel::Full;
    let helper_dir = admin.then(|| cfg.helper_dir());
    let params = EnrollParams { source, name: a.name, force: a.force, state_dir: cfg.state_dir.clone(), helper_dir };
    let ident = runtime()?.block_on(enroll::enroll(&params))?;
    println!("enrolled: agent {} in system {}", ident.agent_id, ident.system_id);
    println!("server:   {}", ident.server_url);
    println!("identity: {} (certificate valid until {})", cfg.state_dir.display(), ident.cert_not_after);
    println!("next:     start the agent (`ilios-agent service start` or `ilios-agent run`)");
    Ok(0)
}

/// Record the outcome of an installer-driven step where the person installing
/// can read it: an installer cannot show a child process's output.
fn record_outcome(error_file: &std::path::Path, headline: &str, advice: &str, result: &Result<i32>) {
    match result {
        Ok(_) => {
            let _ = std::fs::remove_file(error_file);
        }
        Err(e) => {
            let text = format!(
                "{headline}\r\n\r\nReason: {e:#}\r\n\r\nThis version was not installed; one that was here before stays. {advice}\r\n"
            );
            let _ = error_file.parent().map(std::fs::create_dir_all);
            // Replace, never write through, whatever is there: other users may create files in this folder.
            let _ = std::fs::remove_file(error_file);
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(error_file) {
                let _ = std::io::Write::write_all(&mut f, text.as_bytes());
            }
        }
    }
}

/// `ilios-agent installer-start`: see [`Cmd::InstallerStart`].
fn installer_start(cfg: &AgentConfig) -> Result<i32> {
    if !ilios_agent::identity::Identity::exists(&cfg.state_dir) {
        println!("not enrolled: the services are installed but not started (enroll with `ilios-agent enroll`)");
        return Ok(0);
    }
    #[cfg(windows)]
    {
        use ilios_agent::service::{HELPER_SERVICE, MAIN_SERVICE, startup_error};
        for name in [HELPER_SERVICE, MAIN_SERVICE] {
            startup_error::clear(name);
        }
        if let Err(e) = ilios_agent::service::windows::start_and_wait(std::time::Duration::from_secs(30)) {
            let mut causes: Vec<String> = [HELPER_SERVICE, MAIN_SERVICE].into_iter().filter_map(startup_error::read).collect();
            // The helper cannot leave its reason in a folder that it does not trust.
            if let Err(e) = ilios_agent::trust::prepare(&cfg.helper_dir()) {
                causes.push(format!("{HELPER_SERVICE}: {e:#}"));
            }
            return Err(if causes.is_empty() { e } else { anyhow!("{} ({e:#})", causes.join("; ")) });
        }
        println!("services started");
        Ok(0)
    }
    #[cfg(not(windows))]
    bail!("installer-start is for the Windows installer; on Linux the package scripts start the systemd units")
}

fn real_main(cli: Cli) -> Result<i32> {
    // The version needs no configuration: an installed agent's agent.toml is
    // unreadable for ordinary users, and `version` must still answer them.
    if matches!(cli.cmd, Cmd::Version) {
        println!(
            "ilios-agent {} (contract {}, {} {})",
            ilios_agent::VERSION,
            ilios_core::CONTRACT_VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        return Ok(0);
    }
    if let Cmd::InstallStaged { dir } = &cli.cmd {
        ilios_agent::installer::run(dir)?;
        return Ok(0);
    }
    // Everything else happens inside the service: only a service that has
    // started and then fails is started again by its failure actions.
    #[cfg(windows)]
    if let Cmd::Run { service: true, .. } | Cmd::Helper { service: true } = &cli.cmd {
        return run_windows_service(cli);
    }
    if let Cmd::Run { .. } | Cmd::Helper { .. } = &cli.cmd {
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        return run_process(cli, cancel, async move {
            ilios_agent::service::shutdown_signal().await;
            c.cancel();
        });
    }
    let (cfg, cfg_path) = match AgentConfig::load(cli.config.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            // An installer cannot show this command's output.
            if let Cmd::Enroll(EnrollArgs { error_file: Some(f), .. }) | Cmd::InstallerStart { error_file: Some(f) } = &cli.cmd {
                let advice = "Correct the cause and run the installer again.";
                record_outcome(f, "ILIOS agent setup cannot use the existing configuration.", advice, &Err(anyhow!("{e:#}")));
            }
            return Err(e);
        }
    };
    match cli.cmd {
        Cmd::Version | Cmd::InstallStaged { .. } | Cmd::Run { .. } | Cmd::Helper { .. } => unreachable!("handled above"),
        Cmd::Enroll(a) => {
            init_logging(&cfg, None);
            let error_file = a.error_file.clone();
            let result = enroll_command(&cfg, a);
            if let Some(f) = &error_file {
                record_outcome(
                    f,
                    "ILIOS agent setup could not connect this computer to the ILIOS server.",
                    "Check that the enrollment bundle is complete and has not been used or expired, and that this \
                     computer can reach the ILIOS server; then run the installer again.",
                    &result,
                );
            }
            result
        }
        Cmd::InstallerStart { error_file } => {
            init_logging(&cfg, None);
            let result = installer_start(&cfg);
            if let Some(f) = &error_file {
                record_outcome(
                    f,
                    "ILIOS agent setup could not start the agent services.",
                    "The logs are in C:\\ProgramData\\ILIOS\\agent: logs\\agent.log and state-helper\\logs\\helper.log. Run the installer again after correcting the cause.",
                    &result,
                );
            }
            result
        }
        Cmd::PinUpdateKey => {
            if ilios_agent::platform::privilege() != ilios_core::PrivilegeLevel::Full {
                bail!("run this command as root / Administrator");
            }
            let ident = Identity::load(&cfg.state_dir)?;
            let id = ilios_agent::trust::pin(&cfg.helper_dir(), &ident)?;
            println!("updates and allowed host actions are now accepted from {} (key {id})", ident.server_url);
            ilios_agent::response::cli::server_pinned(&cfg);
            Ok(0)
        }
        Cmd::Status { json } => status(&cfg, &cfg_path, json),
        Cmd::Modules { json } => {
            init_logging(&AgentConfig { log_level: "warn".into(), ..cfg.clone() }, None);
            runtime()?.block_on(modules(&cfg, json))
        }
        Cmd::Collect { module, seconds, settings } => {
            init_logging(&AgentConfig { log_level: "warn".into(), ..cfg.clone() }, None);
            runtime()?.block_on(collect(&cfg, &module, seconds, settings))
        }
        Cmd::Response { action } => {
            init_logging(&AgentConfig { log_level: "error".into(), ..cfg.clone() }, None);
            if action == "check" { ilios_agent::response::cli::check(&cfg) } else { ilios_agent::response::cli::release(&cfg) }
        }
        Cmd::Service { action } => service(&cfg, &action),
    }
}

/// Windows services have no console and log to a file; the others to stderr.
fn log_file_for(cfg: &AgentConfig, name: &str, service: bool) -> Option<PathBuf> {
    if !cfg!(windows) || !service {
        return None;
    }
    let dir = if name == "helper" {
        let helper_dir = cfg.helper_dir();
        let dir = ilios_agent::service::startup_error::helper_log_dir(&helper_dir);
        // When this fails the helper does not start either and records why.
        ilios_agent::trust::prepare(&helper_dir).and_then(|()| ilios_agent::trust::prepare(&dir)).ok()?;
        dir
    } else {
        cfg.state_dir.parent().unwrap_or(&cfg.state_dir).join("logs")
    };
    Some(dir.join(format!("{name}.log")))
}

/// `run` and `helper`. Undoes an update whose earlier starts failed before
/// doing anything that this version could fail at.
fn run_process(cli: Cli, cancel: CancellationToken, on_start: impl Future<Output = ()> + Send + 'static) -> Result<i32> {
    use ilios_agent::rollback::{Start, Store};
    use ilios_agent::state_lock::StateLock;
    let helper = matches!(cli.cmd, Cmd::Helper { .. });
    let helper_service = matches!(cli.cmd, Cmd::Helper { service: true });
    let dirs = AgentConfig::load_for_rollback(cli.config.as_deref());
    let dir = if helper { dirs.helper_dir() } else { dirs.state_dir };
    // Before the start is counted: a second process says nothing about this version.
    let lock = StateLock::at_start(&dir)?;
    let store = Store::new(&dir);
    match std::env::current_exe().map_err(Into::into).and_then(|exe| store.at_start(&exe)) {
        Ok(Start::Normal) => {}
        Ok(Start::RolledBack) => {
            eprintln!("this version failed to start repeatedly; the previous one is back in place");
            // Not from a helper started by hand: it has nothing to do with the installed agent.
            if helper_service && let Err(e) = ilios_agent::service::restart_main() {
                eprintln!("cannot restart the main process: {e:#}");
            }
            return Ok(ilios_agent::service::EXIT_RESTART);
        }
        // Not a reason to stop monitoring.
        Err(e) => eprintln!("warning: cannot check for a failed update: {e:#}"),
    }
    let (mut cfg, _) = AgentConfig::load(cli.config.as_deref())?;
    match cli.cmd {
        Cmd::Run { service, privilege_mode } => {
            if let Some(m) = privilege_mode {
                cfg.privilege_mode = m.parse()?;
            }
            init_logging(&cfg, log_file_for(&cfg, "agent", service));
            runtime()?.block_on(async move {
                tokio::spawn(on_start);
                agent::run(AgentOptions { service, lock, ..AgentOptions::new(cfg) }, cancel).await
            })
        }
        Cmd::Helper { service } => {
            init_logging(&cfg, log_file_for(&cfg, "helper", service));
            runtime()?.block_on(async move {
                tokio::spawn(on_start);
                ilios_agent::helper::run_helper(cfg, service, lock, cancel).await
            })
        }
        _ => bail!("not a service command"),
    }
}

#[cfg(windows)]
fn run_windows_service(cli: Cli) -> Result<i32> {
    use ilios_agent::service::{HELPER_SERVICE, MAIN_SERVICE, startup_error, windows::run_as_service};
    use std::sync::atomic::{AtomicI32, Ordering};
    let name = if matches!(cli.cmd, Cmd::Helper { .. }) { HELPER_SERVICE } else { MAIN_SERVICE };
    let code = std::sync::Arc::new(AtomicI32::new(0));
    let c2 = code.clone();
    run_as_service(
        name,
        Box::new(move |cancel| {
            let c = run_process(cli, cancel, async {}).unwrap_or_else(|e| {
                tracing::error!(error = %format!("{e:#}"), "{name} failed");
                // The log starts only after the configuration, and an installer cannot show it.
                startup_error::record(name, &format!("{e:#}"));
                1
            });
            c2.store(c, Ordering::SeqCst);
            c
        }),
    )?;
    Ok(code.load(Ordering::SeqCst))
}

fn status(cfg: &AgentConfig, cfg_path: &std::path::Path, json: bool) -> Result<i32> {
    let ident = Identity::load(&cfg.state_dir).ok();
    let snap = StatusSnapshot::read(&cfg.state_dir).ok();
    let buffer = Buffer::stats_readonly(&cfg.state_dir.join("buffer.db")).ok();
    let now = chrono::Utc::now();
    let running = snap.as_ref().is_some_and(|s| s.is_fresh(now));
    if json {
        let v = serde_json::json!({
            "config_file": cfg_path,
            "state_dir": cfg.state_dir,
            "enrolled": ident.is_some(),
            "identity": ident,
            "running": running,
            "snapshot": snap,
            "buffer": buffer,
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(0);
    }
    println!("config:      {}", cfg_path.display());
    println!("state dir:   {}", cfg.state_dir.display());
    match &ident {
        Some(i) => {
            println!("agent id:    {}", i.agent_id);
            println!("system id:   {}", i.system_id);
            println!("server:      {}", cfg.server_url.as_deref().unwrap_or(&i.server_url));
            println!("certificate: valid until {} ({:.0}% of lifetime left)", i.cert_not_after, i.remaining_fraction(now) * 100.0);
        }
        None => println!("identity:    NOT ENROLLED (run `ilios-agent enroll --bundle-file <file>`)"),
    }
    match &snap {
        Some(s) => {
            println!(
                "agent:       {} (pid {}, version {}, mode {}{})",
                if running { "running" } else { "not running" },
                s.pid,
                s.version,
                s.privilege_mode,
                if s.privilege_separated { ", helper connected" } else { "" }
            );
            println!("connection:  {}", if running && s.connected { "connected" } else { "not connected" });
            println!(
                "last contact:{}",
                s.last_contact.map(|t| format!(" {t} ({}s ago)", (now - t).num_seconds())).unwrap_or_else(|| " never".into())
            );
            if let Some(e) = &s.last_error {
                println!("last error:  {e}");
            }
            if let Some(u) = &s.update_status {
                println!("update:      {u}");
            }
            if let Some(sk) = s.clock_skew_ms {
                println!("clock skew:  {:.1}s", sk as f64 / 1000.0);
            }
            println!("config ver.: {}", s.applied_config_version);
            println!("sent:        {} events ({} rejected by the server)", s.sent_events, s.rejected_events);
            println!("footprint:   {:.1}% CPU, {:.1} MiB RSS", s.cpu_pct, s.rss_bytes as f64 / 1048576.0);
            if !s.modules.is_empty() {
                println!("modules:");
                for (id, h) in &s.modules {
                    println!(
                        "  {id:<32} {:<11} events={:<8} errors={:<4} restarts={:<3} {}",
                        format!("{:?}", h.state).to_lowercase(),
                        h.events_emitted,
                        h.errors,
                        h.restarts,
                        h.detail
                    );
                }
            }
        }
        None => println!("agent:       no status snapshot (the agent has not run with this state directory)"),
    }
    match buffer {
        Some(b) => println!(
            "buffer:      {} events, {:.2} MiB, {} dropped (limit reached){}",
            b.events,
            b.bytes as f64 / 1048576.0,
            b.dropped_events,
            b.oldest.map(|t| format!(", oldest {t}")).unwrap_or_default()
        ),
        None => println!("buffer:      none"),
    }
    Ok(0)
}

async fn modules(cfg: &AgentConfig, json: bool) -> Result<i32> {
    let reg = Registry::builtin();
    let host = ilios_agent::platform::host_info();
    let privilege = ilios_agent::platform::privilege();
    let mut out = Vec::new();
    for m in reg.manifests() {
        let c = reg.get(&m.id).cloned().ok_or_else(|| anyhow!("module vanished"))?;
        let env = ProbeEnv { host: host.clone(), privilege, settings: m.default_settings.clone() };
        let caps = probe(&m.id, c, env, PROBE_TIMEOUT).await;
        let in_helper = cfg.privilege_mode == PrivilegeMode::Separated && ilios_agent::helper::runs_in_helper(&m, cfg);
        out.push((m, caps, in_helper));
    }
    if json {
        let v: Vec<_> = out
            .iter()
            .map(|(m, c, h)| serde_json::json!({"manifest": m, "capabilities": c, "runs_in": if *h {"helper"} else {"main"}}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"host": host, "privilege": privilege, "rejected": reg.rejected, "modules": v})
            )?
        );
        return Ok(0);
    }
    println!("host {} ({} {}), privilege {:?}, {} module(s)", host.hostname, host.os_name, host.os_version, privilege, out.len());
    for r in &reg.rejected {
        println!("REJECTED: {r}");
    }
    for (m, caps, in_helper) in &out {
        println!();
        println!(
            "{} {} — {} [{}; default {}; runs in {}]",
            m.id,
            m.version,
            m.name,
            m.kind.as_str(),
            if m.enabled_by_default { "enabled" } else { "disabled" },
            if *in_helper { "helper" } else { "main" }
        );
        if !m.permissions.is_empty() {
            println!("  permissions: {}", m.permissions.join(", "));
        }
        for c in caps {
            println!(
                "  {:<34} {:<16} {:<12} {}{}",
                c.id,
                format!("{:?}", c.status).to_lowercase(),
                c.mechanism,
                c.detail,
                if c.requires_privilege { " [needs privilege]" } else { "" }
            );
        }
    }
    if out.is_empty() {
        println!("(no modules compiled in)");
    }
    Ok(0)
}

async fn collect(cfg: &AgentConfig, module: &str, seconds: u64, settings: Option<PathBuf>) -> Result<i32> {
    let reg = Registry::builtin();
    let Some(c) = reg.get(module).cloned() else {
        bail!("unknown module {module:?}; available: {}", reg.ids().cloned().collect::<Vec<_>>().join(", "));
    };
    let manifest = c.manifest();
    let settings = match settings {
        Some(p) => serde_json::from_slice(&std::fs::read(&p).with_context(|| format!("cannot read {}", p.display()))?)
            .with_context(|| format!("{} is not valid JSON", p.display()))?,
        None => manifest.default_settings.clone(),
    };
    let host = ilios_agent::platform::host_info();
    let privilege = ilios_agent::platform::privilege();
    let caps = probe(module, c.clone(), ProbeEnv { host: host.clone(), privilege, settings: settings.clone() }, PROBE_TIMEOUT).await;
    for cap in &caps {
        eprintln!("capability {:<30} {:?} {} {}", cap.id, cap.status, cap.mechanism, cap.detail);
    }
    // Apply the last server privacy policy if one is cached, else the default.
    let policy = std::fs::read(cfg.state_dir.join("config.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<ilios_core::AgentRuntimeConfig>(&b).ok())
        .map(|c| c.privacy)
        .unwrap_or_default();
    let salt = ilios_agent::privacy::load_or_create_salt(&cfg.state_dir.join("privacy.salt")).unwrap_or([0u8; 32]);
    let filter = ilios_agent::privacy::PrivacyFilter::new(policy.clone(), salt);
    // Usually run as root: the name must not be predictable (/tmp is shared).
    let tmp_state = std::env::temp_dir().join(format!("ilios-collect-{}", uuid::Uuid::new_v4()));
    ilios_agent::trust::prepare(&tmp_state)?;
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    let health = HealthHandle::new();
    let cancel = CancellationToken::new();
    let ctx = CollectorContext {
        settings,
        privacy: policy,
        sink: EventSink::new(tx, module, &host.hostname, health.clone()),
        health: health.clone(),
        cancel: cancel.clone(),
        host,
        privilege,
        state_dir: tmp_state.clone(),
    };
    let task = tokio::spawn(async move { c.run(ctx).await });
    let deadline = tokio::time::sleep(Duration::from_secs(seconds));
    tokio::pin!(deadline);
    let mut n = 0u64;
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(mut ev) => {
                    filter.apply(&mut ev);
                    println!("{}", serde_json::to_string(&ev)?);
                    n += 1;
                }
                None => break,
            },
            _ = &mut deadline => break,
        }
    }
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(10), task).await;
    while let Ok(mut ev) = rx.try_recv() {
        filter.apply(&mut ev);
        println!("{}", serde_json::to_string(&ev)?);
        n += 1;
    }
    let _ = std::fs::remove_dir_all(&tmp_state);
    let h = health.snapshot();
    eprintln!("collected {n} event(s) in {seconds}s; health {:?} {}", h.state, h.detail);
    match result {
        Ok(Ok(Ok(()))) => Ok(0),
        Ok(Ok(Err(e))) => {
            eprintln!("collector error: {e}");
            Ok(2)
        }
        Ok(Err(e)) => {
            eprintln!("collector panicked: {e}");
            Ok(2)
        }
        Err(_) => {
            eprintln!("collector did not stop within 10s after cancellation");
            Ok(2)
        }
    }
}

fn service(cfg: &AgentConfig, action: &str) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        use ilios_agent::service::linux;
        match action {
            "install" => linux::install(&cfg.agent_user, &cfg.state_dir)?.iter().for_each(|l| println!("{l}")),
            "uninstall" => linux::uninstall()?.iter().for_each(|l| println!("{l}")),
            "start" => linux::start()?,
            "stop" => linux::stop()?,
            _ => bail!("unknown action {action}"),
        }
        Ok(0)
    }
    #[cfg(windows)]
    {
        use ilios_agent::service::windows;
        match action {
            "install" => windows::install(&cfg.agent_user, &cfg.state_dir)?.iter().for_each(|l| println!("{l}")),
            "uninstall" => windows::uninstall()?.iter().for_each(|l| println!("{l}")),
            "start" => windows::start()?,
            "stop" => windows::stop()?,
            _ => bail!("unknown action {action}"),
        }
        Ok(0)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (cfg, action);
        bail!("service management is not supported on this OS")
    }
}
