//! `ilios-server` command line.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ilios_core::Role;
use ilios_server::audit::{self, ActorType, AuditEntry};
use ilios_server::auth::password;
use ilios_server::{App, Config, config, db};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "ilios-server", version, about = "ILIOS central management server")]
struct Cli {
    /// Configuration file (default: platform path; a missing default file means built-in defaults).
    #[arg(long, short, global = true, env = "ILIOS_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default).
    Run,
    /// Apply database migrations and exit.
    Migrate,
    /// Configuration helpers.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// User administration (works without the HTTP server).
    #[command(subcommand)]
    Admin(AdminCmd),
    /// Print the version.
    Version,
    /// Probe this server's `/health/ready` at the configured HTTP listen
    /// address, trusting only its configured certificate. Exit 0 = ready;
    /// otherwise one line with the reason on stderr and exit 1.
    Healthcheck {
        /// Give up after this many seconds.
        #[arg(long, default_value_t = 5)]
        timeout_secs: u64,
    },
    /// Operating-system service management.
    #[command(subcommand)]
    Service(ServiceCmd),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Load and validate the configuration, print the effective values (secrets masked).
    Check,
    /// Print a commented example configuration.
    Example,
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Create a user. The password is read from stdin (one line).
    CreateUser {
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "admin")]
        role: String,
        #[arg(long)]
        email: Option<String>,
        /// Force a password change at first login.
        #[arg(long)]
        must_change_password: bool,
    },
    /// Set a new password (read from stdin), unlock the account and revoke its sessions.
    ResetPassword {
        #[arg(long)]
        username: String,
    },
    /// List users.
    ListUsers,
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Register the Windows service (needs Administrator).
    Install,
    /// Remove the Windows service.
    Uninstall,
    /// Start the Windows service.
    Start,
    /// Stop the Windows service.
    Stop,
    /// Entry point used by the Windows Service Control Manager.
    Run,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match real_main(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn load_config(path: &Option<PathBuf>) -> anyhow::Result<Config> {
    Config::load(path.as_deref()).map_err(|e| anyhow::anyhow!("{e}"))
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn real_main(cli: Cli) -> anyhow::Result<()> {
    ilios_pki::tls::install_default_provider();
    match cli.command.unwrap_or(Cmd::Run) {
        Cmd::Version => {
            println!("ilios-server {} (agent contract {})", env!("CARGO_PKG_VERSION"), ilios_core::CONTRACT_VERSION);
            Ok(())
        }
        Cmd::Config(ConfigCmd::Example) => {
            print!("{}", config::EXAMPLE_TOML);
            Ok(())
        }
        Cmd::Config(ConfigCmd::Check) => {
            let cfg = load_config(&cli.config)?;
            cfg.validate().map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("# configuration is valid\n{}", cfg.to_toml_masked());
            Ok(())
        }
        Cmd::Run => {
            let cfg = load_config(&cli.config)?;
            ilios_server::init_logging(&cfg.logging)?;
            runtime()?.block_on(async {
                let app = App::build(cfg).await?;
                app.run(ilios_server::service::shutdown_signal()).await
            })
        }
        Cmd::Migrate => {
            let cfg = load_config(&cli.config)?;
            ilios_server::init_logging(&cfg.logging)?;
            runtime()?.block_on(async {
                let pool = db::connect(&cfg.database).await?;
                db::migrate(&pool).await?;
                db::ensure_partitions(&pool).await?;
                println!("migrations applied");
                Ok(())
            })
        }
        Cmd::Admin(cmd) => {
            let cfg = load_config(&cli.config)?;
            runtime()?.block_on(admin(cfg, cmd))
        }
        Cmd::Healthcheck { timeout_secs } => {
            let cfg = load_config(&cli.config)?;
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            let timeout = std::time::Duration::from_secs(timeout_secs.max(1));
            match rt.block_on(ilios_server::healthcheck::check(&cfg, timeout)) {
                Ok(()) => {
                    println!("ready");
                    Ok(())
                }
                Err(reason) => anyhow::bail!("healthcheck: {reason}"),
            }
        }
        Cmd::Service(cmd) => service(cli.config, cmd),
    }
}

#[cfg(windows)]
fn service(config: Option<PathBuf>, cmd: ServiceCmd) -> anyhow::Result<()> {
    use ilios_server::service::windows;
    match cmd {
        ServiceCmd::Install => {
            windows::install(config.as_deref())?;
            println!("service {} installed (start with: ilios-server service start)", ilios_server::service::SERVICE_NAME);
        }
        ServiceCmd::Uninstall => {
            windows::uninstall()?;
            println!("service removed");
        }
        ServiceCmd::Start => {
            windows::start()?;
            println!("service start requested");
        }
        ServiceCmd::Stop => {
            windows::stop()?;
            println!("service stop requested");
        }
        ServiceCmd::Run => windows::run_dispatcher(config)?,
    }
    Ok(())
}

#[cfg(not(windows))]
fn service(_config: Option<PathBuf>, _cmd: ServiceCmd) -> anyhow::Result<()> {
    anyhow::bail!(
        "the service subcommands manage a Windows service; on Linux use the systemd unit \
         (Type=notify, ExecStart=/usr/bin/ilios-server run) and systemctl"
    )
}

fn read_password(prompt: &str) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("{prompt} (input is visible; pipe it via stdin to avoid that): ");
        let _ = std::io::stderr().flush();
    }
    let mut line = zeroize::Zeroizing::new(String::new());
    stdin.lock().read_line(&mut line).context("reading the password from stdin")?;
    let pw = zeroize::Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    if pw.is_empty() {
        anyhow::bail!("no password given on stdin");
    }
    Ok(pw)
}

async fn admin(cfg: Config, cmd: AdminCmd) -> anyhow::Result<()> {
    let pool = db::connect(&cfg.database).await?;
    db::migrate(&pool).await?;
    // the admin commands append to the audit chain with the server's own key
    let (master, _) =
        ilios_server::crypto::MasterKey::load_existing(&cfg.server.data_dir, std::env::var(ilios_server::crypto::MASTER_KEY_ENV).ok())
            .context("loading the server master key")?;
    audit::install_key(&pool, audit::AuditKey::from_master(&master)).await.context("loading the audit key")?;
    drop(master);
    audit::seal_legacy_chain(&pool, &cfg.server.data_dir).await.context("checking the audit chain")?;
    let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    let cli_actor = |action: &str| AuditEntry::new(action).actor(ActorType::System, Some("cli".into()), format!("cli@{host}"));
    match cmd {
        AdminCmd::ListUsers => {
            let rows = sqlx::query(
                "SELECT username, role, disabled, mfa_enabled, locked_until > now() AS locked FROM users ORDER BY lower(username)",
            )
            .fetch_all(&pool)
            .await?;
            println!("{:<32} {:<10} {:<9} {:<5} LOCKED", "USERNAME", "ROLE", "DISABLED", "MFA");
            for r in rows {
                println!(
                    "{:<32} {:<10} {:<9} {:<5} {}",
                    r.try_get::<String, _>("username")?,
                    r.try_get::<String, _>("role")?,
                    r.try_get::<bool, _>("disabled")?,
                    r.try_get::<bool, _>("mfa_enabled")?,
                    r.try_get::<Option<bool>, _>("locked")?.unwrap_or(false)
                );
            }
        }
        AdminCmd::CreateUser { username, role, email, must_change_password } => {
            let username = ilios_server::api::users::validate_username(&username).map_err(|e| anyhow::anyhow!(e.message))?;
            let role: Role = role.parse().map_err(|_| anyhow::anyhow!("unknown role {role:?} (admin, operator, analyst, viewer)"))?;
            let email = match email {
                Some(e) => ilios_server::api::users::validate_email(&e).map_err(|e| anyhow::anyhow!(e.message))?,
                None => None,
            };
            let pw = read_password("password")?;
            password::check_policy(&pw, &username).map_err(|m| anyhow::anyhow!(m))?;
            let hash = password::hash(&pw).await?;
            let id = Uuid::now_v7();
            let mut tx = pool.begin().await?;
            let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))")
                .bind(&username)
                .fetch_one(&mut *tx)
                .await?;
            if taken {
                anyhow::bail!("user {username:?} already exists");
            }
            sqlx::query(
                "INSERT INTO users (id, username, email, display_name, password_hash, role, must_change_password) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(id)
            .bind(&username)
            .bind(&email)
            .bind(&username)
            .bind(&hash)
            .bind(role.as_str())
            .bind(must_change_password)
            .execute(&mut *tx)
            .await?;
            audit::append(
                &mut tx,
                &cli_actor("user.create").target("user", id).details(json!({ "username": username, "role": role.as_str() })),
            )
            .await?;
            tx.commit().await?;
            println!("user {username} created ({})", role.as_str());
        }
        AdminCmd::ResetPassword { username } => {
            let id: Option<Uuid> =
                sqlx::query_scalar("SELECT id FROM users WHERE lower(username) = lower($1)").bind(&username).fetch_optional(&pool).await?;
            let id = id.ok_or_else(|| anyhow::anyhow!("no user {username:?}"))?;
            let pw = read_password("new password")?;
            password::check_policy(&pw, &username).map_err(|m| anyhow::anyhow!(m))?;
            let hash = password::hash(&pw).await?;
            let mut tx = pool.begin().await?;
            sqlx::query(
                "UPDATE users SET password_hash = $2, password_changed_at = now(), failed_logins = 0, locked_until = NULL, updated_at = now() WHERE id = $1",
            )
            .bind(id)
            .bind(&hash)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            audit::append(&mut tx, &cli_actor("user.reset_password").target("user", id).details(json!({ "sessions_revoked": n }))).await?;
            tx.commit().await?;
            println!("password of {username} reset; {n} session(s) revoked; account unlocked");
        }
    }
    pool.close().await;
    Ok(())
}
