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
    /// First-time setup from an installer's answers file: prepares the
    /// database (creating it when the answers carry the PostgreSQL
    /// administrator's password), applies the migrations and writes the
    /// configuration file given with --config. The answers file is deleted.
    Setup {
        /// `key=value` file written by the installer (db_host, db_port,
        /// db_name, db_user, db_admin_user, db_admin_password or db_password,
        /// hostnames, http_port, grpc_port, data_dir, static_dir, log_file).
        #[arg(long, value_name = "PATH")]
        answers: PathBuf,
        /// Write the reason of a failure to this file (removed on success).
        #[arg(long, value_name = "PATH")]
        error_file: Option<PathBuf>,
        /// Keep an existing configuration file and succeed (reinstall, update).
        #[arg(long)]
        keep_existing: bool,
        /// Succeed without configuring anything when the answers carry no
        /// database password (unattended installation, configured later).
        #[arg(long)]
        optional: bool,
    },
    /// Used by the Windows installer after it copied the files: start the
    /// service when a configuration exists and wait until it runs.
    #[command(hide = true)]
    InstallerStart {
        /// Write the reason of a failure to this file (removed on success).
        #[arg(long, value_name = "PATH")]
        error_file: Option<PathBuf>,
    },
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
    /// Set a new password (read from stdin), unlock the account and revoke its
    /// sessions and API tokens.
    ResetPassword {
        #[arg(long)]
        username: String,
        /// Leave the API tokens of the account valid.
        #[arg(long)]
        keep_api_tokens: bool,
    },
    /// Switch off two-factor authentication of an account whose authenticator
    /// and recovery codes are lost, unlock it and revoke its sessions.
    ResetMfa {
        #[arg(long)]
        username: String,
    },
    /// After restoring a database backup: confirm that the audit log ends
    /// where it does now. The confirmation is recorded in the audit log.
    AcceptAuditTail,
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
                let app = App::build_waiting(cfg, ilios_server::service::DATABASE_WAIT).await?;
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
        Cmd::Setup { answers, error_file, keep_existing, optional } => {
            let target = cli.config.unwrap_or_else(config::default_config_path);
            let options = ilios_server::setup::Options { keep_existing, optional };
            let summary = ilios_server::setup::run(target, &answers, error_file.as_deref(), options)?;
            println!("{summary}");
            Ok(())
        }
        Cmd::InstallerStart { error_file } => {
            let result = installer_start(cli.config);
            if let Some(f) = &error_file {
                ilios_server::setup::record_outcome(
                    f,
                    "ILIOS server setup could not start the ILIOS service.",
                    "The server's own log is C:\\ProgramData\\ILIOS\\server\\logs\\ilios-server.log. Run the installer \
                     again after correcting the cause.",
                    &result,
                );
            }
            result
        }
    }
}

/// Why the service did not start, as far as this process can find out: Windows
/// only passes on an exit code.
#[cfg_attr(not(windows), allow(dead_code))]
fn start_failure(config: &std::path::Path, start: anyhow::Error) -> anyhow::Error {
    let cause = load_config(&Some(config.to_path_buf())).and_then(|cfg| runtime()?.block_on(ilios_server::db::probe(&cfg.database)));
    match cause {
        Err(cause) => anyhow::anyhow!("{cause:#} ({start:#})"),
        Ok(()) => start,
    }
}

/// `ilios-server installer-start`: see [`Cmd::InstallerStart`].
fn installer_start(config: Option<PathBuf>) -> anyhow::Result<()> {
    let path = config.unwrap_or_else(config::default_config_path);
    if !path.exists() {
        println!("no configuration at {}: the service is installed but not started", path.display());
        return Ok(());
    }
    #[cfg(windows)]
    {
        // The service itself waits much longer for a database that starts late, but somebody is
        // waiting for the installer. A wrong password is not waited for; the service reports it.
        let db = load_config(&Some(path.clone()))?.database;
        runtime()?
            .block_on(ilios_server::db::wait_until_reachable(&db, std::time::Duration::from_secs(60)))
            .map_err(|e| anyhow::anyhow!("{e:#}; start it and try again"))?;
        // 60 s without progress: migrating the database may take much longer
        if let Err(e) = ilios_server::service::windows::start_and_wait(std::time::Duration::from_secs(60)) {
            return Err(start_failure(&path, e));
        }
        // Running is not yet "answers requests": give the first start a moment, without failing the installation for it.
        let cfg = load_config(&Some(path))?;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
        let ready = loop {
            if rt.block_on(ilios_server::healthcheck::check(&cfg, std::time::Duration::from_secs(3))).is_ok() {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        };
        println!("service started{}", if ready { " and ready" } else { " (not ready yet: see the server log)" });
        Ok(())
    }
    #[cfg(not(windows))]
    anyhow::bail!("installer-start is for the Windows installer; on Linux the package scripts start the systemd unit")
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
        AdminCmd::ResetPassword { username, keep_api_tokens } => {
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
            let tokens = if keep_api_tokens { 0 } else { ilios_server::auth::tokens::revoke_all(&mut tx, id, &[]).await? };
            let sso = ilios_server::auth::sso_link::remove_for_reset(&mut tx, id).await?;
            // Whoever may do this on the server means the account to open again.
            let back = sqlx::query(
                "UPDATE oidc_identities SET access_lost_at = NULL, role_from_provider = false WHERE user_id = $1 AND access_lost_at IS NOT NULL",
            )
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
            let passkeys = ilios_server::auth::passkeys::count(&mut tx, id).await?;
            let details =
                json!({ "access_restored": back, "sessions_revoked": n, "api_tokens_revoked": tokens, "passkeys": passkeys, "sso": sso });
            audit::append(&mut tx, &cli_actor("user.reset_password").target("user", id).details(details)).await?;
            tx.commit().await?;
            println!("password of {username} reset; {n} session(s) and {tokens} API token(s) revoked; account unlocked");
            if back {
                println!(
                    "the login provider had withdrawn the access; it is restored, and the groups there no longer decide about the role"
                );
            }
            if passkeys > 0 {
                println!("{passkeys} passkey(s) still open the account; `admin reset-mfa` removes them");
            }
            if let Some(l) = sso {
                let account = l["account"].as_str().unwrap_or_default();
                if l["removed"] == json!(true) {
                    println!("the link with {account:?} at the login provider is removed; the user can link the account again");
                } else {
                    println!(
                        "warning: {account:?} at the login provider still opens the account: the provider made it, so the link stays. \
                         If that account was stolen, disable it at the provider"
                    );
                }
            }
        }
        AdminCmd::ResetMfa { username } => {
            let mut tx = pool.begin().await?;
            let user: Option<(Uuid, bool)> =
                sqlx::query_as("SELECT id, mfa_enabled FROM users WHERE lower(username) = lower($1) FOR UPDATE")
                    .bind(&username)
                    .fetch_optional(&mut *tx)
                    .await?;
            let (id, was_enabled) = user.ok_or_else(|| anyhow::anyhow!("no user {username:?}"))?;
            let passkeys = ilios_server::auth::passkeys::reset_mfa(&mut tx, id).await?;
            sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1").bind(id).execute(&mut *tx).await?;
            let n = ilios_server::auth::session::revoke_all(&mut tx, id, None).await?;
            let sso = ilios_server::auth::sso_link::get(&mut tx, id).await?;
            let details = json!({
                "was_enabled": was_enabled, "passkeys_removed": passkeys, "sessions_revoked": n,
                "sso": sso.as_ref().map(|l| l.to_json(false)),
            });
            audit::append(&mut tx, &cli_actor("user.reset_mfa").target("user", id).details(details)).await?;
            tx.commit().await?;
            let state = if was_enabled { "switched off" } else { "was not enabled" };
            println!(
                "two-factor authentication of {username} {state}; {passkeys} passkey(s) removed; {n} session(s) revoked; account unlocked"
            );
            if let Some(l) = sso {
                println!(
                    "warning: {:?} at the login provider still opens the account; `admin reset-password` removes a link that was added to it",
                    l.account
                );
            }
        }
        AdminCmd::AcceptAuditTail => match audit::tail::accept(&pool, cli_actor("audit.tail_accepted")).await? {
            audit::tail::TailState::Ok => println!("the audit log already ends where its sealed mark says; nothing to do"),
            state => println!("the present end of the audit log is accepted (before: {state:?}); this is recorded in the audit log"),
        },
    }
    // the background writer of the mark ends with this process
    audit::tail::advance(&pool).await.context("sealing the end of the audit chain")?;
    pool.close().await;
    Ok(())
}
