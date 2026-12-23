//! First-time setup driven by an installer (`ilios-server setup --answers <file>`).
//!
//! The Windows installer collects the database and address settings in its
//! wizard, writes them to an answers file inside the ACL-protected
//! configuration folder and runs this command elevated. It
//!
//! 1. optionally creates the PostgreSQL role and database (when the answers
//!    carry the PostgreSQL administrator's credentials),
//! 2. connects as the ILIOS role and applies the migrations,
//! 3. writes `server.toml` (never overwriting an existing one),
//!
//! and always deletes the answers file, which holds passwords. A failure is
//! written as plain text to the error file, because an installer cannot show
//! a child process's output; nothing in it is a secret.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use rand::RngCore;
use sqlx::ConnectOptions;
use sqlx::postgres::PgConnectOptions;
use zeroize::Zeroizing;

use crate::config::{Config, DatabaseSection};
use crate::db;

/// How the database is provided.
#[derive(Debug, PartialEq, Eq)]
pub enum DbMode {
    /// Create the role and the database with the administrator's credentials.
    Create { admin_user: String, admin_password: Zeroizing<String> },
    /// The role and the database exist already.
    Existing { password: Zeroizing<String> },
}

/// Settings collected by the installer.
#[derive(Debug)]
pub struct Answers {
    pub db_host: String,
    pub db_port: u16,
    pub db_name: String,
    pub db_user: String,
    pub db_mode: DbMode,
    /// Names or addresses of this server besides `localhost`; the last one is
    /// the address embedded in enrollment bundles.
    pub hostnames: Vec<String>,
    pub http_port: u16,
    pub grpc_port: u16,
    pub data_dir: String,
    pub static_dir: String,
    pub log_file: String,
}

/// Decode an answers file: UTF-8 (with or without BOM) or UTF-16 with BOM.
pub fn decode_answers(raw: &[u8]) -> anyhow::Result<String> {
    match raw {
        [0xFF, 0xFE, rest @ ..] | [0xFE, 0xFF, rest @ ..] => {
            let le = raw[0] == 0xFF;
            let units: Vec<u16> =
                rest.as_chunks::<2>().0.iter().map(|c| if le { u16::from_le_bytes(*c) } else { u16::from_be_bytes(*c) }).collect();
            String::from_utf16(&units).map_err(|_| anyhow!("the answers file is not valid UTF-16 text"))
        }
        _ => String::from_utf8(raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw).to_vec()).map_err(|_| {
            anyhow!(
                "a setting contains a character outside ASCII that the installer could not pass on. \
                 Use a password made of ASCII characters, or configure server.toml by hand"
            )
        }),
    }
}

/// `key=value` lines; `[section]` headers, blank lines and `;`/`#` comments are ignored.
fn key_values(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(['[', ';', '#']))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect()
}

/// A PostgreSQL identifier setup is willing to create or quote.
fn valid_identifier(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f.is_ascii_lowercase() || f == '_')
        && s.len() <= 63
        && c.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

/// A host name or IP address that is safe to put in a URL and a certificate.
fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

fn port(kv: &std::collections::BTreeMap<String, String>, key: &str, default: u16) -> anyhow::Result<u16> {
    match kv.get(key).map(String::as_str).filter(|v| !v.is_empty()) {
        None => Ok(default),
        Some(v) => v.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| anyhow!("{key}: \"{v}\" is not a port number (1-65535)")),
    }
}

/// Parse and validate the answers. Error messages name the setting, never a password.
pub fn parse_answers(text: &str) -> anyhow::Result<Answers> {
    let kv = key_values(text);
    let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
    let or = |k: &str, d: &str| Some(get(k)).filter(|v| !v.is_empty()).unwrap_or_else(|| d.to_string());

    let db_host = or("db_host", "localhost");
    if !valid_host(&db_host) {
        bail!("database server: \"{db_host}\" is not a host name or an IP address");
    }
    let db_name = or("db_name", "ilios");
    let db_user = or("db_user", "ilios");
    for (what, v) in [("database name", &db_name), ("database user", &db_user)] {
        if !valid_identifier(v) {
            bail!("{what}: \"{v}\" must start with a lower-case letter and contain only lower-case letters, digits and underscores");
        }
    }
    let admin_password = Zeroizing::new(get("db_admin_password"));
    let password = Zeroizing::new(get("db_password"));
    let db_mode = if !admin_password.is_empty() {
        let admin_user = or("db_admin_user", "postgres");
        if admin_user.is_empty() || admin_user.chars().any(|c| c.is_control() || c == '"') {
            bail!("PostgreSQL administrator name is not usable");
        }
        DbMode::Create { admin_user, admin_password }
    } else if !password.is_empty() {
        DbMode::Existing { password }
    } else {
        bail!(
            "no database password was given: enter the PostgreSQL administrator's password, or the password of an existing ILIOS database user"
        );
    };

    let mut hostnames: Vec<String> = Vec::new();
    for h in get("hostnames").split([',', ';', ' ']).map(str::trim).filter(|h| !h.is_empty()) {
        if !valid_host(h) {
            bail!("server address: \"{h}\" is not a host name or an IP address");
        }
        if !h.eq_ignore_ascii_case("localhost") && !hostnames.iter().any(|x| x.eq_ignore_ascii_case(h)) {
            hostnames.push(h.to_string());
        }
    }
    let need = |k: &str| Some(get(k)).filter(|v| !v.is_empty()).ok_or_else(|| anyhow!("the answers file has no {k}"));
    Ok(Answers {
        db_host,
        db_port: port(&kv, "db_port", 5432)?,
        db_name,
        db_user,
        db_mode,
        hostnames,
        http_port: port(&kv, "http_port", 8443)?,
        grpc_port: port(&kv, "grpc_port", 8444)?,
        data_dir: need("data_dir")?,
        static_dir: need("static_dir")?,
        log_file: get("log_file"),
    })
}

/// Percent-encode everything outside the URL "unreserved" set.
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `postgres://user:password@host:port/database`; an IPv6 address gets brackets.
pub fn database_url(a: &Answers, password: &str) -> String {
    let host = if a.db_host.contains(':') { format!("[{}]", a.db_host) } else { a.db_host.clone() };
    // To another computer only encrypted: the installer sends the password and the server all data this way.
    let tls = if db::is_local_host(&a.db_host) { "" } else { "?sslmode=require" };
    format!("postgres://{}:{}@{}:{}/{}{tls}", pct(&a.db_user), pct(password), host, a.db_port, pct(&a.db_name))
}

fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// The `server.toml` setup writes.
pub fn render_config(a: &Answers, db_url: &str) -> String {
    let names: Vec<String> = std::iter::once("localhost".to_string()).chain(a.hostnames.iter().cloned()).collect();
    let primary = names.last().cloned().unwrap_or_else(|| "localhost".into());
    let primary = if primary.contains(':') { format!("[{primary}]") } else { primary };
    let list = names.iter().map(|n| toml_string(n)).collect::<Vec<_>>().join(", ");
    let mut t = String::new();
    t.push_str("# ILIOS server configuration - written by the installer (ilios-server setup).\n");
    t.push_str("# Reference: ilios-server config example. Check: ilios-server config check\n");
    t.push_str("# Contains the database password: keep this folder restricted to SYSTEM and Administrators.\n\n");
    let _ = writeln!(t, "[server]\ndata_dir = {}", toml_string(&a.data_dir));
    t.push_str("# Names/IPs agents and browsers use; they become the certificate SANs.\n");
    let _ = writeln!(t, "hostnames = [{list}]");
    t.push_str("# Embedded in enrollment bundles: the address agents connect to.\n");
    let _ = writeln!(t, "public_grpc_url = {}\n", toml_string(&format!("https://{primary}:{}", a.grpc_port)));
    let _ = writeln!(t, "[database]\nurl = {}\nmax_connections = 20\n", toml_string(db_url));
    let _ = writeln!(
        t,
        "[http]\nbind = {}\ntls = \"internal\"\nstatic_dir = {}\n",
        toml_string(&format!("0.0.0.0:{}", a.http_port)),
        toml_string(&a.static_dir)
    );
    let _ = writeln!(t, "[grpc]\nbind = {}\n", toml_string(&format!("0.0.0.0:{}", a.grpc_port)));
    t.push_str("[logging]\nlevel = \"info\"\nformat = \"text\"\n");
    if !a.log_file.is_empty() {
        t.push_str("# The service manager discards stdout: this file is the service log (rotated at 10 MiB, 5 kept).\n");
        let _ = writeln!(t, "file = {}", toml_string(&a.log_file));
    }
    t
}

/// 32 characters from `[A-Za-z0-9]` (about 190 bits): safe inside an SQL literal and a URL.
fn generate_password() -> Zeroizing<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = Zeroizing::new(String::with_capacity(32));
    let mut rng = rand::rng();
    while out.len() < 32 {
        let b = (rng.next_u32() & 0xFF) as u8;
        // Rejection sampling: 248 = 4 * 62, so every character is equally likely.
        if b < 248 {
            out.push(ALPHABET[(b % 62) as usize] as char);
        }
    }
    out
}

/// What a PostgreSQL connection error means for the person at the wizard.
fn explain(e: &sqlx::Error, a: &Answers, user: &str) -> String {
    let at = format!("{}:{}", a.db_host, a.db_port);
    match e {
        sqlx::Error::Database(d) => match d.code().as_deref() {
            Some("28P01") | Some("28000") => format!("PostgreSQL at {at} rejected the password or the login of user \"{user}\""),
            Some("3D000") => format!("PostgreSQL at {at} has no such database ({})", d.message()),
            _ => format!("PostgreSQL at {at} answered: {}", d.message()),
        },
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut => {
            format!("no PostgreSQL server answers at {at}. Install PostgreSQL 14 or newer first, or correct the database server and port")
        }
        sqlx::Error::Tls(e) => format!(
            "PostgreSQL at {at} offers no encrypted connection ({e}). It runs on another computer, so setup does not send the \
             password there in plain text: turn on ssl in its postgresql.conf and try again"
        ),
        other => format!("cannot use PostgreSQL at {at}: {other}"),
    }
}

async fn admin_connect(a: &Answers, user: &str, password: &str, database: &str) -> anyhow::Result<sqlx::PgConnection> {
    let opts = PgConnectOptions::new().host(&a.db_host).port(a.db_port).username(user).password(password).database(database);
    let opts = if db::is_local_host(&a.db_host) { opts } else { opts.ssl_mode(sqlx::postgres::PgSslMode::Require) };
    tokio::time::timeout(std::time::Duration::from_secs(15), opts.application_name("ilios-setup").connect())
        .await
        .map_err(|_| anyhow!("no PostgreSQL server answers at {}:{} (timed out)", a.db_host, a.db_port))?
        .map_err(|e| anyhow!("{}", explain(&e, a, user)))
}

/// Create (or take over) the role and the database; returns the role's new password.
async fn create_database(a: &Answers, admin_user: &str, admin_password: &str) -> anyhow::Result<Zeroizing<String>> {
    use sqlx::Executor as _;
    let mut conn = admin_connect(a, admin_user, admin_password, "postgres").await?;
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int").fetch_one(&mut conn).await?;
    if version < 140_000 {
        bail!("PostgreSQL at {}:{} is version {}; ILIOS needs PostgreSQL 14 or newer", a.db_host, a.db_port, version / 10_000);
    }
    let password = generate_password();
    // Identifiers are validated ([a-z_][a-z0-9_]*) and the password is [A-Za-z0-9], so quoting is exact.
    let role_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)").bind(&a.db_user).fetch_one(&mut conn).await?;
    let verb = if role_exists { "ALTER" } else { "CREATE" };
    let role_sql = Zeroizing::new(format!("{verb} ROLE \"{}\" WITH LOGIN PASSWORD '{}'", a.db_user, password.as_str()));
    sqlx::query(sqlx::AssertSqlSafe(role_sql.to_string()))
        .execute(&mut conn)
        .await
        .map_err(|e| anyhow!("cannot {} the database user \"{}\": {e}", verb.to_lowercase(), a.db_user))?;
    let db_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)").bind(&a.db_name).fetch_one(&mut conn).await?;
    if !db_exists {
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{}\" OWNER \"{}\"", a.db_name, a.db_user)))
            .execute(&mut conn)
            .await
            .map_err(|e| anyhow!("cannot create the database \"{}\": {e}", a.db_name))?;
    }
    drop(conn);
    // pgcrypto is needed by the first migration; creating it here works on servers where it is not a trusted extension.
    let mut in_db = admin_connect(a, admin_user, admin_password, &a.db_name).await?;
    in_db.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto").await.map_err(|e| anyhow!("cannot enable the pgcrypto extension: {e}"))?;
    Ok(password)
}

/// The whole setup; see the module documentation. Returns a one-line summary.
pub async fn apply(config_path: &Path, a: &Answers) -> anyhow::Result<String> {
    if config_path.exists() {
        bail!("{} exists already; setup never overwrites a configuration", config_path.display());
    }
    let (password, created) = match &a.db_mode {
        DbMode::Create { admin_user, admin_password } => (create_database(a, admin_user, admin_password).await?, true),
        DbMode::Existing { password } => (password.clone(), false),
    };
    let url = Zeroizing::new(database_url(a, &password));
    let section = DatabaseSection { url: url.to_string(), ..DatabaseSection::default() };
    let pool = {
        let opts: PgConnectOptions = url.parse().map_err(|_| anyhow!("the database settings do not form a valid address"))?;
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(section.connect_timeout_secs.max(1)))
            .connect_with(opts.application_name("ilios-setup"))
            .await
            .map_err(|e| anyhow!("{}", explain(&e, a, &a.db_user)))?
    };
    db::migrate(&pool).await?;
    db::ensure_partitions(&pool).await.context("cannot prepare the event tables")?;
    pool.close().await;

    let toml = render_config(a, &url);
    if let Some(dir) = config_path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    crate::fsutil::write_private_file(config_path, toml.as_bytes()).with_context(|| format!("cannot write {}", config_path.display()))?;
    let check = Config::load(Some(config_path)).map_err(|e| anyhow!("{e}")).and_then(|c| c.validate().map_err(|e| anyhow!("{e}")));
    if let Err(e) = check {
        let _ = std::fs::remove_file(config_path);
        return Err(e.context("the settings do not make a valid configuration"));
    }
    Ok(format!(
        "{} database \"{}\" on {}:{}, wrote {}",
        if created { "created or took over" } else { "using the existing" },
        a.db_name,
        a.db_host,
        a.db_port,
        config_path.display()
    ))
}

/// How strict `ilios-server setup` is; an installer chooses by how it was started.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// An existing configuration is kept and reported as success (reinstall, update).
    pub keep_existing: bool,
    /// Answers without any database password mean "configure later", not an error
    /// (unattended installation without settings).
    pub optional: bool,
}

/// Entry point of `ilios-server setup`: reads and deletes the answers file,
/// runs [`apply`] and records a failure in `error_file`.
pub fn run(config_path: PathBuf, answers_path: &Path, error_file: Option<&Path>, options: Options) -> anyhow::Result<String> {
    let raw = std::fs::read(answers_path);
    // The answers hold passwords: they do not outlive this command, whatever happens next.
    let _ = std::fs::remove_file(answers_path);
    let result = (|| {
        if options.keep_existing && config_path.exists() {
            // Kept, not trusted blindly: the service that runs as LocalSystem will use it.
            Config::load(Some(&config_path)).map_err(|e| anyhow!("{e}"))?;
            return Ok(format!("kept the existing configuration {}", config_path.display()));
        }
        let raw = match raw {
            Ok(r) => r,
            // No file: the installer had nothing to write.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).with_context(|| format!("cannot read the answers file {}", answers_path.display())),
        };
        let text = Zeroizing::new(decode_answers(&raw)?);
        let kv = key_values(&text);
        let no_password = ["db_admin_password", "db_password"].iter().all(|k| kv.get(*k).is_none_or(|v| v.is_empty()));
        if no_password && options.optional {
            return Ok("no database settings were given: nothing was configured (create server.toml, then start the service)".to_string());
        }
        if no_password {
            bail!(
                "no database password was entered and this computer has no ILIOS configuration yet. Run Setup again and enter \
                 the PostgreSQL administrator's password, or the password of an existing ILIOS database user"
            );
        }
        let answers = parse_answers(&text)?;
        tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(apply(&config_path, &answers))
    })();
    if let Some(f) = error_file {
        record_outcome(
            f,
            "ILIOS server setup could not prepare its database or configuration.",
            "Correct the setting and run the installer again.",
            &result,
        );
    }
    result
}

/// Write the reason of a failed installer step where the person installing
/// can read it (an installer cannot show a child process's output); remove
/// the file after a success.
pub fn record_outcome<T>(error_file: &Path, headline: &str, advice: &str, result: &anyhow::Result<T>) {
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
#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "[setup]\r\ndata_dir=C:\\ProgramData\\ILIOS\\server\\data\\\r\nstatic_dir=C:\\Program Files\\ILIOS\\web\\\r\nlog_file=C:\\ProgramData\\ILIOS\\server\\logs\\ilios-server.log\r\n";

    #[test]
    fn create_mode_with_defaults() {
        let a = parse_answers(&format!("{BASE}db_admin_password=s3cret\r\nhostnames=SRV01\r\n")).unwrap();
        assert_eq!((a.db_host.as_str(), a.db_port, a.db_name.as_str(), a.db_user.as_str()), ("localhost", 5432, "ilios", "ilios"));
        assert!(
            matches!(&a.db_mode, DbMode::Create { admin_user, admin_password } if admin_user == "postgres" && admin_password.as_str() == "s3cret")
        );
        assert_eq!(a.hostnames, ["SRV01"]);
        assert_eq!((a.http_port, a.grpc_port), (8443, 8444));
    }

    #[test]
    fn existing_mode_and_explicit_values() {
        let a = parse_answers(&format!(
            "{BASE}db_host=10.0.0.5\ndb_port=6432\ndb_name=sec\ndb_user=sec_app\ndb_password=p@ss:w/rd\nhostnames=localhost, a.example.org;10.0.0.9 a.example.org\n"
        ))
        .unwrap();
        assert!(matches!(&a.db_mode, DbMode::Existing { password } if password.as_str() == "p@ss:w/rd"));
        assert_eq!(a.hostnames, ["a.example.org", "10.0.0.9"]);
        assert_eq!(database_url(&a, "p@ss:w/rd"), "postgres://sec_app:p%40ss%3Aw%2Frd@10.0.0.5:6432/sec?sslmode=require");
    }

    #[test]
    fn rejects_what_it_cannot_use_without_echoing_passwords() {
        let no_pw = parse_answers(BASE).unwrap_err().to_string();
        assert!(no_pw.contains("no database password"), "{no_pw}");
        for (line, expect) in [
            ("db_name=Robert'); DROP", "database name"),
            ("db_user=1abc", "database user"),
            ("db_host=a b", "database server"),
            ("db_port=70000", "db_port"),
            ("hostnames=ok.example.org bad\"name", "server address"),
        ] {
            let e = parse_answers(&format!("{BASE}db_password=TOPSECRET\n{line}\n")).unwrap_err().to_string();
            assert!(e.contains(expect), "{line}: {e}");
            assert!(!e.contains("TOPSECRET"), "{e}");
        }
        assert!(parse_answers("db_password=x\n").unwrap_err().to_string().contains("data_dir"));
    }

    #[test]
    fn rendered_config_loads_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let web = dir.path().join("web");
        std::fs::create_dir_all(&web).unwrap();
        let text = format!(
            "data_dir={}\nstatic_dir={}\nlog_file={}\ndb_password=it's \"quoted\"\\\nhostnames=srv01.example.org\ngrpc_port=9444\n",
            data.display(),
            web.display(),
            dir.path().join("logs").join("ilios-server.log").display()
        );
        let a = parse_answers(&text).unwrap();
        let DbMode::Existing { password } = &a.db_mode else { panic!("existing mode expected") };
        let toml = render_config(&a, &database_url(&a, password));
        let path = dir.path().join("server.toml");
        std::fs::write(&path, &toml).unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.hostnames, ["localhost", "srv01.example.org"]);
        assert_eq!(cfg.server.public_grpc_url, "https://srv01.example.org:9444");
        assert_eq!(cfg.server.data_dir, data);
        assert_eq!(cfg.grpc.bind, "0.0.0.0:9444");
        let opts: PgConnectOptions = cfg.database.url.parse().unwrap();
        assert_eq!(opts.get_username(), "ilios");
        assert_eq!(opts.get_database(), Some("ilios"));
    }

    #[test]
    fn a_remote_database_is_used_encrypted_only() {
        for (host, remote) in [("127.0.0.1", false), ("localhost", false), ("::1", false), ("db01.example.org", true), ("192.0.2.7", true)]
        {
            let a = parse_answers(&format!("{BASE}db_password=x\ndb_host={host}\n")).unwrap();
            let url = database_url(&a, "x");
            assert_eq!(url.ends_with("?sslmode=require"), remote, "{url}");
            let opts: PgConnectOptions = url.parse().unwrap();
            assert!(!db::unencrypted_remote(&opts), "{url}");
            let plain: PgConnectOptions = url.replace("?sslmode=require", "").parse().unwrap();
            assert_eq!(db::unencrypted_remote(&plain), remote, "{url}");
        }
    }

    #[test]
    fn localhost_only_and_ipv6() {
        let a = parse_answers(&format!("{BASE}db_password=x\ndb_host=::1\n")).unwrap();
        assert!(database_url(&a, "x").starts_with("postgres://ilios:x@[::1]:5432/"));
        assert!(render_config(&a, "postgres://x").contains("public_grpc_url = \"https://localhost:8444\""));
    }

    #[test]
    fn answers_encodings() {
        assert_eq!(decode_answers(b"\xEF\xBB\xBFa=1").unwrap(), "a=1");
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain("a=ż".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decode_answers(&utf16).unwrap(), "a=ż");
        assert!(decode_answers(b"db_password=\xBF\xF3").unwrap_err().to_string().contains("ASCII"));
    }

    #[test]
    fn generated_passwords_are_alphanumeric_and_differ() {
        let (a, b) = (generate_password(), generate_password());
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a.as_str(), b.as_str());
    }

    #[test]
    fn run_deletes_the_answers_and_records_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let answers = dir.path().join("setup.ini");
        let err = dir.path().join("out").join("setup-error.txt");
        std::fs::write(&answers, "db_password=TOPSECRET\ndb_name=Bad Name\ndata_dir=x\nstatic_dir=y\n").unwrap();
        let e = run(dir.path().join("server.toml"), &answers, Some(&err), Options::default()).unwrap_err();
        assert!(e.to_string().contains("database name"));
        assert!(!answers.exists(), "the answers file must not survive");
        let written = std::fs::read_to_string(&err).unwrap();
        assert!(written.contains("database name") && !written.contains("TOPSECRET"), "{written}");
        assert!(!dir.path().join("server.toml").exists());
    }

    #[test]
    fn run_keeps_a_configuration_and_tolerates_missing_settings_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, answers, err) = (dir.path().join("server.toml"), dir.path().join("setup.ini"), dir.path().join("setup-error.txt"));
        let empty = "[setup]\r\ndb_host=localhost\r\ndb_admin_password=\r\ndata_dir=x\r\nstatic_dir=y\r\n";

        // Wizard, nothing entered, nothing configured: an error that says what to do.
        std::fs::write(&answers, empty).unwrap();
        let e = run(cfg.clone(), &answers, Some(&err), Options { keep_existing: true, optional: false }).unwrap_err().to_string();
        assert!(e.contains("no database password was entered"), "{e}");
        assert!(err.exists() && !answers.exists());

        // Unattended without settings: nothing to do, and the earlier error file is cleared.
        std::fs::write(&answers, empty).unwrap();
        let ok = run(cfg.clone(), &answers, Some(&err), Options { keep_existing: true, optional: true }).unwrap();
        assert!(ok.contains("nothing was configured"), "{ok}");
        assert!(!err.exists() && !answers.exists() && !cfg.exists());
        assert!(run(cfg.clone(), &answers, None, Options { keep_existing: true, optional: true }).is_ok(), "no answers file at all");

        // An existing configuration is never touched, even when passwords are given.
        std::fs::write(&cfg, "# mine\n").unwrap();
        std::fs::write(&answers, "db_password=TOPSECRET\ndata_dir=x\nstatic_dir=y\n").unwrap();
        let kept = run(cfg.clone(), &answers, Some(&err), Options { keep_existing: true, optional: false }).unwrap();
        assert!(kept.contains("kept the existing configuration"), "{kept}");
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "# mine\n");
        assert!(!answers.exists());
    }
}
