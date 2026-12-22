//! Server configuration: `server.toml` plus `ILIOS_<SECTION>__<KEY>` environment
//! overrides (ARCHITECTURE.md §6).
//!
//! Loading never panics; [`Config::validate`] collects every problem and
//! reports them together with an actionable message.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Complete server configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerSection,
    pub database: DatabaseSection,
    pub http: HttpSection,
    pub grpc: GrpcSection,
    pub security: SecuritySection,
    pub retention: RetentionSection,
    pub telemetry: TelemetrySection,
    pub logging: LoggingSection,
    pub syslog: SyslogSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    /// `master.key`, `updates/`, `plugins/`, `tls/`.
    pub data_dir: PathBuf,
    /// SANs of the gRPC/HTTPS server certificate.
    pub hostnames: Vec<String>,
    /// gRPC URL embedded in enrollment bundles.
    pub public_grpc_url: String,
}

impl Default for ServerSection {
    fn default() -> Self {
        ServerSection {
            data_dir: default_data_dir(),
            hostnames: vec!["localhost".into()],
            public_grpc_url: "https://localhost:8444".into(),
        }
    }
}

/// Platform default for `server.data_dir` (ARCHITECTURE.md §5 table).
pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("ILIOS").join("server").join("data")
    } else {
        PathBuf::from("/var/lib/ilios")
    }
}

/// Platform default path of `server.toml`.
pub fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("ILIOS").join("server").join("server.toml")
    } else {
        PathBuf::from("/etc/ilios/server.toml")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseSection {
    pub url: String,
    pub max_connections: u32,
    pub connect_timeout_secs: u64,
}

impl Default for DatabaseSection {
    fn default() -> Self {
        DatabaseSection { url: "postgres://ilios:change-me@127.0.0.1:5432/ilios".into(), max_connections: 20, connect_timeout_secs: 10 }
    }
}

/// TLS mode of the HTTPS listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpTls {
    /// Certificate issued by the ILIOS internal CA for `server.hostnames`.
    Internal,
    /// `cert_file` / `key_file` (PEM).
    Files,
    /// Plain HTTP (only behind a TLS-terminating reverse proxy or for development).
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpSection {
    pub bind: String,
    pub tls: HttpTls,
    pub cert_file: String,
    pub key_file: String,
    pub static_dir: String,
    /// Reverse proxies whose `X-Forwarded-For` header is trusted (IPs or CIDRs).
    /// Empty = the TCP peer address is always the client address.
    pub trusted_proxies: Vec<String>,
    /// Maximum request body for JSON API calls.
    pub max_body_bytes: usize,
    /// Maximum size of an uploaded agent update package.
    pub max_upload_bytes: usize,
    /// Per-request timeout for API calls (not WebSocket / uploads).
    pub request_timeout_secs: u64,
    /// Open connections in total, WebSockets included.
    pub max_connections: usize,
    /// Open connections of one client (IPv4 address or IPv6 /64); does not
    /// apply to `trusted_proxies`.
    pub max_connections_per_client: usize,
}

impl Default for HttpSection {
    fn default() -> Self {
        HttpSection {
            bind: "0.0.0.0:8443".into(),
            tls: HttpTls::Internal,
            cert_file: String::new(),
            key_file: String::new(),
            static_dir: "web/dist".into(),
            trusted_proxies: Vec::new(),
            max_body_bytes: 2 * 1024 * 1024,
            max_upload_bytes: 512 * 1024 * 1024,
            request_timeout_secs: 30,
            max_connections: 2048,
            max_connections_per_client: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrpcSection {
    pub bind: String,
    /// Open agent connections in total (each agent keeps one).
    pub max_connections: usize,
    /// Open agent connections from one address (IPv4 address or IPv6 /64):
    /// more than the agents behind one NAT. Does not apply to
    /// `http.trusted_proxies`.
    pub max_connections_per_client: usize,
}

impl Default for GrpcSection {
    fn default() -> Self {
        GrpcSection { bind: "0.0.0.0:8444".into(), max_connections: 8192, max_connections_per_client: 1024 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecuritySection {
    pub session_idle_minutes: u32,
    pub session_absolute_hours: u32,
    pub login_max_failures: u32,
    pub login_lockout_minutes: u32,
    pub require_mfa_for_admins: bool,
    /// Per client IP, API.
    pub rate_limit_per_minute: u32,
    /// Login / setup / MFA verification / enrollment, per client IP.
    pub auth_rate_limit_per_minute: u32,
}

impl Default for SecuritySection {
    fn default() -> Self {
        SecuritySection {
            session_idle_minutes: 30,
            session_absolute_hours: 12,
            login_max_failures: 5,
            login_lockout_minutes: 15,
            require_mfa_for_admins: false,
            rate_limit_per_minute: 600,
            auth_rate_limit_per_minute: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionSection {
    pub events_days: u32,
    pub metrics_days: u32,
}

impl Default for RetentionSection {
    fn default() -> Self {
        RetentionSection { events_days: 30, metrics_days: 14 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetrySection {
    /// Optional OpenTelemetry export. Not implemented in this version: a
    /// non-empty value is rejected by validation.
    pub otlp_endpoint: String,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSection {
    /// `tracing_subscriber::EnvFilter` directive; `RUST_LOG` wins when set.
    pub level: String,
    pub format: LogFormat,
    /// Optional log file. Empty (default): stdout only. Otherwise every log
    /// line is also appended to this file (parent directory created, no
    /// colour codes), rotated by size: at [`crate::logfile::MAX_BYTES`] the
    /// file becomes `<file>.1`, older ones shift up to
    /// `<file>.<KEEP>` ([`crate::logfile::KEEP`]); the oldest is deleted.
    pub file: String,
}

impl Default for LoggingSection {
    fn default() -> Self {
        LoggingSection { level: "info".into(), format: LogFormat::Text, file: String::new() }
    }
}

/// Syslog intake for devices without an agent. An empty address = off.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogSection {
    pub udp_bind: String,
    pub tcp_bind: String,
    /// TCP with TLS (certificate of this server).
    pub tls_bind: String,
    /// Messages per second accepted from all devices together.
    pub max_per_second: u32,
}

impl Default for SyslogSection {
    fn default() -> Self {
        SyslogSection { udp_bind: String::new(), tcp_bind: String::new(), tls_bind: String::new(), max_per_second: 2000 }
    }
}

/// Configuration loading / validation failure. The message is meant for an
/// administrator and lists every problem found.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(pub String);

impl Config {
    /// Load `path` (if it exists — a missing file means "all defaults") and
    /// apply `ILIOS_<SECTION>__<KEY>` overrides from the process environment.
    pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
        Self::load_with_env(path, std::env::vars())
    }

    /// Like [`Config::load`] with an explicit environment (used by tests).
    pub fn load_with_env(path: Option<&Path>, env: impl IntoIterator<Item = (String, String)>) -> Result<Config, ConfigError> {
        let mut root = toml::Table::new();
        if let Some(p) = path {
            ilios_pki::secure_fs::check_privileged_config(p, is_default_location(p)).map_err(|e| ConfigError(e.to_string()))?;
            match std::fs::read_to_string(p) {
                Ok(text) => {
                    root = text.parse::<toml::Table>().map_err(|e| {
                        // The parser's own text quotes the line, which may hold the database password.
                        let line = e.span().map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1);
                        let at = line.map(|l| format!(" in line {l}")).unwrap_or_default();
                        ConfigError(format!("{}: invalid TOML{at}: {}", p.display(), e.message()))
                    })?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ConfigError(format!(
                        "configuration file {} does not exist (create it with `ilios-server config example > {}`)",
                        p.display(),
                        p.display()
                    )));
                }
                Err(e) => return Err(ConfigError(format!("cannot read {}: {e}", p.display()))),
            }
        }
        apply_env_overrides(&mut root, env)?;
        let cfg: Config =
            toml::Value::Table(root).try_into().map_err(|e: toml::de::Error| ConfigError(format!("invalid configuration: {e}")))?;
        Ok(cfg)
    }

    /// Parsed `http.bind`.
    pub fn http_bind(&self) -> Result<SocketAddr, ConfigError> {
        self.http.bind.parse().map_err(|_| ConfigError(format!("http.bind {:?} is not an address like 0.0.0.0:8443", self.http.bind)))
    }

    /// Parsed `grpc.bind`.
    pub fn grpc_bind(&self) -> Result<SocketAddr, ConfigError> {
        self.grpc.bind.parse().map_err(|_| ConfigError(format!("grpc.bind {:?} is not an address like 0.0.0.0:8444", self.grpc.bind)))
    }

    /// Parsed `http.trusted_proxies`.
    pub fn trusted_proxies(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        self.http
            .trusted_proxies
            .iter()
            .map(|s| {
                let s = s.trim();
                s.parse::<ipnet::IpNet>()
                    .or_else(|_| s.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                    .map_err(|_| ConfigError(format!("http.trusted_proxies: {s:?} is not an IP address or CIDR")))
            })
            .collect()
    }

    /// Check every value and return all problems at once.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errs: Vec<String> = Vec::new();
        if self.server.data_dir.as_os_str().is_empty() {
            errs.push("server.data_dir must not be empty".into());
        }
        if self.server.hostnames.is_empty() {
            errs.push("server.hostnames must list at least one DNS name or IP address (e.g. [\"localhost\"])".into());
        }
        for h in &self.server.hostnames {
            if !valid_hostname(h) {
                errs.push(format!("server.hostnames: {h:?} is neither a DNS name nor an IP address"));
            }
        }
        if !self.server.public_grpc_url.starts_with("https://") {
            errs.push(format!("server.public_grpc_url {:?} must start with https:// (agents always use TLS)", self.server.public_grpc_url));
        }
        let u = &self.database.url;
        if !(u.starts_with("postgres://") || u.starts_with("postgresql://")) {
            errs.push("database.url must be a postgres:// URL".into());
        }
        if self.database.max_connections == 0 {
            errs.push("database.max_connections must be > 0".into());
        }
        if let Err(e) = self.http_bind() {
            errs.push(e.0);
        }
        if let Err(e) = self.grpc_bind() {
            errs.push(e.0);
        }
        if self.http.tls == HttpTls::Files {
            if self.http.cert_file.is_empty() || self.http.key_file.is_empty() {
                errs.push("http.tls = \"files\" requires http.cert_file and http.key_file".into());
            } else {
                for (k, f) in [("http.cert_file", &self.http.cert_file), ("http.key_file", &self.http.key_file)] {
                    if !Path::new(f).is_file() {
                        errs.push(format!("{k}: file {f:?} does not exist"));
                    }
                }
            }
        }
        if let Err(e) = self.trusted_proxies() {
            errs.push(e.0);
        }
        if self.http.max_body_bytes < 1024 {
            errs.push("http.max_body_bytes must be at least 1024".into());
        }
        if self.http.request_timeout_secs == 0 {
            errs.push("http.request_timeout_secs must be > 0".into());
        }
        for (k, v) in [
            ("http.max_connections", self.http.max_connections),
            ("http.max_connections_per_client", self.http.max_connections_per_client),
            ("grpc.max_connections", self.grpc.max_connections),
            ("grpc.max_connections_per_client", self.grpc.max_connections_per_client),
        ] {
            if v == 0 {
                errs.push(format!("{k} must be > 0"));
            }
        }
        let s = &self.security;
        for (k, v) in [
            ("security.session_idle_minutes", s.session_idle_minutes),
            ("security.session_absolute_hours", s.session_absolute_hours),
            ("security.login_max_failures", s.login_max_failures),
            ("security.login_lockout_minutes", s.login_lockout_minutes),
            ("security.rate_limit_per_minute", s.rate_limit_per_minute),
            ("security.auth_rate_limit_per_minute", s.auth_rate_limit_per_minute),
            ("retention.events_days", self.retention.events_days),
            ("retention.metrics_days", self.retention.metrics_days),
        ] {
            if v == 0 {
                errs.push(format!("{k} must be > 0"));
            }
        }
        if s.session_idle_minutes as u64 > s.session_absolute_hours as u64 * 60 {
            errs.push("security.session_idle_minutes must not exceed security.session_absolute_hours".into());
        }
        if !self.telemetry.otlp_endpoint.trim().is_empty() {
            errs.push("telemetry.otlp_endpoint: OpenTelemetry export is not implemented in this version; leave it empty".into());
        }
        for (k, v) in [("udp_bind", &self.syslog.udp_bind), ("tcp_bind", &self.syslog.tcp_bind), ("tls_bind", &self.syslog.tls_bind)] {
            if !v.trim().is_empty() && v.trim().parse::<SocketAddr>().is_err() {
                errs.push(format!("syslog.{k} {v:?} is not an address like 0.0.0.0:5514 (empty = off)"));
            }
        }
        if !(1..=100_000).contains(&self.syslog.max_per_second) {
            errs.push("syslog.max_per_second must be between 1 and 100000".into());
        }
        if tracing_subscriber::EnvFilter::try_new(&self.logging.level).is_err() {
            errs.push(format!("logging.level {:?} is not a valid filter (e.g. \"info\" or \"ilios_server=debug\")", self.logging.level));
        }
        let log_file = self.logging.file.trim();
        if !log_file.is_empty() && Path::new(log_file).is_dir() {
            errs.push(format!("logging.file {log_file:?} is a directory; give the path of a file (e.g. .../logs/ilios-server.log)"));
        }
        if errs.is_empty() { Ok(()) } else { Err(ConfigError(format!("invalid configuration:\n  - {}", errs.join("\n  - ")))) }
    }

    /// The configuration as TOML (secrets in the database URL masked).
    pub fn to_toml_masked(&self) -> String {
        let mut c = self.clone();
        c.database.url = mask_url_password(&c.database.url);
        toml::to_string_pretty(&c).unwrap_or_default()
    }
}

/// `%ProgramData%\ILIOS\server\server.toml`, where the installers put it.
fn is_default_location(p: &Path) -> bool {
    std::env::var_os("ProgramData").is_some_and(|d| p == Path::new(&d).join("ILIOS").join("server").join("server.toml"))
}

/// `postgres://user:secret@host/db` → `postgres://user:***@host/db`. Meant for
/// display, so it hides too much rather than too little: an unescaped `@` in
/// the password and a `password=` parameter are covered.
pub fn mask_url_password(url: &str) -> String {
    let masked = mask_userinfo(url);
    let Some((base, query)) = masked.split_once('?') else { return masked };
    let hide = |kv: &str| match kv.split_once('=') {
        Some((k, _)) if k.to_ascii_lowercase().contains("password") => format!("{k}=***"),
        _ => kv.to_string(),
    };
    format!("{base}?{}", query.split('&').map(hide).collect::<Vec<_>>().join("&"))
}

fn mask_userinfo(url: &str) -> String {
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        if let Some(at) = rest.rfind('@') {
            let userinfo = &rest[..at];
            if let Some(colon) = userinfo.find(':') {
                return format!("{}{}:***{}", &url[..scheme_end + 3], &userinfo[..colon], &rest[at..]);
            }
        }
    }
    url.to_string()
}

fn valid_hostname(h: &str) -> bool {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '*')
        })
}

const SECTIONS: [&str; 9] = ["server", "database", "http", "grpc", "security", "retention", "telemetry", "logging", "syslog"];

/// Apply `ILIOS_<SECTION>__<KEY>=value` variables. Values are parsed as TOML
/// literals when possible (`true`, `42`, `["a","b"]`); list-typed keys also
/// accept a comma-separated string; anything else is taken as a string.
fn apply_env_overrides(root: &mut toml::Table, env: impl IntoIterator<Item = (String, String)>) -> Result<(), ConfigError> {
    let defaults = toml::Value::try_from(Config::default()).map_err(|e| ConfigError(e.to_string()))?;
    for (k, v) in env {
        let Some(rest) = k.strip_prefix("ILIOS_") else { continue };
        let Some((section, key)) = rest.split_once("__") else { continue };
        let section = section.to_ascii_lowercase();
        let key = key.to_ascii_lowercase();
        if !SECTIONS.contains(&section.as_str()) {
            return Err(ConfigError(format!("environment variable {k}: unknown section {section:?} (known: {})", SECTIONS.join(", "))));
        }
        let default_value = defaults.get(&section).and_then(|s| s.get(&key));
        let Some(default_value) = default_value else {
            return Err(ConfigError(format!("environment variable {k}: unknown key {section}.{key}")));
        };
        let value = parse_env_value(&v, default_value);
        let tbl = root.entry(section.clone()).or_insert_with(|| toml::Value::Table(toml::Table::new()));
        match tbl {
            toml::Value::Table(t) => {
                t.insert(key, value);
            }
            _ => return Err(ConfigError(format!("configuration section [{section}] is not a table"))),
        }
    }
    Ok(())
}

fn parse_env_value(raw: &str, like: &toml::Value) -> toml::Value {
    match like {
        toml::Value::String(_) => toml::Value::String(raw.to_string()),
        toml::Value::Array(_) => {
            if raw.trim_start().starts_with('[')
                && let Ok(t) = format!("v = {raw}").parse::<toml::Table>()
                && let Some(v) = t.get("v")
            {
                return v.clone();
            }
            toml::Value::Array(
                raw.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| toml::Value::String(s.to_string())).collect(),
            )
        }
        _ => format!("v = {raw}")
            .parse::<toml::Table>()
            .ok()
            .and_then(|t| t.get("v").cloned())
            .unwrap_or_else(|| toml::Value::String(raw.to_string())),
    }
}

/// The commented example configuration (`ilios-server config example`).
pub const EXAMPLE_TOML: &str = include_str!("../config/server.example.toml");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn example_parses_and_validates() {
        let t: Config = toml::from_str(EXAMPLE_TOML).unwrap();
        t.validate().unwrap();
    }

    #[test]
    fn env_overrides() {
        let env = vec![
            ("ILIOS_HTTP__BIND".to_string(), "127.0.0.1:9000".to_string()),
            ("ILIOS_SECURITY__REQUIRE_MFA_FOR_ADMINS".to_string(), "true".to_string()),
            ("ILIOS_SERVER__HOSTNAMES".to_string(), "a.example, b.example".to_string()),
            ("ILIOS_RETENTION__EVENTS_DAYS".to_string(), "7".to_string()),
            ("ILIOS_HTTP__TLS".to_string(), "off".to_string()),
            ("ILIOS_MASTER_KEY".to_string(), "ignored".to_string()),
            ("PATH".to_string(), "ignored".to_string()),
        ];
        let c = Config::load_with_env(None, env).unwrap();
        assert_eq!(c.http.bind, "127.0.0.1:9000");
        assert!(c.security.require_mfa_for_admins);
        assert_eq!(c.server.hostnames, vec!["a.example", "b.example"]);
        assert_eq!(c.retention.events_days, 7);
        assert_eq!(c.http.tls, HttpTls::Off);
    }

    #[test]
    fn unknown_env_key_is_an_error() {
        let env = vec![("ILIOS_HTTP__BINDD".to_string(), "x".to_string())];
        let e = Config::load_with_env(None, env).unwrap_err();
        assert!(e.0.contains("unknown key http.bindd"), "{e}");
    }

    #[test]
    fn validation_lists_all_problems() {
        let mut c = Config::default();
        c.http.bind = "nope".into();
        c.server.public_grpc_url = "http://x".into();
        c.telemetry.otlp_endpoint = "http://otel:4317".into();
        c.syslog.udp_bind = "514".into();
        let e = c.validate().unwrap_err().0;
        assert!(e.contains("http.bind"));
        assert!(e.contains("public_grpc_url"));
        assert!(e.contains("not implemented"));
        assert!(e.contains("syslog.udp_bind"));
    }

    #[test]
    fn masks_password() {
        assert_eq!(mask_url_password("postgres://u:secret@h:5432/db"), "postgres://u:***@h:5432/db");
        assert_eq!(mask_url_password("postgres://h/db"), "postgres://h/db");
    }

    #[test]
    fn hostnames() {
        assert!(valid_hostname("localhost"));
        assert!(valid_hostname("ilios.example.com"));
        assert!(valid_hostname("10.0.0.1"));
        assert!(valid_hostname("::1"));
        assert!(!valid_hostname("bad host"));
        assert!(!valid_hostname("-x.com"));
    }
}
