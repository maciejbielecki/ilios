//! Local agent configuration (`agent.toml`).
//!
//! Only what the agent needs before it can talk to the server lives here:
//! state directory, logging, privilege mode, IPC endpoint and the local update
//! policy. Everything else (modules, privacy, batching, buffer size) is
//! server-managed and arrives as [`ilios_core::AgentRuntimeConfig`].
//!
//! Every key can be overridden from the environment as `ILIOS_AGENT_<KEY>`
//! (upper case, e.g. `ILIOS_AGENT_STATE_DIR`, `ILIOS_AGENT_LOG_LEVEL`,
//! `ILIOS_AGENT_PRIVILEGE_MODE`). The config file itself is chosen with
//! `--config` or `ILIOS_AGENT_CONFIG`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ilios_core::response::ResponseKind;
use serde::{Deserialize, Serialize};

/// Privilege separation mode (architecture §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeMode {
    /// Everything in one process (development / simple setups).
    #[default]
    Single,
    /// Unprivileged main process + privileged collector helper over local IPC.
    Separated,
}

impl std::str::FromStr for PrivilegeMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "single" => Ok(PrivilegeMode::Single),
            "separated" => Ok(PrivilegeMode::Separated),
            other => bail!("invalid privilege mode {other:?} (expected \"single\" or \"separated\")"),
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

/// Local update policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdatePolicy {
    /// Check for / download / apply updates when the server announces one.
    pub enabled: bool,
    /// Allow installing `deb`/`rpm`/`msi` packages (through the privileged
    /// helper). When false such updates are only reported in health.
    pub allow_package_updates: bool,
    /// Package flavour installed on this host: `binary`, `deb`, `rpm`, `msi`.
    pub package: String,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        UpdatePolicy { enabled: true, allow_package_updates: false, package: "binary".into() }
    }
}

/// Host actions that the server may order (`[response]`, see
/// [`crate::response`]). Only this file can allow them: not the server, and
/// deliberately no environment variable either.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseConfig {
    pub enabled: bool,
    pub actions: Vec<ResponseKind>,
    /// Addresses of the server that stay reachable during an isolation, for
    /// computers where the helper cannot resolve its name.
    pub server_addresses: Vec<IpAddr>,
}

impl ResponseConfig {
    pub fn allows(&self, kind: ResponseKind) -> bool {
        self.enabled && self.actions.contains(&kind)
    }

    pub fn allowed(&self) -> Vec<ResponseKind> {
        ResponseKind::ALL.into_iter().filter(|k| self.allows(*k)).collect()
    }
}

/// Contents of `agent.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// Server gRPC URL. Informational once enrolled — the URL stored in
    /// `identity.json` at enrollment is authoritative unless this is set.
    pub server_url: Option<String>,
    /// Directory for identity, buffer, module state.
    pub state_dir: PathBuf,
    /// `error|warn|info|debug|trace` or a full `tracing` filter directive.
    pub log_level: String,
    pub log_format: LogFormat,
    pub privilege_mode: PrivilegeMode,
    /// Unix socket path (Linux) or named pipe name (Windows) of the helper.
    pub ipc_endpoint: String,
    /// Account the unprivileged main process runs as; the helper only
    /// accepts IPC connections from it (and from root/LocalSystem).
    pub agent_user: String,
    /// Extra module ids forced into the helper in separated mode (in
    /// addition to modules whose manifest permissions require elevation).
    pub helper_modules: Vec<String>,
    /// Directory of the privileged helper (pinned update key, staged
    /// packages, state of its modules). Must not be writable by `agent_user`.
    /// Default: next to `state_dir`, with the suffix `-helper`.
    pub helper_state_dir: Option<PathBuf>,
    /// Grace period for modules to stop on shutdown.
    pub shutdown_timeout_secs: u64,
    /// Use gzip on the gRPC channel.
    pub compression: bool,
    pub update: UpdatePolicy,
    pub response: ResponseConfig,
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            server_url: None,
            state_dir: default_state_dir(),
            log_level: "info".into(),
            log_format: LogFormat::Text,
            privilege_mode: PrivilegeMode::Single,
            ipc_endpoint: default_ipc_endpoint(),
            agent_user: "ilios-agent".into(),
            helper_modules: Vec::new(),
            helper_state_dir: None,
            shutdown_timeout_secs: 10,
            compression: true,
            update: UpdatePolicy::default(),
            response: ResponseConfig::default(),
        }
    }
}

/// `%ProgramData%\ILIOS\agent` on Windows, `/etc/ilios` on Linux.
pub fn default_config_path() -> PathBuf {
    if cfg!(windows) { program_data().join("ILIOS").join("agent").join("agent.toml") } else { PathBuf::from("/etc/ilios/agent.toml") }
}

/// `%ProgramData%\ILIOS\agent\state` on Windows, `/var/lib/ilios-agent` on Linux.
pub fn default_state_dir() -> PathBuf {
    if cfg!(windows) { program_data().join("ILIOS").join("agent").join("state") } else { PathBuf::from("/var/lib/ilios-agent") }
}

/// Default helper IPC endpoint.
pub fn default_ipc_endpoint() -> String {
    if cfg!(windows) { r"\\.\pipe\ilios-agent-helper".to_string() } else { "/run/ilios-agent/helper.sock".to_string() }
}

fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

impl AgentConfig {
    /// Load the configuration: file (if it exists) → environment overrides.
    ///
    /// A missing file is not an error (defaults are used); an unreadable or
    /// invalid file is.
    pub fn load(path: Option<&Path>) -> Result<(AgentConfig, PathBuf)> {
        let path = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("ILIOS_AGENT_CONFIG").map(PathBuf::from))
            .unwrap_or_else(default_config_path);
        crate::trust::check_config(&path, path == default_config_path())?;
        let mut cfg = match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str::<AgentConfig>(&text).with_context(|| format!("invalid agent configuration {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AgentConfig::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        cfg.apply_env(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok((cfg, path))
    }

    /// The configuration, or as much of it as names the state directories:
    /// undoing an update must work when the new version rejects the file.
    pub fn load_for_rollback(path: Option<&Path>) -> AgentConfig {
        if let Ok((cfg, _)) = Self::load(path) {
            return cfg;
        }
        let path = path
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("ILIOS_AGENT_CONFIG").map(PathBuf::from))
            .unwrap_or_else(default_config_path);
        let mut cfg = AgentConfig::default();
        // Not from a file that an ordinary user may have written.
        if crate::trust::check_config(&path, path == default_config_path()).is_ok()
            && let Some(t) = std::fs::read_to_string(&path).ok().and_then(|t| t.parse::<toml::Table>().ok())
        {
            let dir = |k: &str| t.get(k).and_then(|v| v.as_str()).map(PathBuf::from);
            if let Some(d) = dir("state_dir") {
                cfg.state_dir = d;
            }
            cfg.helper_state_dir = dir("helper_state_dir");
        }
        for (k, set) in [("ILIOS_AGENT_STATE_DIR", 0), ("ILIOS_AGENT_HELPER_STATE_DIR", 1)] {
            if let Some(v) = std::env::var_os(k).map(PathBuf::from) {
                if set == 0 { cfg.state_dir = v } else { cfg.helper_state_dir = Some(v) }
            }
        }
        cfg
    }

    /// Apply `ILIOS_AGENT_<KEY>` overrides from `get`.
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let parse_bool = |k: &str, v: String| -> Result<bool> {
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(true),
                "0" | "false" | "no" | "off" => Ok(false),
                _ => bail!("{k}: expected a boolean, got {v:?}"),
            }
        };
        if let Some(v) = get("ILIOS_AGENT_SERVER_URL") {
            self.server_url = if v.is_empty() { None } else { Some(v) };
        }
        if let Some(v) = get("ILIOS_AGENT_STATE_DIR") {
            self.state_dir = PathBuf::from(v);
        }
        if let Some(v) = get("ILIOS_AGENT_HELPER_STATE_DIR") {
            self.helper_state_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = get("ILIOS_AGENT_LOG_LEVEL") {
            self.log_level = v;
        }
        if let Some(v) = get("ILIOS_AGENT_LOG_FORMAT") {
            self.log_format = match v.to_ascii_lowercase().as_str() {
                "json" => LogFormat::Json,
                "text" => LogFormat::Text,
                _ => bail!("ILIOS_AGENT_LOG_FORMAT: expected text or json, got {v:?}"),
            };
        }
        if let Some(v) = get("ILIOS_AGENT_PRIVILEGE_MODE") {
            self.privilege_mode = v.parse()?;
        }
        if let Some(v) = get("ILIOS_AGENT_IPC_ENDPOINT") {
            self.ipc_endpoint = v;
        }
        if let Some(v) = get("ILIOS_AGENT_AGENT_USER") {
            self.agent_user = v;
        }
        if let Some(v) = get("ILIOS_AGENT_SHUTDOWN_TIMEOUT_SECS") {
            self.shutdown_timeout_secs = v.parse().with_context(|| format!("ILIOS_AGENT_SHUTDOWN_TIMEOUT_SECS: invalid number {v:?}"))?;
        }
        if let Some(v) = get("ILIOS_AGENT_COMPRESSION") {
            self.compression = parse_bool("ILIOS_AGENT_COMPRESSION", v)?;
        }
        if let Some(v) = get("ILIOS_AGENT_UPDATE_ENABLED") {
            self.update.enabled = parse_bool("ILIOS_AGENT_UPDATE_ENABLED", v)?;
        }
        if let Some(v) = get("ILIOS_AGENT_ALLOW_PACKAGE_UPDATES") {
            self.update.allow_package_updates = parse_bool("ILIOS_AGENT_ALLOW_PACKAGE_UPDATES", v)?;
        }
        if let Some(v) = get("ILIOS_AGENT_PACKAGE") {
            self.update.package = v;
        }
        Ok(())
    }

    /// The privileged helper's own directory (see `helper_state_dir`).
    pub fn helper_dir(&self) -> PathBuf {
        self.helper_state_dir.clone().unwrap_or_else(|| {
            let mut name = self.state_dir.file_name().unwrap_or_default().to_os_string();
            name.push("-helper");
            self.state_dir.with_file_name(name)
        })
    }

    /// Structural validation.
    pub fn validate(&self) -> Result<()> {
        if self.state_dir.as_os_str().is_empty() {
            bail!("state_dir must not be empty");
        }
        if self.helper_dir().starts_with(&self.state_dir) {
            bail!("helper_state_dir must not be inside state_dir: the unprivileged agent can write there");
        }
        if self.ipc_endpoint.trim().is_empty() {
            bail!("ipc_endpoint must not be empty");
        }
        if !matches!(self.update.package.as_str(), "binary" | "deb" | "rpm" | "msi") {
            bail!("update.package must be one of binary, deb, rpm, msi (got {:?})", self.update.package);
        }
        if let Some(u) = &self.server_url
            && !u.starts_with("https://")
        {
            bail!("server_url must be an https:// URL (got {u:?})");
        }
        Ok(())
    }

    /// The canonical example file shipped with packages.
    pub fn example_toml() -> &'static str {
        include_str!("../dist/agent.toml.example")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn parses_example_and_env_overrides() {
        let mut c: AgentConfig = toml::from_str(AgentConfig::example_toml()).unwrap();
        c.validate().unwrap();
        let env: HashMap<&str, &str> = [
            ("ILIOS_AGENT_STATE_DIR", "/tmp/x"),
            ("ILIOS_AGENT_PRIVILEGE_MODE", "separated"),
            ("ILIOS_AGENT_LOG_FORMAT", "json"),
            ("ILIOS_AGENT_ALLOW_PACKAGE_UPDATES", "yes"),
        ]
        .into_iter()
        .collect();
        c.apply_env(|k| env.get(k).map(|v| v.to_string())).unwrap();
        assert_eq!(c.state_dir, PathBuf::from("/tmp/x"));
        assert_eq!(c.privilege_mode, PrivilegeMode::Separated);
        assert_eq!(c.log_format, LogFormat::Json);
        assert!(c.update.allow_package_updates);
        assert_eq!(c.helper_dir(), PathBuf::from("/tmp/x-helper"));
        c.helper_state_dir = Some(PathBuf::from("/tmp/x/helper"));
        assert!(c.validate().is_err(), "the helper's directory may not be under the agent's");
    }

    #[test]
    fn rejects_bad_values() {
        let mut c = AgentConfig::default();
        assert!(c.apply_env(|k| (k == "ILIOS_AGENT_PRIVILEGE_MODE").then(|| "root".into())).is_err());
        let c = AgentConfig { server_url: Some("http://x".into()), ..Default::default() };
        assert!(c.validate().is_err());
        assert!(toml::from_str::<AgentConfig>("privilege_mode = \"bogus\"").is_err());
    }

    #[test]
    fn host_actions_are_off_unless_the_file_allows_them() {
        let read = |t: &str| toml::from_str::<AgentConfig>(t);
        assert_eq!(read("").unwrap().response.allowed(), []);
        assert_eq!(toml::from_str::<AgentConfig>(AgentConfig::example_toml()).unwrap().response, ResponseConfig::default());
        assert_eq!(read("[response]\nactions = ['isolate_host']").unwrap().response.allowed(), [], "not enabled");
        assert_eq!(read("[response]\nenabled = true").unwrap().response.allowed(), [], "nothing named");
        let mut c = read("[response]\nenabled = true\nactions = ['stop_process', 'isolate_host', 'stop_process']").unwrap();
        assert_eq!(c.response.allowed(), [ResponseKind::IsolateHost, ResponseKind::StopProcess]);
        assert!(!c.response.allows(ResponseKind::ReleaseHost));
        // An unknown word is an error, not something else than was meant.
        assert!(read("[response]\nactions = ['run_script']").is_err() && read("[response]\nenable = true").is_err());
        let before = c.clone();
        c.apply_env(|k| k.contains("RESPONSE").then(|| "true".into())).unwrap();
        assert_eq!(c, before);
    }

    #[test]
    fn state_directories_are_found_in_a_rejected_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agent.toml");
        std::fs::write(&p, "state_dir = '/data/agent'\nprivilege_mode = 'from the future'\n").unwrap();
        assert!(AgentConfig::load(Some(&p)).is_err());
        assert_eq!(AgentConfig::load_for_rollback(Some(&p)).helper_dir(), PathBuf::from("/data/agent-helper"));
        std::fs::write(&p, "not toml at all").unwrap();
        assert_eq!(AgentConfig::load_for_rollback(Some(&p)).state_dir, default_state_dir());
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let (c, p) = AgentConfig::load(Some(&dir.path().join("nope.toml"))).unwrap();
        assert_eq!(p, dir.path().join("nope.toml"));
        assert_eq!(c.update.package, "binary");
    }
}
