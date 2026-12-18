//! Example ILIOS detection plugin: flags processes executed from a
//! configurable list of directories (by default world-writable temp and
//! public directories, a common malware staging pattern).
//!
//! Settings (validated by the host against `manifest.json`'s schema):
//!
//! ```json
//! {"directories": ["/tmp/", "C:\\Users\\Public\\"], "severity": "high"}
//! ```

pub mod sdk;

use serde::Deserialize;
use serde_json::{Value, json};

use sdk::{Detection, Health, Output, Plugin, Severity, log, lookup, lookup_str};

/// Rule id of the single detection this plugin raises.
pub const RULE_ID: &str = "exec_from_dir";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    directories: Vec<String>,
    #[serde(default = "default_severity")]
    severity: Severity,
}

fn default_severity() -> Severity {
    Severity::High
}

/// Normalize a path for prefix comparison: `\` → `/`, lowercase.
fn normalize(p: &str) -> String {
    p.replace('\\', "/").to_lowercase()
}

/// Plugin state.
#[derive(Debug)]
pub struct ExecFromDir {
    /// `(normalized directory with trailing '/', original spelling)`.
    dirs: Vec<(String, String)>,
    severity: Severity,
    processed: u64,
}

impl Plugin for ExecFromDir {
    fn init(settings: Value) -> Result<Self, String> {
        let s: Settings = serde_json::from_value(settings).map_err(|e| format!("invalid settings: {e}"))?;
        if s.directories.is_empty() {
            return Err("at least one directory is required".into());
        }
        let dirs = s
            .directories
            .iter()
            .filter(|d| !d.trim().is_empty())
            .map(|d| {
                let mut n = normalize(d.trim());
                if !n.ends_with('/') {
                    n.push('/');
                }
                (n, d.clone())
            })
            .collect::<Vec<_>>();
        if dirs.is_empty() {
            return Err("all configured directories are empty strings".into());
        }
        log::info(&format!("exec_from_dir: watching {} directories", dirs.len()));
        Ok(ExecFromDir { dirs, severity: s.severity, processed: 0 })
    }

    fn on_event(&mut self, event: &Value) -> Output {
        self.processed += 1;
        if lookup_str(event, "category") != Some("process") || lookup_str(event, "action") != Some("process_start") {
            return Output::default();
        }
        let Some(exe) = lookup_str(event, "process.exe") else { return Output::default() };
        let norm = normalize(exe);
        let Some((_, dir)) = self.dirs.iter().find(|(d, _)| norm.starts_with(d.as_str())) else {
            return Output::default();
        };
        let host = lookup_str(event, "host").unwrap_or("");
        let name = lookup_str(event, "process.name").unwrap_or(exe);
        let pid = lookup(event, "process.pid").cloned().unwrap_or(Value::Null);
        let user = lookup(event, "process.user").or_else(|| lookup(event, "actor.user")).cloned().unwrap_or(Value::Null);
        let pid_text = pid.as_u64().map(|p| format!(" (pid {p})")).unwrap_or_default();
        Output {
            detections: vec![Detection {
                rule_id: RULE_ID.into(),
                title: "Process executed from a watched directory".into(),
                severity: self.severity,
                confidence: 0.6,
                summary: format!(
                    "{name}{pid_text} was started from {exe}, inside the watched directory {dir}. \
                     Executables in temporary or public directories are a common malware staging pattern."
                ),
                group_key: Some(format!("{RULE_ID}:{host}:{}", normalize(dir))),
                context: Some(json!({"exe": exe, "directory": dir, "pid": pid, "user": user, "host": host})),
            }],
            ..Output::default()
        }
    }

    fn health(&self) -> Health {
        Health::Healthy
    }
}

export_plugin!(ExecFromDir);

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(exe: &str) -> Value {
        json!({"category": "process", "action": "process_start", "host": "h1",
               "process": {"exe": exe, "name": "x", "pid": 7}})
    }

    #[test]
    fn flags_watched_dirs_only() {
        let mut p = ExecFromDir::init(json!({"directories": ["/tmp", "C:\\Users\\Public\\"]})).unwrap();
        let out = p.on_event(&ev("/tmp/x"));
        assert_eq!(out.detections.len(), 1);
        assert_eq!(out.detections[0].severity, Severity::High);
        assert_eq!(p.on_event(&ev("c:/users/public/evil.exe")).detections.len(), 1);
        assert!(p.on_event(&ev("/tmpfoo/x")).detections.is_empty());
        assert!(p.on_event(&ev("/usr/bin/ls")).detections.is_empty());
        let mut other = ev("/tmp/x");
        other["action"] = json!("process_stop");
        assert!(p.on_event(&other).detections.is_empty());
    }

    #[test]
    fn rejects_bad_settings() {
        assert!(ExecFromDir::init(json!({"directories": []})).is_err());
        assert!(ExecFromDir::init(json!({"directories": ["/tmp"], "bogus": 1})).is_err());
        assert!(ExecFromDir::init(json!({"directories": ["/tmp"], "severity": "extreme"})).is_err());
    }
}
