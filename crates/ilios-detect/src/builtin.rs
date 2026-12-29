//! The built-in rule pack (YAML files under `rules/builtin/`, embedded at
//! compile time).

use crate::rule::{Rule, validate};

macro_rules! rules {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_str!(concat!("../rules/builtin/", $path)))),*]
    };
}

static BUILTIN: &[(&str, &str)] = rules![
    // cross-platform
    "common/account-privileged-group-add.yml",
    "common/account-user-created.yml",
    "common/agent-buffer-overflow.yml",
    "common/agent-module-failures.yml",
    "common/agent-stopped-not-restarted.yml",
    "common/agent-tamper-command.yml",
    "common/app-health-check-failing.yml",
    "common/app-restart-loop.yml",
    "common/audit-policy-changed.yml",
    "common/auth-account-lockout-burst.yml",
    "common/auth-bruteforce-source.yml",
    "common/auth-password-spray.yml",
    "common/auth-success-after-failures.yml",
    "common/config-drift-critical-file.yml",
    "common/container-docker-socket-mount.yml",
    "common/container-privileged.yml",
    "common/db-bulk-read.yml",
    "common/db-destructive-schema-change.yml",
    "common/db-login-failure-burst.yml",
    "common/db-privilege-change.yml",
    "common/db-sql-injection.yml",
    "common/disk-almost-full.yml",
    "common/disk-full.yml",
    "common/dns-suspicious-query.yml",
    "common/firewall-disabled.yml",
    "common/ilios-secret-access.yml",
    "common/log-cleared.yml",
    "common/malware-detected.yml",
    "common/network-outbound-suspicious-port.yml",
    "common/network-port-scan.yml",
    "common/secret-exposed.yml",
    // Linux
    "linux/linux-authorized-keys-modified.yml",
    "linux/linux-base64-to-shell.yml",
    "linux/linux-credential-file-access.yml",
    "linux/linux-cron-modified.yml",
    "linux/linux-data-exfiltration.yml",
    "linux/linux-download-pipe-shell.yml",
    "linux/linux-exec-from-tmp.yml",
    "linux/linux-history-tampering.yml",
    "linux/linux-kernel-module-load.yml",
    "linux/linux-ld-preload.yml",
    "linux/linux-new-suid-binary.yml",
    "linux/linux-process-injection.yml",
    "linux/linux-reverse-shell.yml",
    "linux/linux-ssh-root-login.yml",
    "linux/linux-sudo-root-shell.yml",
    "linux/linux-sudoers-modified.yml",
    "linux/linux-uid0-account.yml",
    // Windows
    "windows/windows-amsi-bypass.yml",
    "windows/windows-credential-dumping.yml",
    "windows/windows-defender-disabled.yml",
    "windows/windows-defender-exclusion.yml",
    "windows/windows-lolbin-certutil.yml",
    "windows/windows-lolbin-proxy-execution.yml",
    "windows/windows-office-spawns-shell.yml",
    "windows/windows-powershell-download-cradle.yml",
    "windows/windows-powershell-encoded.yml",
    "windows/windows-rdp-logon-public-ip.yml",
    "windows/windows-run-key-persistence.yml",
    "windows/windows-scheduled-task-suspicious.yml",
    "windows/windows-service-install-suspicious-path.yml",
    "windows/windows-shadow-copy-deletion.yml",
];

/// `(relative path, YAML source)` of every built-in rule.
pub fn builtin_rule_sources() -> &'static [(&'static str, &'static str)] {
    BUILTIN
}

/// The parsed built-in rules (sorted by id). Every file is validated by the
/// crate's tests, so none is dropped in a released build.
pub fn builtin_rules() -> Vec<Rule> {
    let mut v: Vec<Rule> = BUILTIN.iter().filter_map(|(_, src)| validate(src).ok()).collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}
