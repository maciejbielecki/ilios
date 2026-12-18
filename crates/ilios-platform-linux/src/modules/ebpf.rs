//! `linux.ebpf` — eBPF readiness assessment. No eBPF programs are shipped.

use std::path::Path;

use async_trait::async_trait;
use ilios_core::{Capability, Collector, CollectorContext, CollectorError, HealthState, ModuleManifest, ProbeEnv};
use serde::Serialize;
use serde_json::json;

use crate::host::effective_caps;
use crate::util::{manifest, read_trim};

pub const ID: &str = "linux.ebpf";

const CAP_SYS_ADMIN: u32 = 21;
const CAP_PERFMON: u32 = 38;
const CAP_BPF: u32 = 39;

/// Facts relevant for running eBPF programs on this host.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Assessment {
    pub kernel: String,
    pub kernel_major_minor: Option<(u32, u32)>,
    pub btf_vmlinux: bool,
    pub bpf_syscall: Option<bool>,
    pub cap_bpf: bool,
    pub cap_perfmon: bool,
    pub cap_sys_admin: bool,
    /// `/proc/sys/kernel/unprivileged_bpf_disabled` (0, 1 or 2).
    pub unprivileged_bpf_disabled: Option<u32>,
    /// `/sys/kernel/security/lockdown` active mode (none / integrity / confidentiality).
    pub lockdown: Option<String>,
}

pub fn parse_kernel_version(s: &str) -> Option<(u32, u32)> {
    let mut it = s.split(['.', '-']);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// `[none] integrity confidentiality` → `none`.
pub fn parse_lockdown(s: &str) -> Option<String> {
    s.split_whitespace().find(|w| w.starts_with('[')).map(|w| w.trim_matches(['[', ']']).to_string())
}

fn kernel_config_has(opt: &str) -> Option<bool> {
    use std::io::Read;
    let rel = read_trim("/proc/sys/kernel/osrelease")?;
    if let Ok(t) = std::fs::read_to_string(format!("/boot/config-{rel}")) {
        return Some(t.lines().any(|l| l == format!("{opt}=y")));
    }
    // /proc/config.gz is gzip; we only look for an uncompressed copy to avoid a decompressor dependency.
    let mut f = std::fs::File::open("/proc/config").ok()?;
    let mut t = String::new();
    f.read_to_string(&mut t).ok()?;
    Some(t.lines().any(|l| l == format!("{opt}=y")))
}

pub fn assess() -> Assessment {
    let kernel = read_trim("/proc/sys/kernel/osrelease").unwrap_or_default();
    let caps = effective_caps();
    Assessment {
        kernel_major_minor: parse_kernel_version(&kernel),
        kernel,
        btf_vmlinux: Path::new("/sys/kernel/btf/vmlinux").exists(),
        bpf_syscall: kernel_config_has("CONFIG_BPF_SYSCALL").or_else(|| Path::new("/sys/fs/bpf").exists().then_some(true)),
        cap_bpf: caps & (1 << CAP_BPF) != 0,
        cap_perfmon: caps & (1 << CAP_PERFMON) != 0,
        cap_sys_admin: caps & (1 << CAP_SYS_ADMIN) != 0,
        unprivileged_bpf_disabled: read_trim("/proc/sys/kernel/unprivileged_bpf_disabled").and_then(|v| v.parse().ok()),
        lockdown: read_trim("/sys/kernel/security/lockdown").and_then(|s| parse_lockdown(&s)),
    }
}

impl Assessment {
    /// Would a CO-RE eBPF sensor be loadable here (ignoring that none ships)?
    pub fn ready(&self) -> Result<(), Vec<String>> {
        let mut missing = Vec::new();
        if self.kernel_major_minor.is_none_or(|v| v < (5, 8)) {
            missing.push(format!("kernel {} < 5.8 (ring buffer, CAP_BPF)", self.kernel));
        }
        if !self.btf_vmlinux {
            missing.push("no BTF (/sys/kernel/btf/vmlinux) for CO-RE".into());
        }
        if self.bpf_syscall == Some(false) {
            missing.push("kernel built without CONFIG_BPF_SYSCALL".into());
        }
        if !(self.cap_sys_admin || (self.cap_bpf && self.cap_perfmon)) {
            missing.push("needs CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN)".into());
        }
        if self.lockdown.as_deref() == Some("confidentiality") {
            missing.push("kernel lockdown=confidentiality blocks BPF reading kernel memory".into());
        }
        if missing.is_empty() { Ok(()) } else { Err(missing) }
    }

    pub fn summary(&self) -> String {
        format!(
            "kernel {}, BTF {}, CAP_BPF {}, CAP_PERFMON {}, CAP_SYS_ADMIN {}, unprivileged_bpf_disabled {}, lockdown {}",
            self.kernel,
            if self.btf_vmlinux { "yes" } else { "no" },
            self.cap_bpf,
            self.cap_perfmon,
            self.cap_sys_admin,
            self.unprivileged_bpf_disabled.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            self.lockdown.clone().unwrap_or_else(|| "n/a".into())
        )
    }
}

pub struct Ebpf;

const NOT_SHIPPED: &str = "no eBPF programs ship with this agent version (no BPF toolchain in the build yet); \
     linux.process uses the netlink process connector → auditd → /proc polling chain instead";

#[async_trait]
impl Collector for Ebpf {
    fn manifest(&self) -> ModuleManifest {
        let mut m = manifest(
            ID,
            "eBPF readiness",
            "Assesses whether the host could run eBPF sensors (kernel version, BTF, CAP_BPF/CAP_PERFMON, \
             unprivileged_bpf_disabled, lockdown). Ships no eBPF programs.",
        );
        m.config_schema = json!({"type": "object", "properties": {}, "additionalProperties": false});
        m.default_settings = json!({});
        m.enabled_by_default = false;
        m.capabilities = vec!["ebpf.assessment".into(), "ebpf.process".into(), "ebpf.network".into(), "ebpf.file".into()];
        m.permissions = vec!["read:/sys/kernel".into()];
        m.docs = DOCS.into();
        m
    }

    async fn probe(&self, _env: &ProbeEnv) -> Vec<Capability> {
        let a = assess();
        let readiness = match a.ready() {
            Ok(()) => "host would support CO-RE eBPF sensors".to_string(),
            Err(m) => format!("host not ready: {}", m.join("; ")),
        };
        let mut assessment = Capability::supported("ebpf.assessment", "sysfs");
        assessment.detail = format!("{} — {readiness}", a.summary());
        let ni = |id: &str| Capability::not_implemented(id, format!("{NOT_SHIPPED}. {readiness}")).privileged();
        vec![assessment, ni("ebpf.process"), ni("ebpf.network"), ni("ebpf.file")]
    }

    async fn run(&self, ctx: CollectorContext) -> Result<(), CollectorError> {
        let a = assess();
        ctx.health.set(HealthState::Healthy, format!("assessment only: {}", a.summary()));
        ctx.cancel.cancelled().await;
        Ok(())
    }
}

const DOCS: &str = r#"# linux.ebpf

**Assessment only.** This module reports whether the host could run CO-RE
eBPF sensors: kernel version (≥ 5.8), BTF (`/sys/kernel/btf/vmlinux`),
`CONFIG_BPF_SYSCALL`, CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN),
`kernel.unprivileged_bpf_disabled` and the kernel lockdown mode.

No eBPF programs are shipped in this version — building and testing them
needs a BPF toolchain that the project does not have yet — so
`ebpf.process`, `ebpf.network` and `ebpf.file` are reported as
`not_implemented`. Process monitoring uses the fallback chain of
`linux.process`: netlink process connector → auditd exec records → `/proc`
polling. The module emits no events."#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_readiness() {
        assert_eq!(parse_kernel_version("6.18.58.1-microsoft-standard-WSL2"), Some((6, 18)));
        assert_eq!(parse_kernel_version("4.19.0-27-amd64"), Some((4, 19)));
        assert_eq!(parse_lockdown("[none] integrity confidentiality").as_deref(), Some("none"));
        let a = Assessment {
            kernel: "6.18".into(),
            kernel_major_minor: Some((6, 18)),
            btf_vmlinux: true,
            bpf_syscall: Some(true),
            cap_bpf: true,
            cap_perfmon: true,
            cap_sys_admin: false,
            unprivileged_bpf_disabled: Some(2),
            lockdown: None,
        };
        assert!(a.ready().is_ok());
        let old = Assessment { kernel: "4.19".into(), kernel_major_minor: Some((4, 19)), btf_vmlinux: false, cap_bpf: false, ..a.clone() };
        assert_eq!(old.ready().unwrap_err().len(), 3);
    }
}
