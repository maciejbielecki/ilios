//! Linux collectors. Each submodule holds one collector, its manifest and docs.

pub mod auditd;
pub mod auth;
pub mod containers;
pub mod cron;
pub mod ebpf;
pub mod filesystem;
pub mod journald;
pub mod kernel;
pub mod network;
pub mod packages;
pub mod process;
pub mod security_config;
pub mod syslog;
pub mod systemd;
