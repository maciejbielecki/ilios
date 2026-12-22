//! Integration tests: the real server in-process on ephemeral ports, one
//! temporary PostgreSQL database per test (see `common`).

mod agent_path;
mod auth;
mod authenticator;
mod common;
mod hardening;
mod jwt;
mod passkeys;
mod platform;
mod rbac;
mod sso;
