//! Integration tests: the real server in-process on ephemeral ports, one
//! temporary PostgreSQL database per test (see `common`).

mod agent_path;
mod auth;
mod common;
mod hardening;
mod platform;
mod rbac;
