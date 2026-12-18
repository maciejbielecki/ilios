//! # ilios-plugin
//!
//! Module registry logic and third-party plugins for ILIOS.
//!
//! * [`manifest`] / [`schema`] — manifest validation and JSON-Schema
//!   validation of module settings ([`validate_settings`] is what the server
//!   runs on every module configuration change).
//! * [`deps`] — dependency resolution and enable order.
//! * [`lifecycle`] — the `installed → enabled → running → degraded/failed →
//!   disabled` state machine producing [`ilios_core::ModuleHealth`].
//! * [`package`] / [`signature`] — the signed `.ilpkg` package format and
//!   Ed25519 verification against `trusted_signers`.
//! * [`host`] — the WebAssembly sandbox ([`PluginHost`], [`LoadedPlugin`])
//!   implementing plugin ABI v1 ([`abi`]).
//!
//! Security model: unsigned, untrusted, revoked or tampered packages are
//! never instantiated by [`PluginHost::load`]; plugins have no ambient
//! authority (only `ilios.log` is importable), bounded memory and bounded CPU
//! per call, and their outputs are strictly validated.
//!
//! The developer guide is `docs/modules/PLUGIN_DEVELOPMENT.md`; the contract
//! for built-in modules is `docs/modules/MODULE_CONTRACT.md`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod abi;
pub mod deps;
pub mod host;
pub mod lifecycle;
pub mod manifest;
pub mod package;
pub mod schema;
pub mod signature;

pub use abi::{Enrichment, PluginDetection, PluginOutput};
pub use deps::{DependencyError, Resolution, required_by, resolve_enable_order};
pub use host::{GuestLog, GuestLogLevel, Limits, LoadError, LoadedPlugin, PluginError, PluginHost, SignaturePolicy};
pub use lifecycle::{FailureOutcome, Lifecycle, LifecycleError, LifecycleState};
pub use manifest::{ABI_VERSION, ManifestError, PluginKind, PluginManifest, PluginSection, validate_module_manifest};
pub use package::{Package, PackageError, PackageLimits, verify};
pub use schema::{CompiledSchema, SchemaError, Violation, validate_settings};
pub use signature::{SignatureFile, SignatureStatus, TrustedSigner, VerifiedSigner};
