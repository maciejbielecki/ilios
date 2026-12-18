//! The WebAssembly plugin sandbox.
//!
//! Plugins run in [`wasmi`], a pure-Rust interpreter, with:
//!
//! * **no ambient authority** — no WASI, no file system, network, clock,
//!   randomness or environment; the only importable function is
//!   `ilios.log(level, ptr, len)` (rate-limited and length-capped). Any other
//!   import is a load error;
//! * **bounded memory** — one linear memory, capped by
//!   [`Limits::max_memory_bytes`]; growth beyond it fails (`memory.grow`
//!   returns -1), an initial size beyond it fails instantiation;
//! * **bounded CPU** — every guest call gets [`Limits::fuel_per_call`] fuel;
//!   running out aborts the call with an error, never the host;
//! * **bounded I/O** — input and output sizes are capped and outputs are
//!   strictly validated ([`crate::abi`]);
//! * **failure isolation** — a trap discards the instance; the next call
//!   gets a fresh instance re-initialised with the last settings. Failures
//!   degrade health; after [`Limits::max_consecutive_failures`] failures in
//!   a row the plugin is disabled automatically.
//!
//! Only packages whose signature is [`SignatureStatus::Verified`] are ever
//! instantiated, unless the caller explicitly opts into
//! [`SignaturePolicy::DangerAllowUnsigned`] (local development only).

use std::collections::VecDeque;

use ilios_core::{Event, HealthState, ModuleHealth};
use serde_json::Value;
use wasmi::{
    Caller, Config, EnforcedLimits, Engine, Extern, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TrapCode,
    TypedFunc, ValType,
};

use crate::abi::{self, GuestHealthState, PluginOutput};
use crate::lifecycle::{DEFAULT_MAX_CONSECUTIVE_FAILURES, Lifecycle, LifecycleState};
use crate::manifest::{ABI_VERSION, PluginManifest};
use crate::package::{Package, PackageError, PackageLimits};
use crate::schema::{SchemaError, validate_settings};
use crate::signature::{SignatureStatus, TrustedSigner};

/// Import module name of the host API.
pub const HOST_MODULE: &str = "ilios";
/// Retained guest log records (oldest are dropped first).
const LOG_RING_CAPACITY: usize = 256;

/// Per-plugin resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Linear memory cap in bytes (default 64 MiB).
    pub max_memory_bytes: usize,
    /// Fuel (≈ executed wasm instructions) for each guest call, including
    /// instantiation and `ilios_init` (default 100 million).
    pub fuel_per_call: u64,
    /// Maximum JSON input passed to the guest (default 1 MiB).
    pub max_input_bytes: usize,
    /// Maximum JSON output accepted from the guest (default 256 KiB).
    pub max_output_bytes: usize,
    /// Maximum table elements (default 10 000).
    pub max_table_elements: usize,
    /// Maximum wasm call depth (default 1 000).
    pub max_recursion_depth: usize,
    /// Maximum size of the wasm module (default 16 MiB).
    pub max_wasm_bytes: u64,
    /// Log messages accepted per guest call; the rest are dropped and counted (default 16).
    pub max_log_messages_per_call: u32,
    /// Maximum length of one log message; longer ones are truncated (default 1 KiB).
    pub max_log_message_bytes: usize,
    /// Consecutive failures after which the plugin is auto-disabled (default 5).
    pub max_consecutive_failures: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_memory_bytes: 64 * 1024 * 1024,
            fuel_per_call: 100_000_000,
            max_input_bytes: 1024 * 1024,
            max_output_bytes: 256 * 1024,
            max_table_elements: 10_000,
            max_recursion_depth: 1_000,
            max_wasm_bytes: 16 * 1024 * 1024,
            max_log_messages_per_call: 16,
            max_log_message_bytes: 1024,
            max_consecutive_failures: DEFAULT_MAX_CONSECUTIVE_FAILURES,
        }
    }
}

/// Which signature states may be instantiated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignaturePolicy {
    /// Only [`SignatureStatus::Verified`] packages load. The default and the
    /// only policy the server may use.
    #[default]
    RequireVerified,
    /// **Dangerous, local development only**: also loads unsigned packages
    /// and packages signed by untrusted keys. Packages whose signature is
    /// *invalid* (tampered) are still refused. Every load logs a warning.
    DangerAllowUnsigned,
}

/// Why a plugin could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The package is malformed.
    #[error(transparent)]
    Package(#[from] PackageError),
    /// The signature status does not permit execution.
    #[error("plugin refused: signature status is {} ({status:?}); only verified plugins are executed", status.as_db_str())]
    NotVerified {
        /// Verification result.
        status: SignatureStatus,
    },
    /// The wasm module is invalid or violates engine limits.
    #[error("invalid WebAssembly module: {0}")]
    InvalidWasm(String),
    /// The module imports something other than `ilios.log`.
    #[error("forbidden import {module}.{name}: plugins may only import {HOST_MODULE}.log")]
    ForbiddenImport {
        /// Import module.
        module: String,
        /// Import name.
        name: String,
    },
    /// A required export is missing.
    #[error("missing required export {0:?}")]
    MissingExport(&'static str),
    /// An export has the wrong kind or signature.
    #[error("export {name:?} has the wrong type: {reason}")]
    BadExport {
        /// Export name.
        name: &'static str,
        /// Details.
        reason: String,
    },
    /// Instantiation failed (e.g. initial memory above the cap, start trap).
    #[error("instantiation failed: {0}")]
    Instantiate(String),
    /// `ilios_abi_version()` returned an unsupported version.
    #[error("guest implements ABI version {found}, host implements {ABI_VERSION}")]
    AbiVersion {
        /// Reported version.
        found: i64,
    },
}

/// Errors from calls into a loaded plugin.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PluginError {
    /// Settings do not match the manifest's `config_schema` (not a plugin fault).
    #[error(transparent)]
    Settings(#[from] SchemaError),
    /// The plugin is not running (not initialised, failed or disabled).
    #[error("plugin is {}: {detail}", state.as_str())]
    NotRunning {
        /// Lifecycle state.
        state: LifecycleState,
        /// Detail (e.g. why it was disabled).
        detail: String,
    },
    /// The serialized input exceeds [`Limits::max_input_bytes`] (not a plugin fault).
    #[error("input is {size} bytes, limit is {limit}")]
    InputTooLarge {
        /// Input size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// `ilios_init` returned `{ok: false}`.
    #[error("plugin initialisation failed: {0}")]
    InitFailed(String),
    /// The call ran out of fuel.
    #[error("plugin exceeded its CPU budget ({0} fuel)")]
    OutOfFuel(u64),
    /// The guest trapped (including denied host calls).
    #[error("plugin trapped: {0}")]
    Trap(String),
    /// The guest violated the memory/pointer protocol.
    #[error("plugin ABI violation: {0}")]
    Abi(String),
    /// The output exceeds [`Limits::max_output_bytes`].
    #[error("plugin output is {size} bytes, limit is {limit}")]
    OutputTooLarge {
        /// Output size.
        size: usize,
        /// Limit.
        limit: usize,
    },
    /// The output failed strict validation.
    #[error("plugin returned invalid output: {0}")]
    InvalidOutput(String),
}

impl PluginError {
    /// True when the error is the plugin's fault (counts towards auto-disable).
    pub fn is_plugin_fault(&self) -> bool {
        !matches!(self, PluginError::Settings(_) | PluginError::NotRunning { .. } | PluginError::InputTooLarge { .. })
    }
}

/// Level of a guest log record (`ilios.log` `level` argument 0..=4; other values map to `Info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GuestLogLevel {
    /// 0
    Trace,
    /// 1
    Debug,
    /// 2
    Info,
    /// 3
    Warn,
    /// 4
    Error,
}

/// A log record written by the guest (sanitised: no control characters, length-capped).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct GuestLog {
    /// Level.
    pub level: GuestLogLevel,
    /// Message.
    pub message: String,
}

/// Store data: resource limiter and the log channel.
struct HostState {
    limits: StoreLimits,
    plugin_id: String,
    log_budget: u32,
    log_dropped: u32,
    max_log_bytes: usize,
    logs: VecDeque<GuestLog>,
}

impl HostState {
    fn push_log(&mut self, level: GuestLogLevel, message: String) {
        match level {
            GuestLogLevel::Trace => tracing::trace!(target: "ilios_plugin::guest", plugin = %self.plugin_id, "{message}"),
            GuestLogLevel::Debug => tracing::debug!(target: "ilios_plugin::guest", plugin = %self.plugin_id, "{message}"),
            GuestLogLevel::Info => tracing::info!(target: "ilios_plugin::guest", plugin = %self.plugin_id, "{message}"),
            GuestLogLevel::Warn => tracing::warn!(target: "ilios_plugin::guest", plugin = %self.plugin_id, "{message}"),
            GuestLogLevel::Error => tracing::error!(target: "ilios_plugin::guest", plugin = %self.plugin_id, "{message}"),
        }
        if self.logs.len() >= LOG_RING_CAPACITY {
            self.logs.pop_front();
        }
        self.logs.push_back(GuestLog { level, message });
    }
}

fn sanitize(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(s.len().min(max));
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > max {
            out.push('…');
            break;
        }
        out.push(c);
    }
    out
}

/// Host implementation of `ilios.log(level, ptr, len)`.
fn host_log(mut caller: Caller<'_, HostState>, level: i32, ptr: i32, len: i32) -> Result<(), wasmi::Error> {
    if ptr < 0 || len < 0 {
        return Err(wasmi::Error::new("ilios.log: negative pointer or length"));
    }
    let state = caller.data();
    if state.log_budget == 0 {
        caller.data_mut().log_dropped += 1;
        return Ok(());
    }
    let max = state.max_log_bytes;
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmi::Error::new("ilios.log: guest has no memory export"))?;
    let (ptr, len) = (ptr as usize, len as usize);
    let data = memory.data(&caller);
    let end = ptr.checked_add(len).filter(|e| *e <= data.len());
    let Some(end) = end else { return Err(wasmi::Error::new("ilios.log: message out of bounds")) };
    let take_end = end.min(ptr.saturating_add(max));
    let mut message = sanitize(&data[ptr..take_end], max);
    if len > max {
        message.push('…');
    }
    let level = match level {
        0 => GuestLogLevel::Trace,
        1 => GuestLogLevel::Debug,
        3 => GuestLogLevel::Warn,
        4 => GuestLogLevel::Error,
        _ => GuestLogLevel::Info,
    };
    let st = caller.data_mut();
    st.log_budget -= 1;
    st.push_log(level, message);
    Ok(())
}

/// Typed guest exports of one instance.
struct Exports {
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    dealloc: TypedFunc<(i32, i32), ()>,
    init: TypedFunc<(i32, i32), i64>,
    on_event: TypedFunc<(i32, i32), i64>,
    health: Option<TypedFunc<(), i64>>,
}

/// Entry point for loading plugins.
#[derive(Debug, Clone, Copy, Default)]
pub struct PluginHost;

impl PluginHost {
    /// Parse, verify and instantiate a `.ilpkg`. Refuses anything whose
    /// signature status is not [`SignatureStatus::Verified`].
    pub fn load(bytes: &[u8], trusted: &[TrustedSigner], limits: Limits) -> Result<LoadedPlugin, LoadError> {
        Self::load_with_policy(bytes, trusted, limits, SignaturePolicy::RequireVerified)
    }

    /// Like [`PluginHost::load`] with an explicit [`SignaturePolicy`].
    pub fn load_with_policy(
        bytes: &[u8],
        trusted: &[TrustedSigner],
        limits: Limits,
        policy: SignaturePolicy,
    ) -> Result<LoadedPlugin, LoadError> {
        let pkg_limits = PackageLimits { max_wasm_bytes: limits.max_wasm_bytes, ..PackageLimits::default() };
        let package = Package::parse_with_limits(bytes, &pkg_limits)?;
        Self::load_package(&package, trusted, limits, policy)
    }

    /// Verify and instantiate an already parsed package.
    pub fn load_package(
        package: &Package,
        trusted: &[TrustedSigner],
        limits: Limits,
        policy: SignaturePolicy,
    ) -> Result<LoadedPlugin, LoadError> {
        let status = package.verify(trusted);
        match (&status, policy) {
            (SignatureStatus::Verified { .. }, _) => {}
            (SignatureStatus::Unsigned | SignatureStatus::UntrustedSigner { .. }, SignaturePolicy::DangerAllowUnsigned) => {
                tracing::warn!(
                    plugin = %package.manifest().id(),
                    status = status.as_db_str(),
                    "DANGER: loading a plugin whose signature is NOT verified (SignaturePolicy::DangerAllowUnsigned); never do this in production"
                );
            }
            _ => return Err(LoadError::NotVerified { status }),
        }
        if package.wasm().len() as u64 > limits.max_wasm_bytes {
            return Err(LoadError::Package(PackageError::EntryTooLarge {
                name: package.manifest().plugin.entry.clone(),
                limit: limits.max_wasm_bytes,
            }));
        }

        let mut config = Config::default();
        config
            .consume_fuel(true)
            .wasm_multi_memory(false)
            .wasm_custom_page_sizes(false)
            .set_max_recursion_depth(limits.max_recursion_depth)
            .enforced_limits(EnforcedLimits::strict());
        let engine = Engine::new(&config);
        let module = Module::new(&engine, package.wasm()).map_err(|e| LoadError::InvalidWasm(e.to_string()))?;
        check_imports(&module)?;
        check_exports(&module)?;

        let mut plugin = LoadedPlugin {
            engine,
            module,
            manifest: package.manifest().clone(),
            signature: status,
            package_sha256: package.sha256().to_string(),
            limits,
            lifecycle: Lifecycle::new(limits.max_consecutive_failures),
            settings: None,
            store: None,
            exports: None,
            needs_reset: false,
            carried_logs: VecDeque::new(),
        };
        plugin.instantiate()?;
        plugin.lifecycle.enable().ok();
        Ok(plugin)
    }
}

fn check_imports(module: &Module) -> Result<(), LoadError> {
    for imp in module.imports() {
        let ok_sig = imp.ty().func().is_some_and(|f| f.params() == [ValType::I32, ValType::I32, ValType::I32] && f.results().is_empty());
        if imp.module() != HOST_MODULE || imp.name() != "log" || !ok_sig {
            return Err(LoadError::ForbiddenImport { module: imp.module().to_string(), name: imp.name().to_string() });
        }
    }
    Ok(())
}

fn check_exports(module: &Module) -> Result<(), LoadError> {
    use ValType::{I32, I64};
    let required: [(&'static str, &[ValType], &[ValType]); 5] = [
        ("ilios_abi_version", &[], &[I32]),
        ("ilios_alloc", &[I32], &[I32]),
        ("ilios_dealloc", &[I32, I32], &[]),
        ("ilios_init", &[I32, I32], &[I64]),
        ("ilios_on_event", &[I32, I32], &[I64]),
    ];
    match module.get_export("memory") {
        None => return Err(LoadError::MissingExport("memory")),
        Some(t) if t.memory().is_none() => {
            return Err(LoadError::BadExport { name: "memory", reason: "not a memory".into() });
        }
        Some(t) => {
            if t.memory().is_some_and(|m| m.is_64()) {
                return Err(LoadError::BadExport { name: "memory", reason: "64-bit memories are not supported".into() });
            }
        }
    }
    let check = |name: &'static str, params: &[ValType], results: &[ValType], required: bool| match module.get_export(name) {
        None if required => Err(LoadError::MissingExport(name)),
        None => Ok(()),
        Some(t) => match t.func() {
            Some(f) if f.params() == params && f.results() == results => Ok(()),
            Some(f) => Err(LoadError::BadExport {
                name,
                reason: format!("expected {params:?} -> {results:?}, found {:?} -> {:?}", f.params(), f.results()),
            }),
            None => Err(LoadError::BadExport { name, reason: "not a function".into() }),
        },
    };
    for (name, p, r) in required {
        check(name, p, r, true)?;
    }
    check("ilios_health", &[], &[I64], false)
}

/// Internal call failure, before mapping into [`PluginError`].
fn map_wasm_error(e: &wasmi::Error, fuel: u64) -> PluginError {
    match e.as_trap_code() {
        Some(TrapCode::OutOfFuel) => PluginError::OutOfFuel(fuel),
        Some(code) => PluginError::Trap(code.to_string()),
        None => PluginError::Trap(e.to_string()),
    }
}

/// A verified, instantiated plugin. Not thread-safe by design (`&mut self`
/// for calls); it is `Send`, so the server can own it on a worker thread or
/// behind a mutex. Calls are synchronous and CPU-bound — run them on a
/// blocking thread (`tokio::task::spawn_blocking`).
pub struct LoadedPlugin {
    engine: Engine,
    module: Module,
    manifest: PluginManifest,
    signature: SignatureStatus,
    package_sha256: String,
    limits: Limits,
    lifecycle: Lifecycle,
    settings: Option<Value>,
    store: Option<Store<HostState>>,
    exports: Option<Exports>,
    needs_reset: bool,
    carried_logs: VecDeque<GuestLog>,
}

impl std::fmt::Debug for LoadedPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedPlugin")
            .field("id", &self.manifest.module.id)
            .field("version", &self.manifest.module.version)
            .field("state", &self.lifecycle.state())
            .finish_non_exhaustive()
    }
}

impl LoadedPlugin {
    /// Create a fresh store + instance (discarding any previous one).
    /// Drop the live instance (keeping its log records) and mark it for re-creation.
    fn drop_instance(&mut self) {
        if let Some(old) = self.store.take() {
            let mut st = old.into_data();
            self.carried_logs.append(&mut st.logs);
            while self.carried_logs.len() > LOG_RING_CAPACITY {
                self.carried_logs.pop_front();
            }
        }
        self.exports = None;
        self.needs_reset = true;
    }

    fn instantiate(&mut self) -> Result<(), LoadError> {
        self.drop_instance();
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .table_elements(self.limits.max_table_elements)
            .instances(1)
            .tables(1)
            .memories(1)
            .trap_on_grow_failure(false)
            .build();
        let state = HostState {
            limits,
            plugin_id: self.manifest.module.id.clone(),
            log_budget: self.limits.max_log_messages_per_call,
            log_dropped: 0,
            max_log_bytes: self.limits.max_log_message_bytes,
            logs: VecDeque::new(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store.set_fuel(self.limits.fuel_per_call).map_err(|e| LoadError::Instantiate(e.to_string()))?;
        let mut linker = Linker::<HostState>::new(&self.engine);
        linker.func_wrap(HOST_MODULE, "log", host_log).map_err(|e| LoadError::Instantiate(e.to_string()))?;
        let instance: Instance =
            linker.instantiate_and_start(&mut store, &self.module).map_err(|e| LoadError::Instantiate(e.to_string()))?;
        let bad = |name: &'static str| move |e: wasmi::Error| LoadError::BadExport { name, reason: e.to_string() };
        let exports = Exports {
            memory: instance.get_memory(&store, "memory").ok_or(LoadError::MissingExport("memory"))?,
            alloc: instance.get_typed_func(&store, "ilios_alloc").map_err(bad("ilios_alloc"))?,
            dealloc: instance.get_typed_func(&store, "ilios_dealloc").map_err(bad("ilios_dealloc"))?,
            init: instance.get_typed_func(&store, "ilios_init").map_err(bad("ilios_init"))?,
            on_event: instance.get_typed_func(&store, "ilios_on_event").map_err(bad("ilios_on_event"))?,
            health: match instance.get_func(&store, "ilios_health") {
                Some(f) => Some(f.typed(&store).map_err(bad("ilios_health"))?),
                None => None,
            },
        };
        let version: TypedFunc<(), i32> = instance.get_typed_func(&store, "ilios_abi_version").map_err(bad("ilios_abi_version"))?;
        let found = version.call(&mut store, ()).map_err(|e| LoadError::Instantiate(e.to_string()))?;
        if i64::from(found) != i64::from(ABI_VERSION) {
            return Err(LoadError::AbiVersion { found: i64::from(found) });
        }
        self.store = Some(store);
        self.exports = Some(exports);
        self.needs_reset = false;
        Ok(())
    }

    /// Call a guest function taking `(ptr, len)` of `input` and returning a
    /// packed output; returns the copied output bytes.
    fn call_json(&mut self, which: Which, input: &[u8]) -> Result<Vec<u8>, PluginError> {
        let limits = self.limits;
        let (Some(store), Some(ex)) = (self.store.as_mut(), self.exports.as_ref()) else {
            return Err(PluginError::Abi("no live instance".into()));
        };
        let fuel = limits.fuel_per_call;
        store.set_fuel(fuel).map_err(|e| PluginError::Abi(e.to_string()))?;
        store.data_mut().log_budget = limits.max_log_messages_per_call;
        store.data_mut().log_dropped = 0;
        let result = (|| -> Result<Vec<u8>, PluginError> {
            let werr = |e: wasmi::Error| map_wasm_error(&e, fuel);
            let packed = match which {
                Which::Health => {
                    let Some(h) = ex.health.as_ref() else { return Err(PluginError::Abi("no ilios_health".into())) };
                    h.call(&mut *store, ()).map_err(werr)?
                }
                Which::Init | Which::OnEvent => {
                    let len = i32::try_from(input.len()).map_err(|_| PluginError::Abi("input too large".into()))?;
                    let ptr = ex.alloc.call(&mut *store, len).map_err(werr)?;
                    if ptr <= 0 && len > 0 {
                        return Err(PluginError::Abi(format!("ilios_alloc({len}) returned {ptr}")));
                    }
                    ex.memory
                        .write(&mut *store, ptr as u32 as usize, input)
                        .map_err(|_| PluginError::Abi(format!("ilios_alloc returned out-of-bounds block {ptr}+{len}")))?;
                    let f = if which == Which::Init { &ex.init } else { &ex.on_event };
                    let packed = f.call(&mut *store, (ptr, len)).map_err(werr)?;
                    ex.dealloc.call(&mut *store, (ptr, len)).map_err(werr)?;
                    packed
                }
            };
            let out_ptr = ((packed as u64) >> 32) as u32 as usize;
            let out_len = (packed as u64 & 0xFFFF_FFFF) as usize;
            if out_len > limits.max_output_bytes {
                return Err(PluginError::OutputTooLarge { size: out_len, limit: limits.max_output_bytes });
            }
            let mut buf = vec![0u8; out_len];
            ex.memory
                .read(&*store, out_ptr, &mut buf)
                .map_err(|_| PluginError::Abi(format!("output block {out_ptr}+{out_len} is out of bounds")))?;
            if out_len > 0 {
                ex.dealloc.call(&mut *store, (out_ptr as i32, out_len as i32)).map_err(werr)?;
            }
            Ok(buf)
        })();
        let st = store.data_mut();
        if st.log_dropped > 0 {
            let n = st.log_dropped;
            st.push_log(GuestLogLevel::Warn, format!("[host] {n} log message(s) dropped (rate limit)"));
        }
        if result.is_err() {
            // Discard the instance after any guest fault: its state may be inconsistent.
            self.needs_reset = true;
        }
        result
    }

    /// Re-create the instance and replay `ilios_init` with the last settings.
    fn reset(&mut self) -> Result<(), PluginError> {
        self.instantiate().map_err(|e| PluginError::Trap(format!("re-instantiation failed: {e}")))?;
        if let Some(settings) = self.settings.clone() {
            let input = serde_json::to_vec(&settings).map_err(|e| PluginError::Abi(e.to_string()))?;
            let out = self.call_json(Which::Init, &input)?;
            let r = abi::parse_init_result(&out).map_err(PluginError::InvalidOutput)?;
            if !r.ok {
                self.needs_reset = true;
                return Err(PluginError::InitFailed(r.error.unwrap_or_default()));
            }
        }
        Ok(())
    }

    /// Initialise (or re-initialise) the plugin with `settings`, which are
    /// first validated against the manifest's `config_schema`. Re-init always
    /// uses a fresh instance. On success the plugin is `Running`.
    pub fn init(&mut self, settings: &Value) -> Result<(), PluginError> {
        validate_settings(&self.manifest.module, settings)?;
        match self.lifecycle.state() {
            LifecycleState::Disabled | LifecycleState::Installed => {
                return Err(PluginError::NotRunning { state: self.lifecycle.state(), detail: self.lifecycle.detail().to_string() });
            }
            LifecycleState::Running | LifecycleState::Degraded => {
                self.lifecycle.stop().ok();
                self.needs_reset = true;
            }
            LifecycleState::Enabled | LifecycleState::Failed => {}
        }
        let input = serde_json::to_vec(settings).map_err(|e| PluginError::Abi(e.to_string()))?;
        if input.len() > self.limits.max_input_bytes {
            return Err(PluginError::InputTooLarge { size: input.len(), limit: self.limits.max_input_bytes });
        }
        let attempt = (|| {
            if self.needs_reset || self.store.is_none() {
                self.instantiate().map_err(|e| PluginError::Trap(format!("instantiation failed: {e}")))?;
            }
            let out = self.call_json(Which::Init, &input)?;
            let r = abi::parse_init_result(&out).map_err(PluginError::InvalidOutput)?;
            if r.ok { Ok(()) } else { Err(PluginError::InitFailed(r.error.unwrap_or_else(|| "no error message".into()))) }
        })();
        match attempt {
            Ok(()) => {
                self.settings = Some(settings.clone());
                self.lifecycle.start().ok();
                Ok(())
            }
            Err(e) => {
                self.needs_reset = true;
                self.lifecycle.fail(&e.to_string()).ok();
                Err(e)
            }
        }
    }

    fn ensure_running(&self) -> Result<(), PluginError> {
        if self.lifecycle.is_active() {
            Ok(())
        } else {
            Err(PluginError::NotRunning { state: self.lifecycle.state(), detail: self.lifecycle.detail().to_string() })
        }
    }

    fn record(&mut self, e: &PluginError) {
        if e.is_plugin_fault()
            && let Ok(crate::lifecycle::FailureOutcome::AutoDisabled) = self.lifecycle.record_failure(&e.to_string())
        {
            tracing::warn!(plugin = %self.manifest.module.id, error = %e, "plugin auto-disabled after repeated failures");
            // Free the instance's memory; a disabled plugin never runs again
            // until it is re-enabled and re-initialised.
            self.drop_instance();
        }
    }

    /// Run the plugin on one event. Plugin faults (trap, fuel, ABI violation,
    /// invalid output) are returned as errors, degrade health and count
    /// towards auto-disable.
    pub fn on_event(&mut self, event: &Event) -> Result<PluginOutput, PluginError> {
        self.ensure_running()?;
        let input = serde_json::to_vec(event).map_err(|e| PluginError::Abi(e.to_string()))?;
        if input.len() > self.limits.max_input_bytes {
            return Err(PluginError::InputTooLarge { size: input.len(), limit: self.limits.max_input_bytes });
        }
        let result = (|| {
            if self.needs_reset {
                self.reset()?;
                self.lifecycle.note_restart();
            }
            let out = self.call_json(Which::OnEvent, &input)?;
            abi::parse_output(&out, self.manifest.plugin.plugin_kind).map_err(PluginError::InvalidOutput)
        })();
        match result {
            Ok(o) => {
                self.lifecycle.record_success().ok();
                Ok(o)
            }
            Err(e) => {
                self.record(&e);
                Err(e)
            }
        }
    }

    /// Current health. When the plugin is running and exports `ilios_health`,
    /// the guest is asked and a guest-reported `degraded` state is reflected.
    pub fn health(&mut self) -> ModuleHealth {
        let mut h = self.lifecycle.health();
        let has_health = self.exports.as_ref().is_some_and(|e| e.health.is_some());
        if !self.lifecycle.is_active() || !has_health || self.needs_reset {
            return h;
        }
        let guest = self.call_json(Which::Health, &[]).and_then(|b| abi::parse_health(&b).map_err(PluginError::InvalidOutput));
        match guest {
            Ok(g) => {
                if g.state == GuestHealthState::Degraded && h.state == HealthState::Healthy {
                    h.state = HealthState::Degraded;
                    h.detail = g.detail.unwrap_or_else(|| "plugin reports degraded".into());
                }
            }
            Err(e) => {
                self.record(&e);
                h = self.lifecycle.health();
            }
        }
        h
    }

    /// Health without calling into the guest.
    pub fn health_snapshot(&self) -> ModuleHealth {
        self.lifecycle.health()
    }

    /// Disable the plugin (operator action) and free its instance.
    pub fn disable(&mut self, reason: &str) {
        self.lifecycle.disable(reason);
        self.drop_instance();
    }

    /// Re-enable after a (manual or automatic) disable; call [`LoadedPlugin::init`] next.
    pub fn enable(&mut self) {
        self.lifecycle.enable().ok();
    }

    /// The plugin manifest.
    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// Signature status the plugin was loaded with.
    pub fn signature(&self) -> &SignatureStatus {
        &self.signature
    }

    /// sha256 of the package the plugin was loaded from.
    pub fn package_sha256(&self) -> &str {
        &self.package_sha256
    }

    /// Lifecycle tracker (state, auto-disable flag, failure streak).
    pub fn lifecycle(&self) -> &Lifecycle {
        &self.lifecycle
    }

    /// Effective limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Current linear memory size in bytes (0 when no instance is live).
    pub fn memory_size(&self) -> usize {
        match (self.store.as_ref(), self.exports.as_ref()) {
            (Some(s), Some(e)) => e.memory.data_size(s),
            _ => 0,
        }
    }

    /// Drain the retained guest log records (oldest first).
    pub fn take_logs(&mut self) -> Vec<GuestLog> {
        let mut out: Vec<GuestLog> = self.carried_logs.drain(..).collect();
        if let Some(s) = self.store.as_mut() {
            out.extend(s.data_mut().logs.drain(..));
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    Init,
    OnEvent,
    Health,
}
