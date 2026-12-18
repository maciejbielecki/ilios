//! ILIOS plugin guest SDK — ABI v1 glue for Rust plugins.
//!
//! Copy this file into your plugin crate as `src/sdk.rs` (declare it with
//! `pub mod sdk;` at the crate root), implement [`Plugin`] for your type and
//! call [`export_plugin!`](crate::export_plugin) once. Build with
//! `cargo build --release --target wasm32-unknown-unknown`.
//!
//! The macro exports exactly the functions the host expects:
//! `ilios_abi_version`, `ilios_alloc`, `ilios_dealloc`, `ilios_init`,
//! `ilios_on_event` and `ilios_health`. The only import is `ilios.log`.
//!
//! Memory protocol: the host allocates the input with `ilios_alloc`, calls
//! the entry point, then frees the input with `ilios_dealloc`. Outputs are
//! returned as `(ptr << 32) | len` of a block allocated with the same
//! allocator; the host copies it and frees it with `ilios_dealloc`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// ABI version implemented by this SDK.
pub const ABI_VERSION: i32 = 1;

/// Detection severity (serialized lowercase).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// One detection. The host validates every field strictly (see the plugin
/// development guide for limits).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Detection {
    /// Plugin-local rule id, `[A-Za-z0-9._:-]{1,128}`.
    pub rule_id: String,
    /// Short title (≤ 256 characters).
    pub title: String,
    /// Severity.
    pub severity: Severity,
    /// 0.0 ..= 1.0.
    pub confidence: f64,
    /// Explanation (≤ 4096 bytes).
    pub summary: String,
    /// Correlation key for incident grouping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_key: Option<String>,
    /// Supporting facts, a JSON object (≤ 16 KiB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
}

/// Enrichment of the input event (enrichment plugins only).
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Enrichment {
    /// Tags to add.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Fields to merge into `event.fields`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
}

impl Enrichment {
    /// True when nothing is added.
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.fields.is_empty()
    }
}

/// Result of processing one event.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Output {
    /// Detections (detection plugins only).
    pub detections: Vec<Detection>,
    /// Enrichment (enrichment plugins only).
    #[serde(skip_serializing_if = "Enrichment::is_empty")]
    pub enrich: Enrichment,
}

/// Guest-reported health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// Working normally.
    Healthy,
    /// Reduced functionality, with an explanation.
    Degraded(String),
}

/// Implement this for your plugin type.
pub trait Plugin: Sized + Send + 'static {
    /// Build the plugin from its settings (already validated by the host
    /// against the manifest's `config_schema`). Return `Err` with a message
    /// to fail initialisation.
    fn init(settings: Value) -> Result<Self, String>;

    /// Process one event (the JSON form of `ilios_core::Event`).
    fn on_event(&mut self, event: &Value) -> Output;

    /// Report health; called periodically by the host.
    fn health(&self) -> Health {
        Health::Healthy
    }
}

/// Resolve a dotted path (`process.exe`, `fields.EventID`) in an event.
pub fn lookup<'a>(event: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = event;
    for part in path.split('.') {
        cur = cur.as_object()?.get(part)?;
    }
    if cur.is_null() { None } else { Some(cur) }
}

/// String at a dotted path.
pub fn lookup_str<'a>(event: &'a Value, path: &str) -> Option<&'a str> {
    lookup(event, path)?.as_str()
}

/// Logging through the host (`ilios.log`). The host rate-limits (default 16
/// messages per call) and truncates (default 1 KiB) messages.
pub mod log {
    #[cfg(target_arch = "wasm32")]
    #[link(wasm_import_module = "ilios")]
    unsafe extern "C" {
        #[link_name = "log"]
        fn ilios_log(level: i32, ptr: i32, len: i32);
    }

    fn write(level: i32, msg: &str) {
        #[cfg(target_arch = "wasm32")]
        // SAFETY: FFI call into the host; `msg` is a valid, live UTF-8 buffer of
        // `msg.len()` bytes in this module's linear memory for the duration of the call.
        unsafe {
            ilios_log(level, msg.as_ptr() as i32, msg.len() as i32)
        }
        #[cfg(not(target_arch = "wasm32"))]
        eprintln!("[plugin log level {level}] {msg}");
    }

    /// Trace-level message.
    pub fn trace(msg: &str) {
        write(0, msg)
    }
    /// Debug-level message.
    pub fn debug(msg: &str) {
        write(1, msg)
    }
    /// Info-level message.
    pub fn info(msg: &str) {
        write(2, msg)
    }
    /// Warning.
    pub fn warn(msg: &str) {
        write(3, msg)
    }
    /// Error.
    pub fn error(msg: &str) {
        write(4, msg)
    }
}

/// Low-level ABI helpers used by [`export_plugin!`](crate::export_plugin).
#[doc(hidden)]
#[cfg(target_arch = "wasm32")]
pub mod abi {
    use std::alloc::{Layout, alloc as raw_alloc, dealloc as raw_dealloc};
    use std::sync::Mutex;

    use serde::Serialize;
    use serde_json::{Value, json};

    use super::{Health, Plugin};

    /// Allocate `len` bytes (alignment 1); 0 on failure.
    pub fn alloc(len: i32) -> i32 {
        let Ok(len) = usize::try_from(len) else { return 0 };
        if len == 0 {
            return 0;
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else { return 0 };
        // SAFETY: `layout` has a non-zero size.
        let p = unsafe { raw_alloc(layout) };
        p as usize as i32
    }

    /// Free a block from [`alloc`] (or an output block).
    pub fn dealloc(ptr: i32, len: i32) {
        let (Ok(len), false) = (usize::try_from(len), ptr == 0) else { return };
        if len == 0 {
            return;
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else { return };
        // SAFETY: the host only frees blocks this module allocated with the same
        // size and alignment (input blocks from `alloc`, output blocks from `output`).
        unsafe { raw_dealloc(ptr as u32 as usize as *mut u8, layout) }
    }

    fn input<'a>(ptr: i32, len: i32) -> &'a [u8] {
        let len = usize::try_from(len).unwrap_or(0);
        if ptr == 0 || len == 0 {
            return &[];
        }
        // SAFETY: the host wrote exactly `len` bytes at `ptr`, a block obtained
        // from `alloc(len)`, and keeps it alive until this call returns.
        unsafe { std::slice::from_raw_parts(ptr as u32 as usize as *const u8, len) }
    }

    fn output(v: &impl Serialize) -> i64 {
        let bytes = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
        let len = bytes.len();
        let p = alloc(len as i32);
        if p == 0 {
            return 0;
        }
        // SAFETY: `p` points to a fresh block of `len` bytes that does not overlap `bytes`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as u32 as usize as *mut u8, len) };
        ((p as u32 as i64) << 32) | (len as u32 as i64)
    }

    fn lock<T>(m: &Mutex<Option<T>>) -> std::sync::MutexGuard<'_, Option<T>> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `ilios_init` implementation.
    pub fn init<P: Plugin>(state: &Mutex<Option<P>>, ptr: i32, len: i32) -> i64 {
        let settings: Value = match serde_json::from_slice(input(ptr, len)) {
            Ok(v) => v,
            Err(e) => return output(&json!({"ok": false, "error": format!("settings are not JSON: {e}")})),
        };
        match P::init(settings) {
            Ok(p) => {
                *lock(state) = Some(p);
                output(&json!({"ok": true}))
            }
            Err(e) => output(&json!({"ok": false, "error": e})),
        }
    }

    /// `ilios_on_event` implementation. Traps if called before a successful init.
    pub fn on_event<P: Plugin>(state: &Mutex<Option<P>>, ptr: i32, len: i32) -> i64 {
        let event: Value = match serde_json::from_slice(input(ptr, len)) {
            Ok(v) => v,
            Err(_) => core::arch::wasm32::unreachable(),
        };
        let mut guard = lock(state);
        let Some(p) = guard.as_mut() else { core::arch::wasm32::unreachable() };
        output(&p.on_event(&event))
    }

    /// `ilios_health` implementation.
    pub fn health<P: Plugin>(state: &Mutex<Option<P>>) -> i64 {
        let guard = lock(state);
        match guard.as_ref().map(|p| p.health()) {
            Some(Health::Healthy) => output(&json!({"state": "healthy"})),
            Some(Health::Degraded(d)) => output(&json!({"state": "degraded", "detail": d})),
            None => output(&json!({"state": "degraded", "detail": "not initialised"})),
        }
    }
}

/// Export the ABI v1 entry points for a [`Plugin`] type. Use once per crate.
#[macro_export]
macro_rules! export_plugin {
    ($ty:ty) => {
        #[cfg(target_arch = "wasm32")]
        mod __ilios_exports {
            use super::*;
            static STATE: ::std::sync::Mutex<Option<$ty>> = ::std::sync::Mutex::new(None);

            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_abi_version() -> i32 {
                $crate::sdk::ABI_VERSION
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_alloc(len: i32) -> i32 {
                $crate::sdk::abi::alloc(len)
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_dealloc(ptr: i32, len: i32) {
                $crate::sdk::abi::dealloc(ptr, len)
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_init(ptr: i32, len: i32) -> i64 {
                $crate::sdk::abi::init::<$ty>(&STATE, ptr, len)
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_on_event(ptr: i32, len: i32) -> i64 {
                $crate::sdk::abi::on_event::<$ty>(&STATE, ptr, len)
            }
            #[unsafe(no_mangle)]
            pub extern "C" fn ilios_health() -> i64 {
                $crate::sdk::abi::health::<$ty>(&STATE)
            }
        }
    };
}
