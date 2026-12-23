//! Shared application state handed to every handler, gRPC service and
//! background task.
//!
//! Other work packages register their own service handles in [`AppState::ext`]
//! (a type map) instead of adding fields here:
//!
//! ```ignore
//! state.ext.insert::<MyService>(Arc::new(svc));
//! let svc: Option<Arc<MyService>> = state.ext.get::<MyService>();
//! ```

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::sync::mpsc;

use crate::agents::registry::AgentRegistry;
use crate::auth::ratelimit::RateLimiter;
use crate::bus::Bus;
use crate::config::Config;
use crate::crypto::SecretBox;
use crate::ingest::IngestedBatch;
use crate::pki::Pki;
use crate::realtime::Tickets;
use crate::settings::Settings;
use crate::supervisor::Supervisor;

/// Type map for service handles registered by other work packages.
#[derive(Default)]
pub struct Extensions {
    map: RwLock<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl std::fmt::Debug for Extensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.map.read().map(|m| m.len()).unwrap_or(0);
        write!(f, "Extensions({n} entries)")
    }
}

impl Extensions {
    /// Register `value` under its type; returns the previous value, if any.
    pub fn insert<T: Send + Sync + 'static>(&self, value: Arc<T>) -> Option<Arc<T>> {
        let mut m = self.map.write().ok()?;
        m.insert(TypeId::of::<T>(), value).and_then(|old| old.downcast::<T>().ok())
    }

    /// Look up the value registered for `T`.
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let m = self.map.read().ok()?;
        m.get(&TypeId::of::<T>()).cloned().and_then(|v| v.downcast::<T>().ok())
    }

    /// The value registered for `T`, registered now if there is none.
    pub fn get_or_insert_with<T: Send + Sync + 'static>(&self, make: impl FnOnce() -> T) -> Arc<T> {
        if let Some(v) = self.get::<T>() {
            return v;
        }
        let mut m = self.map.write().unwrap_or_else(|p| p.into_inner());
        let v = m.entry(TypeId::of::<T>()).or_insert_with(|| Arc::new(make())).clone();
        // cannot fail: the key is the type of the value
        v.downcast::<T>().unwrap_or_else(|_| unreachable!("extension registered under another type"))
    }

    /// Remove the value registered for `T`.
    pub fn remove<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let mut m = self.map.write().ok()?;
        m.remove(&TypeId::of::<T>()).and_then(|v| v.downcast::<T>().ok())
    }
}

/// Everything shared. Access through [`AppState`] (derefs to this).
pub struct Inner {
    pub config: Arc<Config>,
    /// Connections of the API and the UI. Statements end before the HTTP
    /// request that needs them does (`db::Pools`).
    pub db: PgPool,
    /// Connections reserved for ingestion, detection, notifications and
    /// maintenance: a slow page must not keep events or alerts waiting.
    pub db_work: PgPool,
    /// Background tasks that run as long as the server does.
    pub tasks: Supervisor,
    /// Encrypts/decrypts every `*_enc` column.
    pub secrets: SecretBox,
    pub bus: Bus,
    pub settings: Settings,
    pub pki: Pki,
    pub rate: RateLimiter,
    pub agents: AgentRegistry,
    pub tickets: Tickets,
    /// Ingested batches for the detection pipeline (bounded).
    pub ingest_tx: mpsc::Sender<Arc<IngestedBatch>>,
    /// Service handles registered by other work packages.
    pub ext: Extensions,
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// True when the HTTP listener uses TLS (cookies get `Secure`, HSTS is sent).
    pub http_tls: bool,
    pub started_at: DateTime<Utc>,
}

/// Cheaply clonable handle to [`Inner`].
#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppState")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Svc(u32);

    #[test]
    fn type_map() {
        let e = Extensions::default();
        assert!(e.get::<Svc>().is_none());
        assert!(e.insert(Arc::new(Svc(1))).is_none());
        assert_eq!(e.get::<Svc>().unwrap().0, 1);
        assert_eq!(e.insert(Arc::new(Svc(2))).unwrap().0, 1);
        assert_eq!(e.remove::<Svc>().unwrap().0, 2);
        assert!(e.get::<Svc>().is_none());
    }
}
