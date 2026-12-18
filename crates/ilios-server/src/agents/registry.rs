//! In-memory agent state: verified-identity cache (keyed by certificate
//! serial, short TTL, invalidated on revoke/disable), last known heartbeat
//! intervals, online set and "Hello seen since start".

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ilios_core::OsFamily;
use uuid::Uuid;

/// Cached result of a successful identity check.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub agent_id: Uuid,
    pub system_id: Uuid,
    pub os: OsFamily,
    pub hostname: String,
    pub name: String,
    pub serial: String,
    pub cert_not_before: DateTime<Utc>,
    pub cert_not_after: DateTime<Utc>,
}

/// TTL of a cached identity.
pub const IDENTITY_TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct AgentRegistry {
    identities: Mutex<HashMap<String, (AgentIdentity, Instant)>>,
    heartbeat_secs: Mutex<HashMap<Uuid, u32>>,
    online: Mutex<Option<HashSet<Uuid>>>,
    hello_seen: Mutex<HashSet<Uuid>>,
}

impl std::fmt::Debug for AgentRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AgentRegistry")
    }
}

impl AgentRegistry {
    pub fn cached_identity(&self, serial: &str) -> Option<AgentIdentity> {
        let m = self.identities.lock().ok()?;
        m.get(serial).filter(|(_, t)| t.elapsed() < IDENTITY_TTL).map(|(i, _)| i.clone())
    }

    pub fn cache_identity(&self, id: AgentIdentity) {
        if let Ok(mut m) = self.identities.lock() {
            if m.len() > 50_000 {
                m.retain(|_, (_, t)| t.elapsed() < IDENTITY_TTL);
            }
            m.insert(id.serial.clone(), (id, Instant::now()));
        }
    }

    /// Drop every cached identity of `agent_id` (revoke, disable, move, delete).
    pub fn invalidate_agent(&self, agent_id: Uuid) {
        if let Ok(mut m) = self.identities.lock() {
            m.retain(|_, (i, _)| i.agent_id != agent_id);
        }
        if let Ok(mut s) = self.hello_seen.lock() {
            s.remove(&agent_id);
        }
    }

    pub fn set_heartbeat_interval(&self, agent_id: Uuid, secs: u32) {
        if let Ok(mut m) = self.heartbeat_secs.lock() {
            m.insert(agent_id, secs);
        }
    }

    pub fn heartbeat_interval(&self, agent_id: Uuid) -> Option<u32> {
        self.heartbeat_secs.lock().ok()?.get(&agent_id).copied()
    }

    pub fn mark_hello(&self, agent_id: Uuid) {
        if let Ok(mut s) = self.hello_seen.lock() {
            s.insert(agent_id);
        }
    }

    pub fn hello_seen(&self, agent_id: Uuid) -> bool {
        self.hello_seen.lock().map(|s| s.contains(&agent_id)).unwrap_or(false)
    }

    /// Replace the online set; returns `(came_online, went_offline)`. The
    /// first call only initializes the set (no transitions are reported).
    pub fn update_online(&self, now_online: HashSet<Uuid>) -> (Vec<Uuid>, Vec<Uuid>) {
        let Ok(mut g) = self.online.lock() else { return (vec![], vec![]) };
        let res = match g.as_ref() {
            None => (vec![], vec![]),
            Some(prev) => (now_online.difference(prev).copied().collect(), prev.difference(&now_online).copied().collect()),
        };
        *g = Some(now_online);
        res
    }

    /// Record a heartbeat; returns true when the agent was offline before.
    pub fn mark_online(&self, agent_id: Uuid) -> bool {
        let Ok(mut g) = self.online.lock() else { return false };
        match g.as_mut() {
            Some(s) => s.insert(agent_id),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn online_transitions() {
        let r = AgentRegistry::default();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert_eq!(r.update_online([a].into()), (vec![], vec![]));
        let (on, off) = r.update_online([b].into());
        assert_eq!((on, off), (vec![b], vec![a]));
        assert!(r.mark_online(a));
        assert!(!r.mark_online(a));
    }

    #[test]
    fn identity_cache_invalidation() {
        let r = AgentRegistry::default();
        let id = AgentIdentity {
            agent_id: Uuid::new_v4(),
            system_id: Uuid::new_v4(),
            os: OsFamily::Linux,
            hostname: "h".into(),
            name: "h".into(),
            serial: "01ab".into(),
            cert_not_before: Utc::now(),
            cert_not_after: Utc::now(),
        };
        r.cache_identity(id.clone());
        assert!(r.cached_identity("01ab").is_some());
        r.invalidate_agent(id.agent_id);
        assert!(r.cached_identity("01ab").is_none());
    }
}
