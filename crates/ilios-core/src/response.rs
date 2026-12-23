//! Host actions: the signed order of the server and what an agent reports
//! about it (docs/security/SECURITY.md, section 13).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Format version of [`ResponseOrder`].
pub const ORDER_VERSION: u32 = 1;
/// How long an order of the server is valid.
pub const ORDER_VALID_MINUTES: i64 = 15;
/// No agent accepts an order that is valid for longer.
pub const ORDER_MAX_VALID_MINUTES: i64 = 60;
/// Largest order document.
pub const MAX_ORDER_BYTES: usize = 16 * 1024;
pub const DEFAULT_ISOLATION_HOURS: u8 = 4;
pub const MAX_ISOLATION_HOURS: u8 = 72;

/// The kinds of host actions; there are no others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    IsolateHost,
    ReleaseHost,
    StopProcess,
}

impl ResponseKind {
    pub const ALL: [ResponseKind; 3] = [ResponseKind::IsolateHost, ResponseKind::ReleaseHost, ResponseKind::StopProcess];

    pub fn as_str(self) -> &'static str {
        match self {
            ResponseKind::IsolateHost => "isolate_host",
            ResponseKind::ReleaseHost => "release_host",
            ResponseKind::StopProcess => "stop_process",
        }
    }
}

impl std::fmt::Display for ResponseKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an agent is to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResponseAction {
    IsolateHost {
        hours: u8,
    },
    ReleaseHost {},
    /// All three as recorded in an event of the computer.
    StopProcess {
        pid: u32,
        start_time: DateTime<Utc>,
        exe: String,
    },
}

impl ResponseAction {
    pub fn kind(&self) -> ResponseKind {
        match self {
            ResponseAction::IsolateHost { .. } => ResponseKind::IsolateHost,
            ResponseAction::ReleaseHost {} => ResponseKind::ReleaseHost,
            ResponseAction::StopProcess { .. } => ResponseKind::StopProcess,
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            ResponseAction::IsolateHost { hours } if !(1..=MAX_ISOLATION_HOURS).contains(hours) => Err("hours must be from 1 to 72"),
            ResponseAction::StopProcess { exe, .. } if exe.is_empty() || exe.len() > 4096 || exe.contains('\0') => {
                Err("exe is not the path of an executable")
            }
            _ => Ok(()),
        }
    }
}

/// The document that the server signs. The signature covers its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseOrder {
    pub v: u32,
    pub id: Uuid,
    pub agent_id: Uuid,
    pub action: ResponseAction,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ResponseOrder {
    pub fn new(id: Uuid, agent_id: Uuid, action: ResponseAction, now: DateTime<Utc>) -> ResponseOrder {
        ResponseOrder { v: ORDER_VERSION, id, agent_id, action, issued_at: now, expires_at: now + Duration::minutes(ORDER_VALID_MINUTES) }
    }

    /// Read a document whose signature has been verified.
    pub fn parse(document: &[u8]) -> Result<ResponseOrder, String> {
        if document.len() > MAX_ORDER_BYTES {
            return Err("the order is too large".into());
        }
        let o: ResponseOrder = serde_json::from_slice(document).map_err(|e| format!("the order is not valid: {e}"))?;
        if o.v != ORDER_VERSION {
            return Err(format!("orders of version {} are not supported", o.v));
        }
        o.action.validate()?;
        Ok(o)
    }

    /// Whether the order may be carried out at `now`.
    pub fn check_time(&self, now: DateTime<Utc>) -> Result<(), String> {
        let valid = self.expires_at - self.issued_at;
        if valid <= Duration::zero() || valid > Duration::minutes(ORDER_MAX_VALID_MINUTES) {
            return Err("the time window of the order is not acceptable".into());
        }
        if self.issued_at > now + Duration::minutes(5) {
            return Err(format!("the order was issued in the future ({}); check the clock of this computer", self.issued_at));
        }
        if now >= self.expires_at {
            return Err(format!("the order expired at {}; if that is wrong, check the clock of this computer", self.expires_at));
        }
        Ok(())
    }
}

/// What the configuration on a computer allows (`AgentHello.response`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseSettings {
    pub enabled: bool,
    /// Allowed kinds, as text: a newer agent may know more of them.
    #[serde(default)]
    pub actions: Vec<String>,
    /// Allowed, but not possible on this computer now: kind → reason.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub unavailable: std::collections::BTreeMap<String, String>,
}

/// How far an order is on the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderState {
    /// Being carried out, for example waiting whether the server is reachable.
    Running,
    Executed,
    /// Nothing was done.
    Refused,
    /// Tried without success, and undone.
    Failed,
    /// Of a newer agent.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderReport {
    pub id: Uuid,
    pub state: OrderState,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub at: DateTime<Utc>,
}

/// An isolation in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationState {
    pub order_id: Uuid,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    /// The server has answered since; until then it is lifted after 2 minutes.
    #[serde(default)]
    pub confirmed: bool,
}

/// `AgentHealth.response`: present on computers that allow host actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationState>,
    /// The latest orders, newest last.
    #[serde(default)]
    pub orders: Vec<OrderReport>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(action: ResponseAction) -> ResponseOrder {
        ResponseOrder::new(Uuid::now_v7(), Uuid::now_v7(), action, Utc::now())
    }

    #[test]
    fn documents_are_read_strictly() {
        for a in [
            ResponseAction::IsolateHost { hours: 4 },
            ResponseAction::ReleaseHost {},
            ResponseAction::StopProcess { pid: 7, start_time: Utc::now(), exe: "/tmp/x".into() },
        ] {
            let o = order(a);
            let json = serde_json::to_value(&o).unwrap();
            assert_eq!(json["action"]["type"], o.action.kind().as_str());
            assert_eq!(ResponseOrder::parse(json.to_string().as_bytes()).unwrap(), o);
            for (at, field) in [("", "script"), ("action", "command")] {
                let mut j = json.clone();
                let t = if at.is_empty() { &mut j } else { &mut j[at] };
                t[field] = "x".into();
                assert!(ResponseOrder::parse(j.to_string().as_bytes()).is_err(), "{field} in {j}");
            }
        }
        let parse = |o: &ResponseOrder| ResponseOrder::parse(&serde_json::to_vec(o).unwrap());
        for hours in [0, 73, 255] {
            assert!(parse(&order(ResponseAction::IsolateHost { hours })).is_err());
        }
        assert!(parse(&order(ResponseAction::StopProcess { pid: 7, start_time: Utc::now(), exe: String::new() })).is_err());
        assert!(parse(&ResponseOrder { v: 2, ..order(ResponseAction::ReleaseHost {}) }).is_err());
        let mut j = serde_json::to_value(order(ResponseAction::ReleaseHost {})).unwrap();
        j["action"] = serde_json::json!({ "type": "run_script" });
        assert!(ResponseOrder::parse(j.to_string().as_bytes()).is_err());
        assert!(ResponseOrder::parse(&vec![b' '; MAX_ORDER_BYTES + 1]).is_err());
    }

    #[test]
    fn an_order_is_valid_for_minutes() {
        let o = order(ResponseAction::ReleaseHost {});
        let at = |m: i64| o.check_time(o.issued_at + Duration::minutes(m));
        assert!(at(0).is_ok() && at(14).is_ok() && at(-4).is_ok(), "clocks differ a little");
        assert!(at(15).is_err() && at(-6).is_err());
        let long = ResponseOrder { expires_at: o.issued_at + Duration::hours(24), ..o.clone() };
        assert!(long.check_time(o.issued_at).is_err());
        let none = ResponseOrder { expires_at: o.issued_at, ..o.clone() };
        assert!(none.check_time(o.issued_at - Duration::minutes(1)).is_err());
    }
}
