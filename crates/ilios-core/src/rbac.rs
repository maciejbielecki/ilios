//! Roles and permissions. The server enforces them on every API route; the
//! UI uses the same strings to hide what the current user cannot do.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full control, including users, settings, PKI and remediation approval.
    Admin,
    /// Runs the platform day to day: systems, agents, modules, rules,
    /// integrations and incident handling. No user or security-settings control.
    Operator,
    /// Investigates and manages incidents; read-only on configuration.
    Analyst,
    /// Read-only access to dashboards, events and incidents.
    Viewer,
}

impl Role {
    pub const ALL: [Role; 4] = [Role::Admin, Role::Operator, Role::Analyst, Role::Viewer];

    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Analyst => "analyst",
            Role::Viewer => "viewer",
        }
    }

    pub fn permissions(self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Role::Admin => &Permission::ALL,
            Role::Operator => &[
                DashboardRead,
                SystemsRead,
                SystemsWrite,
                AgentsRead,
                AgentsWrite,
                AgentsEnroll,
                EventsRead,
                IncidentsRead,
                IncidentsWrite,
                RulesRead,
                RulesWrite,
                AiRead,
                AiWrite,
                AiAnalyze,
                IntegrationsRead,
                IntegrationsWrite,
                ModulesRead,
                ModulesWrite,
                ReportsRead,
                ReportsWrite,
                RemediationRead,
                RemediationPropose,
            ],
            Role::Analyst => &[
                DashboardRead,
                SystemsRead,
                AgentsRead,
                EventsRead,
                IncidentsRead,
                IncidentsWrite,
                RulesRead,
                AiRead,
                AiAnalyze,
                IntegrationsRead,
                ModulesRead,
                ReportsRead,
                ReportsWrite,
                RemediationRead,
                RemediationPropose,
            ],
            Role::Viewer => &[
                DashboardRead,
                SystemsRead,
                AgentsRead,
                EventsRead,
                IncidentsRead,
                RulesRead,
                AiRead,
                IntegrationsRead,
                ModulesRead,
                ReportsRead,
                RemediationRead,
            ],
        }
    }

    pub fn has(self, p: Permission) -> bool {
        self.permissions().contains(&p)
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Role::ALL.iter().copied().find(|r| r.as_str() == s).ok_or_else(|| format!("unknown role {s:?}"))
    }
}

macro_rules! permissions {
    ($( $variant:ident => $s:literal ),+ $(,)?) => {
        /// A single permission. Serialized as `resource:action`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum Permission {
            $( #[serde(rename = $s)] $variant ),+
        }

        impl Permission {
            pub const ALL: [Permission; permissions!(@count $($variant)+)] = [ $( Permission::$variant ),+ ];

            pub const fn as_str(self) -> &'static str {
                match self { $( Permission::$variant => $s ),+ }
            }
        }

        impl FromStr for Permission {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s { $( $s => Ok(Permission::$variant), )+ _ => Err(format!("unknown permission {s:?}")) }
            }
        }
    };
    (@count $($x:ident)+) => { 0usize $( + permissions!(@one $x) )+ };
    (@one $x:ident) => { 1usize };
}

permissions! {
    DashboardRead => "dashboard:read",
    SystemsRead => "systems:read",
    SystemsWrite => "systems:write",
    AgentsRead => "agents:read",
    AgentsWrite => "agents:write",
    AgentsEnroll => "agents:enroll",
    // Admin only: publish/delete signed agent builds (what agents download
    // and install). Not in any other role.
    UpdatesManage => "updates:manage",
    EventsRead => "events:read",
    IncidentsRead => "incidents:read",
    IncidentsWrite => "incidents:write",
    RulesRead => "rules:read",
    RulesWrite => "rules:write",
    AiRead => "ai:read",
    AiWrite => "ai:write",
    AiAnalyze => "ai:analyze",
    // Admin only: decisions about what data may leave the server for an LLM
    // (local-only mode, data policies, trusted provider endpoints).
    AiEgress => "ai:egress",
    IntegrationsRead => "integrations:read",
    IntegrationsWrite => "integrations:write",
    ModulesRead => "modules:read",
    ModulesWrite => "modules:write",
    ReportsRead => "reports:read",
    ReportsWrite => "reports:write",
    RemediationRead => "remediation:read",
    RemediationPropose => "remediation:propose",
    RemediationApprove => "remediation:approve",
    AuditRead => "audit:read",
    UsersManage => "users:manage",
    SettingsRead => "settings:read",
    SettingsWrite => "settings:write",
    PkiManage => "pki:manage",
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_matrix() {
        assert!(Role::Admin.has(Permission::UsersManage));
        assert!(Role::Admin.has(Permission::RemediationApprove));
        assert!(!Role::Operator.has(Permission::UsersManage));
        assert!(!Role::Operator.has(Permission::RemediationApprove));
        assert!(Role::Analyst.has(Permission::IncidentsWrite));
        assert!(!Role::Analyst.has(Permission::RulesWrite));
        assert!(!Role::Viewer.has(Permission::IncidentsWrite));
        assert!(!Role::Viewer.has(Permission::AuditRead));
        // admin-only permissions (threat model: admin is the trust anchor)
        for p in [Permission::UpdatesManage, Permission::AiEgress, Permission::RemediationApprove, Permission::SettingsWrite] {
            assert!(Role::Admin.has(p), "{p}");
            for r in [Role::Operator, Role::Analyst, Role::Viewer] {
                assert!(!r.has(p), "{r} must not hold {p}");
            }
        }
        assert_eq!(Permission::UpdatesManage.as_str(), "updates:manage");
        assert_eq!(Permission::AiEgress.as_str(), "ai:egress");
        // every role's permissions are a subset of admin's
        for r in Role::ALL {
            for p in r.permissions() {
                assert!(Role::Admin.has(*p));
            }
        }
    }

    #[test]
    fn permission_strings_roundtrip() {
        for p in Permission::ALL {
            assert_eq!(p.as_str().parse::<Permission>().unwrap(), p);
            assert_eq!(serde_json::to_string(&p).unwrap(), format!("\"{}\"", p.as_str()));
        }
    }
}
