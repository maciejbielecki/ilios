//! Module dependency resolution.
//!
//! [`resolve_enable_order`] takes every installed module manifest and the ids
//! that should be enabled, pulls in required dependencies transitively,
//! checks semver requirements and returns a topological start order
//! (dependencies first). Optional dependencies never pull a module in; when
//! the optional dependency is part of the enabled set and its version
//! matches, it is ordered before its dependent, otherwise a note explains
//! why the extra behaviour is unavailable.
//!
//! Version requirements use Cargo semantics (`semver::VersionReq`): `1.2`
//! means `^1.2`, `>=0.1, <2` is a range, empty or `*` means any version.

use std::collections::{BTreeMap, BTreeSet};

use ilios_core::ModuleManifest;
use semver::{Version, VersionReq};

/// Parse a dependency version requirement; empty means "any version".
pub fn parse_requirement(req: &str) -> Result<VersionReq, semver::Error> {
    let t = req.trim();
    if t.is_empty() { Ok(VersionReq::STAR) } else { VersionReq::parse(t) }
}

/// Dependency resolution failure. All variants name the modules involved so
/// the error can be shown to an operator verbatim.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DependencyError {
    /// A requested module is not installed.
    #[error("module {0:?} is not installed")]
    UnknownModule(String),
    /// Two manifests share an id.
    #[error("module id {0:?} is installed twice")]
    Duplicate(String),
    /// A manifest version is not semver.
    #[error("module {module}: version {version:?} is not valid semver")]
    InvalidVersion {
        /// Module id.
        module: String,
        /// Offending version string.
        version: String,
    },
    /// A dependency requirement is not a valid semver requirement.
    #[error("module {module}: dependency {dependency} has invalid requirement {requirement:?}")]
    InvalidRequirement {
        /// Dependent module.
        module: String,
        /// Dependency id.
        dependency: String,
        /// Offending requirement.
        requirement: String,
    },
    /// A required dependency is not installed.
    #[error("module {module} requires {dependency} ({requirement}), which is not installed")]
    Missing {
        /// Dependent module.
        module: String,
        /// Missing dependency.
        dependency: String,
        /// Requirement as written (`*` when empty).
        requirement: String,
    },
    /// A required dependency is installed in an incompatible version.
    #[error("module {module} requires {dependency} {requirement}, but version {found} is installed")]
    VersionMismatch {
        /// Dependent module.
        module: String,
        /// Dependency id.
        dependency: String,
        /// Requirement as written.
        requirement: String,
        /// Installed version.
        found: String,
    },
    /// The dependency graph contains a cycle (`a -> b -> a`).
    #[error("dependency cycle: {}", .0.join(" -> "))]
    Cycle(Vec<String>),
}

/// Result of a successful resolution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolution {
    /// Modules to enable/start, dependencies before dependents. Contains the
    /// requested modules plus every required dependency they pull in.
    pub order: Vec<String>,
    /// Modules that were not requested but are required by a requested one.
    pub pulled_in: Vec<String>,
    /// Informational notes (optional dependencies that are missing, not
    /// enabled or version-incompatible).
    pub notes: Vec<String>,
}

fn display_req(r: &str) -> String {
    if r.trim().is_empty() { "*".to_string() } else { r.trim().to_string() }
}

/// Compute the enable/start order for `requested` given all installed modules.
pub fn resolve_enable_order(available: &[ModuleManifest], requested: &[&str]) -> Result<Resolution, DependencyError> {
    let mut index: BTreeMap<&str, (&ModuleManifest, Version)> = BTreeMap::new();
    for m in available {
        let v =
            Version::parse(&m.version).map_err(|_| DependencyError::InvalidVersion { module: m.id.clone(), version: m.version.clone() })?;
        if index.insert(m.id.as_str(), (m, v)).is_some() {
            return Err(DependencyError::Duplicate(m.id.clone()));
        }
    }
    let requested_set: BTreeSet<&str> = requested.iter().copied().collect();
    for r in &requested_set {
        if !index.contains_key(r) {
            return Err(DependencyError::UnknownModule((*r).to_string()));
        }
    }

    // 1. Closure over required edges, checking presence and versions.
    let mut closure: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = requested_set.iter().copied().rev().collect();
    while let Some(id) = stack.pop() {
        if !closure.insert(id) {
            continue;
        }
        let Some((m, _)) = index.get(id) else { continue };
        for d in m.dependencies.iter().filter(|d| !d.optional) {
            let req = parse_requirement(&d.version).map_err(|_| DependencyError::InvalidRequirement {
                module: m.id.clone(),
                dependency: d.id.clone(),
                requirement: d.version.clone(),
            })?;
            let Some((dm, dv)) = index.get(d.id.as_str()) else {
                return Err(DependencyError::Missing {
                    module: m.id.clone(),
                    dependency: d.id.clone(),
                    requirement: display_req(&d.version),
                });
            };
            if !req.matches(dv) {
                return Err(DependencyError::VersionMismatch {
                    module: m.id.clone(),
                    dependency: d.id.clone(),
                    requirement: display_req(&d.version),
                    found: dm.version.clone(),
                });
            }
            stack.push(dm.id.as_str());
        }
    }

    // 2. Edges: required ones, plus optional ones whose target is enabled and compatible.
    let mut notes = Vec::new();
    let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &id in &closure {
        let Some((m, _)) = index.get(id) else { continue };
        let mut out = Vec::new();
        for d in &m.dependencies {
            if !d.optional {
                out.push(d.id.as_str());
                continue;
            }
            let req = parse_requirement(&d.version).map_err(|_| DependencyError::InvalidRequirement {
                module: m.id.clone(),
                dependency: d.id.clone(),
                requirement: d.version.clone(),
            })?;
            match index.get(d.id.as_str()) {
                None => notes.push(format!("{id}: optional dependency {} is not installed", d.id)),
                Some((dm, dv)) if !req.matches(dv) => notes.push(format!(
                    "{id}: optional dependency {} {} is incompatible with installed version {}; ignored",
                    d.id,
                    display_req(&d.version),
                    dm.version
                )),
                Some(_) if !closure.contains(d.id.as_str()) => {
                    notes.push(format!("{id}: optional dependency {} is installed but not enabled", d.id))
                }
                Some(_) => out.push(d.id.as_str()),
            }
        }
        out.sort_unstable();
        out.dedup();
        edges.insert(id, out);
    }

    // 3. Deterministic DFS topological sort with cycle reporting.
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: BTreeMap<&str, Mark> = BTreeMap::new();
    let mut order = Vec::with_capacity(closure.len());
    for &root in &closure {
        if marks.contains_key(root) {
            continue;
        }
        // Iterative DFS: (node, next edge index); `path` mirrors the stack.
        let mut stack: Vec<(&str, usize)> = vec![(root, 0)];
        marks.insert(root, Mark::Visiting);
        while let Some(top) = stack.last_mut() {
            let (node, i) = *top;
            let next = edges.get(node).and_then(|e| e.get(i)).copied();
            match next {
                Some(dep) => {
                    top.1 += 1;
                    match marks.get(dep) {
                        Some(Mark::Done) => {}
                        Some(Mark::Visiting) => {
                            let start = stack.iter().position(|(n, _)| *n == dep).unwrap_or(0);
                            let mut cycle: Vec<String> = stack[start..].iter().map(|(n, _)| (*n).to_string()).collect();
                            cycle.push(dep.to_string());
                            return Err(DependencyError::Cycle(cycle));
                        }
                        None => {
                            marks.insert(dep, Mark::Visiting);
                            stack.push((dep, 0));
                        }
                    }
                }
                None => {
                    marks.insert(node, Mark::Done);
                    order.push(node.to_string());
                    stack.pop();
                }
            }
        }
    }

    let pulled_in = closure.iter().filter(|id| !requested_set.contains(*id)).map(|s| (*s).to_string()).collect();
    Ok(Resolution { order, pulled_in, notes })
}

/// Modules among `enabled` that (transitively) *require* `id`. The server
/// uses this to refuse disabling or uninstalling a module others depend on.
/// The result is sorted and does not contain `id` itself.
pub fn required_by(available: &[ModuleManifest], enabled: &[&str], id: &str) -> Vec<String> {
    let enabled: BTreeSet<&str> = enabled.iter().copied().collect();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut frontier = vec![id.to_string()];
    while let Some(target) = frontier.pop() {
        for m in available {
            if !enabled.contains(m.id.as_str()) || m.id == id || found.contains(&m.id) {
                continue;
            }
            if m.dependencies.iter().any(|d| !d.optional && d.id == target) {
                found.insert(m.id.clone());
                frontier.push(m.id.clone());
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{ModuleDependency, ModuleKind};

    fn m(id: &str, ver: &str, deps: &[(&str, &str, bool)]) -> ModuleManifest {
        let mut m = ModuleManifest::new(id, id, ver, ModuleKind::Detection, "d");
        m.dependencies = deps.iter().map(|(i, v, o)| ModuleDependency { id: (*i).into(), version: (*v).into(), optional: *o }).collect();
        m
    }

    #[test]
    fn orders_dependencies_first_and_pulls_in() {
        let all = vec![
            m("core.store", "1.2.0", &[]),
            m("detect.rules", "0.3.1", &[("core.store", ">=1.0", false)]),
            m("acme.x", "1.0.0", &[("detect.rules", "0.3", false), ("core.store", "", false)]),
        ];
        let r = resolve_enable_order(&all, &["acme.x"]).unwrap();
        assert_eq!(r.order, vec!["core.store", "detect.rules", "acme.x"]);
        assert_eq!(r.pulled_in, vec!["core.store", "detect.rules"]);
        assert!(r.notes.is_empty());
    }

    #[test]
    fn missing_and_version_mismatch() {
        let all = vec![m("a.a", "1.0.0", &[("b.b", "^1", false)])];
        assert!(matches!(resolve_enable_order(&all, &["a.a"]), Err(DependencyError::Missing { .. })));
        let all = vec![m("a.a", "1.0.0", &[("b.b", "^2", false)]), m("b.b", "1.5.0", &[])];
        let e = resolve_enable_order(&all, &["a.a"]).unwrap_err();
        assert!(matches!(&e, DependencyError::VersionMismatch { found, .. } if found == "1.5.0"), "{e}");
        assert!(e.to_string().contains("requires b.b ^2"));
        assert!(matches!(resolve_enable_order(&all, &["zz.z"]), Err(DependencyError::UnknownModule(_))));
    }

    #[test]
    fn optional_dependencies() {
        let all = vec![
            m("a.a", "1.0.0", &[("b.b", "", true), ("c.c", "^1", true), ("d.d", "", true)]),
            m("b.b", "1.0.0", &[]),
            m("c.c", "2.0.0", &[]),
        ];
        // b not enabled, c incompatible, d missing: a still resolves alone.
        let r = resolve_enable_order(&all, &["a.a"]).unwrap();
        assert_eq!(r.order, vec!["a.a"]);
        assert_eq!(r.notes.len(), 3, "{:?}", r.notes);
        // when b is enabled it is ordered first even though "a" sorts first.
        let all2 = vec![m("a.a", "1.0.0", &[("z.z", "", true)]), m("z.z", "1.0.0", &[])];
        let r = resolve_enable_order(&all2, &["a.a", "z.z"]).unwrap();
        assert_eq!(r.order, vec!["z.z", "a.a"]);
    }

    #[test]
    fn cycles_are_reported() {
        let all = vec![
            m("a.a", "1.0.0", &[("b.b", "", false)]),
            m("b.b", "1.0.0", &[("c.c", "", false)]),
            m("c.c", "1.0.0", &[("a.a", "", false)]),
        ];
        let e = resolve_enable_order(&all, &["a.a"]).unwrap_err();
        match e {
            DependencyError::Cycle(c) => {
                assert_eq!(c.first(), c.last());
                assert_eq!(c.len(), 4, "{c:?}");
            }
            other => panic!("expected cycle, got {other}"),
        }
    }

    #[test]
    fn invalid_inputs() {
        let all = vec![m("a.a", "1.0.0", &[]), m("a.a", "1.0.0", &[])];
        assert!(matches!(resolve_enable_order(&all, &["a.a"]), Err(DependencyError::Duplicate(_))));
        let all = vec![m("a.a", "x", &[])];
        assert!(matches!(resolve_enable_order(&all, &[]), Err(DependencyError::InvalidVersion { .. })));
        let all = vec![m("a.a", "1.0.0", &[("b.b", "!!", false)]), m("b.b", "1.0.0", &[])];
        assert!(matches!(resolve_enable_order(&all, &["a.a"]), Err(DependencyError::InvalidRequirement { .. })));
    }

    #[test]
    fn required_by_is_transitive() {
        let all = vec![
            m("a.a", "1.0.0", &[]),
            m("b.b", "1.0.0", &[("a.a", "", false)]),
            m("c.c", "1.0.0", &[("b.b", "", false)]),
            m("d.d", "1.0.0", &[("a.a", "", true)]),
        ];
        assert_eq!(required_by(&all, &["a.a", "b.b", "c.c", "d.d"], "a.a"), vec!["b.b", "c.c"]);
        assert_eq!(required_by(&all, &["a.a", "c.c"], "a.a"), Vec::<String>::new());
    }
}
