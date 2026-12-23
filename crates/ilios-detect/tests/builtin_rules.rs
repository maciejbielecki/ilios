//! The built-in rule pack: every file parses, is registered, carries complete
//! metadata and passes its embedded positive and negative tests.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ilios_detect::{Engine, EngineConfig, builtin_rule_sources, builtin_rules, run_rule_tests, validate};

const MIN_RULES: usize = 45;

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rules").join("builtin")
}

fn yaml_files(dir: &Path, base: &Path, out: &mut BTreeSet<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            yaml_files(&p, base, out);
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml")
            && let Ok(rel) = p.strip_prefix(base)
        {
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

#[test]
fn every_builtin_file_parses() {
    let mut errors = Vec::new();
    for (path, src) in builtin_rule_sources() {
        if let Err(diags) = validate(src) {
            for d in diags {
                errors.push(format!("{path}:{}:{}: {}", d.line, d.column, d.message));
            }
        }
    }
    assert!(errors.is_empty(), "invalid built-in rules:\n{}", errors.join("\n"));
    assert_eq!(builtin_rules().len(), builtin_rule_sources().len());
}

#[test]
fn every_file_on_disk_is_registered() {
    let mut on_disk = BTreeSet::new();
    let dir = rules_dir();
    yaml_files(&dir, &dir, &mut on_disk);
    let registered: BTreeSet<String> = builtin_rule_sources().iter().map(|(p, _)| p.to_string()).collect();
    let missing: Vec<_> = on_disk.difference(&registered).collect();
    let stale: Vec<_> = registered.difference(&on_disk).collect();
    assert!(missing.is_empty(), "rule files not listed in src/builtin.rs: {missing:?}");
    assert!(stale.is_empty(), "listed but missing on disk: {stale:?}");
}

#[test]
fn pack_size_and_unique_ids() {
    let rules = builtin_rules();
    assert!(rules.len() >= MIN_RULES, "only {} built-in rules", rules.len());
    let ids: BTreeSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), rules.len(), "duplicate rule ids");
    for (path, src) in builtin_rule_sources() {
        let Ok(rule) = validate(src) else { continue };
        let stem = path.rsplit('/').next().unwrap_or(path).trim_end_matches(".yml");
        assert_eq!(rule.id, stem, "{path}: file name must equal the rule id");
    }
}

#[test]
fn every_rule_has_complete_metadata() {
    let mut problems = Vec::new();
    for r in builtin_rules() {
        let mut need = |ok: bool, what: &str| {
            if !ok {
                problems.push(format!("{}: missing {what}", r.id));
            }
        };
        need(r.description.len() >= 40, "description");
        need(!r.mitre.is_empty(), "mitre");
        need(r.recommended_response.len() >= 40, "recommended_response");
        need(!r.potential_impact.is_empty(), "potential_impact");
        need(!r.false_positives.is_empty(), "false_positives");
        need(!r.summary.is_empty(), "summary");
        need(r.enabled, "enabled: true");
        need(r.confidence > 0.0 && r.confidence <= 1.0, "confidence");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn every_rule_has_positive_and_negative_tests() {
    let mut problems = Vec::new();
    for r in builtin_rules() {
        let pos = r.tests.iter().any(|t| t.expect > 0 && !t.events.is_empty());
        let neg = r.tests.iter().any(|t| t.expect == 0 && !t.events.is_empty());
        if !pos {
            problems.push(format!("{}: no positive (must fire) test", r.id));
        }
        if !neg {
            problems.push(format!("{}: no negative (must not fire) test", r.id));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// The agents remove secrets from events before the rules see them.
#[test]
fn every_rule_passes_its_tests_after_redaction() {
    for mut r in builtin_rules() {
        for e in r.tests.iter_mut().flat_map(|t| &mut t.events) {
            let p = e.process.as_mut();
            let lines = p.into_iter().flat_map(|p| [&mut p.cmdline, &mut p.parent_cmdline]).flatten();
            for text in lines.chain([&mut e.message]).chain(e.raw.as_mut()) {
                *text = ilios_core::redact::text(text).into_owned();
            }
            for v in e.fields.values_mut() {
                if let Some(s) = v.as_str() {
                    *v = ilios_core::redact::text(s).into();
                }
            }
        }
        assert_eq!(run_rule_tests(&r), Ok(()), "{}", r.id);
    }
}

#[test]
fn every_rule_passes_its_tests() {
    let mut failures = Vec::new();
    for r in builtin_rules() {
        if let Err(fs) = run_rule_tests(&r) {
            for f in fs {
                failures.push(format!("{} / {}: expected {} detections, got {} {:?}", f.rule_id, f.test, f.expected, f.actual, f.titles));
            }
        }
    }
    assert!(failures.is_empty(), "rule test failures:\n{}", failures.join("\n"));
}

#[test]
fn whole_pack_loads_into_engine() {
    let mut engine = Engine::new(EngineConfig::default());
    let errors = engine.set_rules(builtin_rules());
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(engine.stats().rules_loaded, builtin_rules().len());
}

#[test]
fn coverage_of_operating_systems() {
    use ilios_core::OsFamily;
    let rules = builtin_rules();
    let win = rules.iter().filter(|r| r.os == Some(OsFamily::Windows)).count();
    let lin = rules.iter().filter(|r| r.os == Some(OsFamily::Linux)).count();
    let any = rules.iter().filter(|r| r.os.is_none()).count();
    assert!(win >= 10 && lin >= 10 && any >= 10, "windows {win}, linux {lin}, any {any}");
}
