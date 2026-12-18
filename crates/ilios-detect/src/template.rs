//! `{{dotted.field}}` interpolation for detection titles and summaries.

use ilios_core::Event;

use crate::field::FieldPath;

/// Names usable in templates besides event fields. They are filled from the
/// detection `context` (only those that apply to the rule kind are present;
/// missing values render as `?`).
pub const CONTEXT_NAMES: &[&str] = &[
    "count",
    "threshold",
    "window",
    "distinct_field",
    "distinct_count",
    "distinct_sample",
    "group",
    "first_ts",
    "last_ts",
    "steps",
    "within",
];

const MAX_VALUE_CHARS: usize = 200;
const MAX_OUTPUT_CHARS: usize = 1000;

#[derive(Debug, Clone)]
enum Part {
    Lit(String),
    Field(FieldPath),
    Ctx(String),
    RuleId,
    RuleName,
}

/// A parsed template.
#[derive(Debug, Clone)]
pub struct Template {
    parts: Vec<Part>,
}

impl Template {
    /// Parse a template. Errors name the offending placeholder.
    pub fn parse(src: &str) -> Result<Template, String> {
        let mut parts = Vec::new();
        let mut rest = src;
        while let Some(start) = rest.find("{{") {
            if start > 0 {
                parts.push(Part::Lit(rest[..start].to_string()));
            }
            let after = &rest[start + 2..];
            let end = after.find("}}").ok_or_else(|| "unterminated '{{' in template".to_string())?;
            let name = after[..end].trim();
            if name.is_empty() {
                return Err("empty placeholder '{{}}' in template".into());
            }
            let part = if name == "rule.id" {
                Part::RuleId
            } else if name == "rule.name" {
                Part::RuleName
            } else if CONTEXT_NAMES.contains(&name) {
                Part::Ctx(name.to_string())
            } else {
                match FieldPath::parse(name) {
                    Ok(p) => Part::Field(p),
                    Err(e) => {
                        return Err(format!(
                            "placeholder {{{{{name}}}}}: {e} (context names: {}, rule.id, rule.name)",
                            CONTEXT_NAMES.join(", ")
                        ));
                    }
                }
            };
            parts.push(part);
            rest = &after[end + 2..];
        }
        if rest.contains("}}") {
            return Err("stray '}}' in template".into());
        }
        if !rest.is_empty() {
            parts.push(Part::Lit(rest.to_string()));
        }
        Ok(Template { parts })
    }

    /// Render against an event and a detection context object.
    pub fn render(&self, ev: &Event, ctx: &serde_json::Value, rule_id: &str, rule_name: &str) -> String {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Field(f) => push_value(&mut out, f.text(ev).as_deref()),
                Part::Ctx(name) => {
                    let v = ctx.get(name).and_then(|v| match v {
                        serde_json::Value::Null => None,
                        serde_json::Value::String(s) => Some(s.clone()),
                        serde_json::Value::Array(a) => Some(
                            a.iter()
                                .map(|x| match x {
                                    serde_json::Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        other => Some(other.to_string()),
                    });
                    push_value(&mut out, v.as_deref());
                }
                Part::RuleId => push_value(&mut out, Some(rule_id)),
                Part::RuleName => push_value(&mut out, Some(rule_name)),
            }
        }
        truncate_chars(&out, MAX_OUTPUT_CHARS)
    }
}

/// Values come from untrusted telemetry: strip control characters (no
/// newline injection into titles/notifications) and bound the length.
fn push_value(out: &mut String, v: Option<&str>) {
    match v {
        None => out.push('?'),
        Some(s) => {
            for (n, c) in s.chars().enumerate() {
                if n >= MAX_VALUE_CHARS {
                    out.push('…');
                    break;
                }
                out.push(if c.is_control() { ' ' } else { c });
            }
        }
    }
}

/// Bound `s` to at most `max` characters (the last one becomes `…` when cut).
pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

/// Replace control characters by spaces and bound the length — for text
/// built from untrusted event values outside templates.
pub(crate) fn clean(s: &str, max: usize) -> String {
    truncate_chars(&s.replace(|c: char| c.is_control(), " "), max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ilios_core::{AuthInfo, EventCategory};

    #[test]
    fn renders_fields_context_and_missing() {
        let t = Template::parse("{{count}} failures for {{auth.user}} from {{ auth.src_ip }} on {{host}} [{{rule.id}}]").unwrap();
        let mut ev = Event::new("t", EventCategory::Authentication, "login_failed")
            .auth(AuthInfo { user: Some("root\nFAKE".into()), ..Default::default() });
        ev.host = "web1".into();
        let s = t.render(&ev, &serde_json::json!({"count": 12}), "r1", "R");
        assert_eq!(s, "12 failures for root FAKE from ? on web1 [r1]");
    }

    #[test]
    fn rejects_bad_templates() {
        assert!(Template::parse("{{process.commandline}}").unwrap_err().contains("process.cmdline"));
        assert!(Template::parse("{{count").is_err());
        assert!(Template::parse("{{}}").is_err());
        assert!(Template::parse("a }} b").is_err());
        assert!(Template::parse("plain").is_ok());
    }

    #[test]
    fn long_values_are_truncated() {
        let t = Template::parse("{{message}}").unwrap();
        let ev = Event::new("t", EventCategory::Log, "x").message("a".repeat(5000));
        let s = t.render(&ev, &serde_json::Value::Null, "", "");
        assert!(s.chars().count() <= MAX_VALUE_CHARS + 1);
    }
}
