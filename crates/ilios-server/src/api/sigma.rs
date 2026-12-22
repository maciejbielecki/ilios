//! Import of Sigma rules (`/rules/sigma/*`). The conversion itself is
//! [`ilios_detect::convert_sigma`]; here converted rules are shown or stored
//! as drafts, which means as disabled custom rules.

use std::collections::HashSet;

use axum::extract::State;
use axum::routing::post;
use axum::{Json as Answer, Router};
use ilios_detect::{SigmaDocument, convert_sigma};
use serde::Deserialize;
use serde_json::{Value, json};

use super::rules::{diag_json, insert_custom, reload};
use crate::audit;
use crate::auth::{Authorized, perm};
use crate::error::{ApiError, ApiResult, Json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/rules/sigma/preview", post(preview)).route("/rules/sigma/import", post(import))
}

const MAX_FILES: usize = 500;
/// Rules of one request, all files together.
const MAX_RULES: usize = 1000;

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct Body {
    files: Vec<File>,
    /// Import only these converted rules; all when absent.
    rule_ids: Option<Vec<String>>,
}

struct Item {
    file: String,
    doc: SigmaDocument,
}

/// Convert off the async threads and one request at a time: every rule is
/// compiled, and everyone who may read rules may ask.
async fn convert(files: Vec<File>) -> ApiResult<Vec<Item>> {
    static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    if files.is_empty() {
        return Err(ApiError::validation("files", "at least one file is needed"));
    }
    if files.len() > MAX_FILES {
        return Err(ApiError::validation("files", format!("at most {MAX_FILES} files at once")));
    }
    let slot = SLOT.acquire().await.map_err(ApiError::internal)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut items: Vec<Item> = Vec::new();
        for f in files {
            let name: String = f.name.chars().filter(|c| !c.is_control()).take(200).collect();
            let docs = convert_sigma(&f.content).unwrap_or_else(|problem| {
                vec![SigmaDocument { line: 1, title: None, sigma_id: None, converted: None, problems: vec![problem], notes: Vec::new() }]
            });
            if items.len() + docs.len() > MAX_RULES {
                return Err(ApiError::validation("files", format!("at most {MAX_RULES} rules at once")));
            }
            items.extend(docs.into_iter().map(|doc| Item { file: name.clone(), doc }));
        }
        Ok(items)
    })
    .await
    .map_err(ApiError::internal)?
}

fn item_json(i: &Item, status: &str, with_yaml: bool) -> Value {
    let rule = i.doc.converted.as_ref();
    let mut v = json!({
        "file": i.file,
        "line": i.doc.line,
        "title": i.doc.title,
        "sigma_id": i.doc.sigma_id,
        "status": status,
        "rule_id": rule.map(|(r, _)| &r.id),
        "severity": rule.map(|(r, _)| r.severity.as_str()),
        "problems": i.doc.problems.iter().map(diag_json).collect::<Vec<_>>(),
        "notes": i.doc.notes,
    });
    if with_yaml {
        v["yaml"] = json!(rule.map(|(_, y)| y));
    }
    v
}

fn answer(items: Vec<Value>) -> Answer<Value> {
    let mut counts = serde_json::Map::new();
    for s in items.iter().filter_map(|i| i["status"].as_str()) {
        let n = counts.get(s).and_then(Value::as_u64).unwrap_or(0);
        counts.insert(s.to_string(), json!(n + 1));
    }
    Answer(json!({ "items": items, "counts": counts }))
}

async fn preview(_: Authorized<perm::RulesRead>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<Answer<Value>> {
    let items = convert(b.files).await?;
    let ids: Vec<&str> = items.iter().filter_map(|i| i.doc.converted.as_ref()).map(|(r, _)| r.id.as_str()).collect();
    let known: Vec<String> = sqlx::query_scalar("SELECT id FROM detection_rules WHERE id = ANY($1)").bind(&ids).fetch_all(&st.db).await?;
    let known: HashSet<String> = known.into_iter().collect();
    let mut seen = HashSet::new();
    Ok(answer(
        items
            .iter()
            .map(|i| {
                let status = match &i.doc.converted {
                    None => "refused",
                    Some((r, _)) if !seen.insert(r.id.as_str()) => "duplicate",
                    Some((r, _)) if known.contains(&r.id) => "exists",
                    Some(_) => "ready",
                };
                item_json(i, status, true)
            })
            .collect(),
    ))
}

async fn import(auth: Authorized<perm::RulesWrite>, State(st): State<AppState>, Json(b): Json<Body>) -> ApiResult<Answer<Value>> {
    let wanted: Option<HashSet<String>> = b.rule_ids.map(|v| v.into_iter().collect());
    let items = convert(b.files).await?;
    let mut seen = HashSet::new();
    let mut imported = Vec::new();
    let mut out = Vec::new();
    let mut tx = st.db.begin().await?;
    for i in &items {
        let status = match &i.doc.converted {
            None => "refused",
            Some((r, _)) if wanted.as_ref().is_some_and(|w| !w.contains(&r.id)) => "skipped",
            Some((r, _)) if !seen.insert(r.id.as_str()) => "duplicate",
            Some((r, yaml)) => {
                if insert_custom(&mut tx, r, yaml, auth.user_id).await? {
                    imported.push(r.id.as_str());
                    "imported"
                } else {
                    "exists"
                }
            }
        };
        out.push(item_json(i, status, false));
    }
    if !imported.is_empty() {
        audit::append(
            &mut tx,
            &auth.audit("rule.import").details(json!({ "format": "sigma", "count": imported.len(), "rules": imported })),
        )
        .await?;
    }
    tx.commit().await?;
    if !imported.is_empty() {
        reload(&st).await;
    }
    Ok(answer(out))
}
