//! Signed agent builds: upload → SHA-256 → Ed25519 signature
//! (`signing::Context::AgentUpdate`) → `<data_dir>/updates`.

use std::path::{Component, PathBuf};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::artifact::Artifact;
use super::common::{PageParams, Paginated};
use super::rollouts::{PlanBody, Platform};
use crate::agents::compare_versions;
use crate::audit;
use crate::auth::alerts::{self, SelfAlert};
use crate::auth::{Authorized, perm};
use crate::config::Config;
use crate::error::{ApiError, ApiResult, Path, Query};
use crate::state::AppState;

/// Routes; the upload route gets its own body limit.
pub fn router(max_upload_bytes: usize) -> Router<AppState> {
    Router::new()
        .route("/agent-updates", get(list).post(upload).layer(DefaultBodyLimit::max(max_upload_bytes)))
        .route("/agent-updates/{id}", delete(remove))
}

/// Directory holding update artifacts.
pub fn updates_dir(cfg: &Config) -> PathBuf {
    cfg.server.data_dir.join("updates")
}

/// Resolve a stored relative path; `None` if it is not a single plain file name.
pub fn storage_path(cfg: &Config, rel: &str) -> Option<PathBuf> {
    let p = std::path::Path::new(rel);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Some(updates_dir(cfg).join(p)),
        _ => None,
    }
}

const COLS: &str =
    "id, version, os, arch, package, file_name, size_bytes, sha256, signature, release_notes, enabled, published_by, published_at";

fn to_json(r: &sqlx::postgres::PgRow) -> Result<Value, sqlx::Error> {
    Ok(json!({
        "id": r.try_get::<Uuid, _>("id")?, "version": r.try_get::<String, _>("version")?,
        "os": r.try_get::<String, _>("os")?, "arch": r.try_get::<String, _>("arch")?,
        "package": r.try_get::<String, _>("package")?, "file_name": r.try_get::<String, _>("file_name")?,
        "size_bytes": r.try_get::<i64, _>("size_bytes")?, "sha256": r.try_get::<String, _>("sha256")?,
        "signature": r.try_get::<String, _>("signature")?, "release_notes": r.try_get::<String, _>("release_notes")?,
        "enabled": r.try_get::<bool, _>("enabled")?, "published_by": r.try_get::<Option<Uuid>, _>("published_by")?,
        "published_at": r.try_get::<DateTime<Utc>, _>("published_at")?,
    }))
}

async fn list(_a: Authorized<perm::AgentsRead>, State(st): State<AppState>, Query(p): Query<PageParams>) -> ApiResult<impl IntoResponse> {
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_updates").fetch_one(&st.db).await?;
    let rows = sqlx::query(sqlf!("SELECT {COLS} FROM agent_updates ORDER BY published_at DESC LIMIT $1 OFFSET $2"))
        .bind(p.limit())
        .bind(p.offset())
        .fetch_all(&st.db)
        .await?;
    let ids = rows.iter().map(|r| r.try_get("id")).collect::<Result<Vec<Uuid>, _>>()?;
    let mut rollouts = super::rollouts::of(&st.db, &ids).await?;
    let mut items = rows.iter().map(to_json).collect::<Result<Vec<_>, _>>()?;
    for (id, i) in ids.iter().zip(&mut items) {
        i["rollout"] = json!(rollouts.remove(id));
    }
    Ok(axum::Json(Paginated::new(items, total, &p)))
}

fn sanitize_file_name(n: &str) -> String {
    let base = n.rsplit(['/', '\\']).next().unwrap_or("");
    let s: String =
        base.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).take(128).collect();
    let s = s.trim_start_matches('.').to_string();
    if s.is_empty() { "artifact.bin".into() } else { s }
}

fn check_field(name: &str, v: &str, max: usize, ok: impl Fn(char) -> bool) -> ApiResult<String> {
    let v = v.trim();
    if v.is_empty() || v.len() > max || !v.chars().all(ok) {
        return Err(ApiError::validation(name, format!("invalid {name}")));
    }
    Ok(v.to_string())
}

/// Compare the labels of an upload with the file itself. A wrong label makes
/// agents install a build they then report as something else, or reinstall for
/// ever. Returns where the version was confirmed; `None` = could not be read.
fn check_labels(a: &Artifact, file_name: &str, version: &str, os: &str, arch: &str, package: &str) -> ApiResult<Option<&'static str>> {
    for (field, label, found) in [("package", package, a.package), ("os", os, a.os), ("arch", arch, a.arch)] {
        if let Some(f) = found.filter(|f| *f != label) {
            return Err(ApiError::validation(field, format!("the file is for {field} {f}, not {label}")));
        }
    }
    let (found, source) = match &a.version {
        Some(v) => (Some(v.clone()), "file"),
        None => (super::artifact::version_in(file_name), "file_name"),
    };
    let Some(found) = found else { return Ok(None) };
    // "1.2.3-1" is package revision 1 of version 1.2.3
    let without_revision = version.rsplit_once('-').filter(|(_, r)| r.bytes().all(|b| b.is_ascii_digit())).map_or(version, |(v, _)| v);
    if compare_versions(&found, version).is_ne() && compare_versions(&found, without_revision).is_ne() {
        return Err(ApiError::validation("version", format!("the {} says version {found}, not {version}", source.replace('_', " "))));
    }
    Ok(Some(source))
}

async fn upload(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, mut mp: Multipart) -> ApiResult<impl IntoResponse> {
    // Agents run what is published here. A token needs the scope by name.
    if auth.is_session() {
        auth.require_confirmed()?;
    }
    let max = st.config.http.max_upload_bytes;
    let dir = updates_dir(&st.config);
    tokio::fs::create_dir_all(&dir).await.map_err(ApiError::internal)?;
    let id = Uuid::now_v7();
    let tmp = dir.join(format!(".upload-{id}"));
    let mut fields: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut file_info: Option<(String, u64, [u8; 32])> = None;
    let result: ApiResult<()> = async {
        while let Some(mut field) = mp.next_field().await.map_err(|e| ApiError::bad_request(format!("multipart: {e}")))? {
            let name = field.name().unwrap_or("").to_string();
            if name == "file" {
                if file_info.is_some() {
                    return Err(ApiError::validation("file", "only one file may be uploaded"));
                }
                let fname = sanitize_file_name(field.file_name().unwrap_or("artifact.bin"));
                let mut f = tokio::fs::File::create(&tmp).await.map_err(ApiError::internal)?;
                let mut h = Sha256::new();
                let mut size: u64 = 0;
                while let Some(chunk) = field.chunk().await.map_err(|e| ApiError::bad_request(format!("upload: {e}")))? {
                    size += chunk.len() as u64;
                    if size > max as u64 {
                        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", "update package too large"));
                    }
                    h.update(&chunk);
                    f.write_all(&chunk).await.map_err(ApiError::internal)?;
                }
                f.flush().await.map_err(ApiError::internal)?;
                f.sync_all().await.map_err(ApiError::internal)?;
                file_info = Some((fname, size, h.finalize().into()));
            } else if ["version", "os", "arch", "package", "release_notes", "rollout"].contains(&name.as_str()) {
                let t = field.text().await.map_err(|e| ApiError::bad_request(format!("multipart: {e}")))?;
                if t.len() > 20_000 {
                    return Err(ApiError::validation(&name, "value too long"));
                }
                fields.insert(name, t);
            } else {
                return Err(ApiError::validation(&name, format!("unknown field {name:?}")));
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    let cleanup = |e: ApiError| {
        let tmp = tmp.clone();
        async move {
            let _ = tokio::fs::remove_file(&tmp).await;
            e
        }
    };
    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();
    let parsed = (|| -> ApiResult<_> {
        let version = check_field("version", &get("version"), 64, |c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))?;
        let os = get("os").trim().to_string();
        if !["windows", "linux"].contains(&os.as_str()) {
            return Err(ApiError::validation("os", "os must be windows or linux"));
        }
        let arch = check_field("arch", &get("arch"), 16, |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')?;
        let package = get("package").trim().to_string();
        if !["msi", "deb", "rpm", "binary"].contains(&package.as_str()) {
            return Err(ApiError::validation("package", "package must be msi, deb, rpm or binary"));
        }
        let notes = crate::api::common::bounded("release_notes", &get("release_notes"), 10_000)?;
        let mode = match get("rollout").trim() {
            "" => st.settings.get_string(crate::rollouts::K_MODE),
            m => m.to_string(),
        };
        let rollout: Option<PlanBody> = match mode.as_str() {
            "all_at_once" => None,
            "staged" => Some(PlanBody::default()),
            plan => Some(
                serde_json::from_str(plan)
                    .map_err(|e| ApiError::validation("rollout", format!("rollout must be all_at_once, staged or a JSON object: {e}")))?,
            ),
        };
        Ok((version, os, arch, package, notes, rollout))
    })();
    let (version, os, arch, package, notes, rollout) = match parsed {
        Ok(v) => v,
        Err(e) => return Err(cleanup(e).await),
    };
    let Some((fname, size, digest)) = file_info else {
        return Err(cleanup(ApiError::validation("file", "file is required")).await);
    };
    if size == 0 {
        return Err(cleanup(ApiError::validation("file", "file is empty")).await);
    }
    let artifact = {
        let tmp = tmp.clone();
        tokio::task::spawn_blocking(move || super::artifact::inspect(&tmp))
            .await
            .map_err(ApiError::internal)
            .and_then(|r| r.map_err(ApiError::internal))
    };
    let version_source = match artifact.and_then(|a| check_labels(&a, &fname, &version, &os, &arch, &package)) {
        Ok(s) => s,
        Err(e) => return Err(cleanup(e).await),
    };
    let signature = match st.pki.sign_update(&digest) {
        Ok(s) => s,
        Err(e) => return Err(cleanup(ApiError::internal(format!("signing failed: {e}"))).await),
    };
    let rel = format!("{id}-{fname}");
    let final_path = dir.join(&rel);
    if let Err(e) = tokio::fs::rename(&tmp, &final_path).await {
        return Err(cleanup(ApiError::internal(e)).await);
    }
    let sha_hex = hex::encode(digest);
    let res: ApiResult<Value> = async {
        let mut tx = st.db.begin().await?;
        let dup: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM agent_updates WHERE version = $1 AND os = $2 AND arch = $3 AND package = $4)",
        )
        .bind(&version)
        .bind(&os)
        .bind(&arch)
        .bind(&package)
        .fetch_one(&mut *tx)
        .await?;
        if dup {
            return Err(ApiError::conflict("already_exists", "this version/os/arch/package is already published"));
        }
        let row = sqlx::query(sqlf!(
            "INSERT INTO agent_updates (id, version, os, arch, package, file_name, size_bytes, sha256, signature, storage_path, release_notes, published_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING {COLS}"
        ))
        .bind(id)
        .bind(&version)
        .bind(&os)
        .bind(&arch)
        .bind(&package)
        .bind(&fname)
        .bind(size as i64)
        .bind(&sha_hex)
        .bind(&signature)
        .bind(&rel)
        .bind(&notes)
        .bind(auth.user_id)
        .fetch_one(&mut *tx)
        .await?;
        let plan = match rollout {
            Some(b) => Some(super::rollouts::check(&mut tx, b, Platform { os: &os, arch: &arch, package: &package }).await?),
            None => None,
        };
        if let Some(p) = &plan {
            crate::rollouts::create(&mut tx, id, p, auth.user_id).await?;
        }
        audit::append(
            &mut tx,
            &auth.audit("agent_update.publish").target("agent_update", id).details(json!({
                "version": version, "os": os, "arch": arch, "package": package, "sha256": sha_hex, "size_bytes": size,
                "version_confirmed_by": version_source, "rollout": plan.as_ref().map(super::rollouts::plan_json),
            })),
        )
        .await?;
        tx.commit().await?;
        if plan.is_some() {
            super::rollouts::check_now(&st).await;
        }
        let mut v = to_json(&row)?;
        v["rollout"] = json!(super::rollouts::of(&st.db, &[id]).await?.remove(&id));
        v["version_confirmed_by"] = json!(version_source);
        if version_source.is_none() {
            v["warning"] = json!("the version could not be read from this file: check that the label is right before agents install it");
        }
        Ok(v)
    }
    .await;
    match res {
        Ok(v) => {
            alerts::raise(&st, SelfAlert::UpdatePublished { version, os, package, by: auth.username.clone() });
            Ok((StatusCode::CREATED, axum::Json(v)))
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&final_path).await;
            Err(e)
        }
    }
}

async fn remove(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    let mut tx = st.db.begin().await?;
    let row = sqlx::query("DELETE FROM agent_updates WHERE id = $1 RETURNING storage_path, version, os, arch, package")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("agent update"))?;
    let rel: String = row.try_get("storage_path")?;
    audit::append(
        &mut tx,
        &auth.audit("agent_update.delete").target("agent_update", id).details(json!({
            "version": row.try_get::<String, _>("version")?, "os": row.try_get::<String, _>("os")?,
            "arch": row.try_get::<String, _>("arch")?, "package": row.try_get::<String, _>("package")?,
        })),
    )
    .await?;
    tx.commit().await?;
    if let Some(p) = storage_path(&st.config, &rel)
        && let Err(e) = tokio::fs::remove_file(&p).await
    {
        tracing::warn!("could not remove update artifact {}: {e}", p.display());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_must_match_the_file() {
        let exe = Artifact { package: Some("binary"), os: Some("windows"), arch: Some("x86_64"), version: Some("0.1.3".into()) };
        let ok = |a: &Artifact, name: &str, v: &str, os: &str, arch: &str, p: &str| check_labels(a, name, v, os, arch, p).ok();
        assert_eq!(ok(&exe, "a.exe", "0.1.3", "windows", "x86_64", "binary"), Some(Some("file")));
        assert_eq!(ok(&exe, "a-0.1.4.exe", "0.1.4", "windows", "x86_64", "binary"), None, "the file decides, not its name");
        assert_eq!(ok(&exe, "a.exe", "0.1.3", "linux", "x86_64", "binary"), None);
        assert_eq!(ok(&exe, "a.exe", "0.1.3", "windows", "aarch64", "binary"), None);
        assert_eq!(ok(&exe, "a.exe", "0.1.3", "windows", "x86_64", "msi"), None);
        let deb = Artifact { package: Some("deb"), os: Some("linux"), ..Default::default() };
        assert_eq!(ok(&deb, "ilios-agent_0.1.3-1_amd64.deb", "0.1.3", "linux", "x86_64", "deb"), Some(Some("file_name")));
        assert_eq!(ok(&deb, "ilios-agent_0.1.3-1_amd64.deb", "0.1.3-1", "linux", "x86_64", "deb"), Some(Some("file_name")));
        assert_eq!(ok(&deb, "ilios-agent_0.1.3-1_amd64.deb", "0.1.4", "linux", "x86_64", "deb"), None);
        assert_eq!(ok(&deb, "agent.deb", "0.1.4", "linux", "x86_64", "deb"), Some(None));
    }

    #[test]
    fn file_names_and_paths() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_file_name("C:\\x\\ilios agent.msi"), "ilios_agent.msi");
        assert_eq!(sanitize_file_name(".."), "artifact.bin");
        let c = Config::default();
        assert!(storage_path(&c, "abc-file.bin").is_some());
        assert!(storage_path(&c, "../x").is_none());
        assert!(storage_path(&c, "a/b").is_none());
    }
}
