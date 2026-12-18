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

use super::common::{PageParams, Paginated};
use crate::audit;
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
    let items = rows.iter().map(to_json).collect::<Result<Vec<_>, _>>()?;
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

async fn upload(auth: Authorized<perm::UpdatesManage>, State(st): State<AppState>, mut mp: Multipart) -> ApiResult<impl IntoResponse> {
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
            } else if ["version", "os", "arch", "package", "release_notes"].contains(&name.as_str()) {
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
        Ok((version, os, arch, package, notes))
    })();
    let (version, os, arch, package, notes) = match parsed {
        Ok(v) => v,
        Err(e) => return Err(cleanup(e).await),
    };
    let Some((fname, size, digest)) = file_info else {
        return Err(cleanup(ApiError::validation("file", "file is required")).await);
    };
    if size == 0 {
        return Err(cleanup(ApiError::validation("file", "file is empty")).await);
    }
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
        audit::append(
            &mut tx,
            &auth.audit("agent_update.publish").target("agent_update", id).details(json!({
                "version": version, "os": os, "arch": arch, "package": package, "sha256": sha_hex, "size_bytes": size,
            })),
        )
        .await?;
        tx.commit().await?;
        Ok(to_json(&row)?)
    }
    .await;
    match res {
        Ok(v) => Ok((StatusCode::CREATED, axum::Json(v))),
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
