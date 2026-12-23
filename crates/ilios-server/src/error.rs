//! The API error type. Every handler returns `Result<_, ApiError>`; the JSON
//! form is `{"error": {"code": "snake_case", "message": "...", "details": {...}}}`
//! (ARCHITECTURE.md §6). Internal errors are logged with an id and returned
//! without internals.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::postgres::{PgDatabaseError, PgSeverity};

/// Error returned by REST handlers.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
    /// Seconds for a `Retry-After` header (rate limiting, lockout).
    pub retry_after: Option<u64>,
}

/// Result alias for handlers.
pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError { status, code, message: message.into(), details: None, retry_after: None }
    }
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs);
        self
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }
    /// 422 `validation_failed` with `details.fields = {field: message}`
    /// (REST.md "Shared rules").
    pub fn validation(field: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        let key = if field.is_empty() { "body" } else { field };
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", message.clone())
            .with_details(json!({ "fields": { key: message } }))
    }
    /// 422 with several field messages.
    pub fn validation_fields(fields: serde_json::Map<String, Value>) -> Self {
        let msg = fields.values().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("; ");
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg).with_details(json!({ "fields": fields }))
    }
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }
    pub fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", format!("{what} not found"))
    }
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }
    pub fn rate_limited(retry_after: u64) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests, slow down").with_retry_after(retry_after)
    }
    pub fn not_implemented(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_IMPLEMENTED, "not_implemented", message)
    }
    /// Log `err` with a correlation id and return a generic 500.
    pub fn internal(err: impl std::fmt::Display) -> Self {
        let id = uuid::Uuid::new_v4();
        tracing::error!(error_id = %id, "internal error: {err}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "internal server error")
            .with_details(json!({ "error_id": id.to_string() }))
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status.as_u16(), self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "code": self.code, "message": self.message });
        if let Some(d) = self.details {
            body["details"] = d;
        }
        let mut resp = (self.status, axum::Json(json!({ "error": body }))).into_response();
        if let Some(s) = self.retry_after
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e {
            match db.code().as_deref() {
                // unique_violation
                Some("23505") => return ApiError::conflict("already_exists", "a resource with the same unique key already exists"),
                // foreign_key_violation
                Some("23503") => return ApiError::conflict("referenced", "the operation conflicts with a referenced resource"),
                // check_violation
                Some("23514") => return ApiError::validation("", "a value is outside the allowed range"),
                // query_canceled: the statement timeout of the pool (`db::connect`)
                Some("57014") => {
                    return ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "query_timeout",
                        "the search took too long; choose a shorter period or add filters",
                    );
                }
                _ => {}
            }
        }
        if database_unreachable(&e) {
            tracing::warn!("the database cannot be used: {e}");
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "database_unavailable",
                "the server cannot reach its database, or the database is overloaded; try again in a moment",
            )
            .with_retry_after(5);
        }
        ApiError::internal(e)
    }
}

/// No usable connection, as opposed to a statement that failed.
fn database_unreachable(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => true,
        // class 08: connection exceptions. FATAL: the database ended or refused the connection (it
        // stops or starts, has too many connections, refuses the login, or the database is gone or closed)
        sqlx::Error::Database(db) => {
            db.code().is_some_and(|c| c.starts_with("08"))
                || db.try_downcast_ref::<PgDatabaseError>().is_some_and(|e| matches!(e.severity(), PgSeverity::Fatal | PgSeverity::Panic))
        }
        _ => false,
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::internal(format!("{e:#}"))
    }
}

impl From<crate::crypto::CryptoError> for ApiError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        ApiError::internal(e)
    }
}

/// JSON body extractor whose rejections use the [`ApiError`] format.
pub struct Json<T>(pub T);

impl<S, T> axum::extract::FromRequest<S> for Json<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(v)) => Ok(Json(v)),
            Err(rej) => {
                let status = rej.status();
                Err(match status {
                    StatusCode::PAYLOAD_TOO_LARGE => ApiError::new(status, "payload_too_large", rej.body_text()),
                    StatusCode::UNSUPPORTED_MEDIA_TYPE => ApiError::new(status, "unsupported_media_type", rej.body_text()),
                    // well-formed JSON that does not match the expected shape
                    StatusCode::UNPROCESSABLE_ENTITY => ApiError::validation(&json_error_field(&rej.body_text()), rej.body_text()),
                    _ => ApiError::new(status, "invalid_json", rej.body_text()),
                })
            }
        }
    }
}

/// Query-string extractor whose rejections use the [`ApiError`] format.
pub struct Query<T>(pub T);

impl<S, T> axum::extract::FromRequestParts<S> for Query<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(v)) => Ok(Query(v)),
            Err(rej) => Err(ApiError::validation(&json_error_field(&rej.body_text()), rej.body_text())),
        }
    }
}

/// Path extractor whose rejections use the [`ApiError`] format.
pub struct Path<T>(pub T);

impl<S, T> axum::extract::FromRequestParts<S> for Path<T>
where
    T: serde::de::DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Path::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Path(v)) => Ok(Path(v)),
            Err(rej) => Err(ApiError::validation("path", rej.body_text())),
        }
    }
}

/// Best-effort field name from a serde error text (`... field `x` ...` or
/// `x: invalid ...`); `"body"` otherwise.
fn json_error_field(msg: &str) -> String {
    if let Some(i) = msg.find("field `") {
        let rest = &msg[i + 7..];
        if let Some(j) = rest.find('`') {
            return rest[..j].to_string();
        }
    }
    // serde_path_to_error style: "Failed to deserialize the JSON body into the target type: name: invalid type ..."
    let tail = msg.rsplit("target type: ").next().unwrap_or(msg);
    if let Some((path, _)) = tail.split_once(": ")
        && !path.is_empty()
        && !path.contains(' ')
    {
        return path.to_string();
    }
    "body".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_database_is_not_an_internal_error() {
        for e in [sqlx::Error::PoolTimedOut, sqlx::Error::PoolClosed, sqlx::Error::Io(std::io::ErrorKind::ConnectionReset.into())] {
            let e = ApiError::from(e);
            assert_eq!((e.status, e.code, e.retry_after), (StatusCode::SERVICE_UNAVAILABLE, "database_unavailable", Some(5)));
        }
        assert_eq!(ApiError::from(sqlx::Error::RowNotFound).code, "internal_error");
    }
}
