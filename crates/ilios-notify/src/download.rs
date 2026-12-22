//! Bounded downloads for the server's scheduled imports (threat lists,
//! vulnerability advisories): the address policy of the notification
//! channels, no redirects, a size and a time limit, and conditional requests.
//!
//! The errors never contain the URL or the body of an answer: a URL may
//! carry an access key.

use std::time::Duration;

use reqwest::header::{ETAG, HeaderMap, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};
use url::Url;

use crate::error::NotifyError;
use crate::http::{AddressPolicy, ensure_crypto_provider, map_reqwest_error};

/// Longest silence of the other side within a download.
const STALL: Duration = Duration::from_secs(30);

/// What to download and within which limits.
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    pub url: Url,
    pub policy: AddressPolicy,
    /// Validators of the previous answer; with them the server may answer
    /// "not modified".
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub max_bytes: u64,
    /// Limit for the whole download.
    pub timeout: Duration,
}

/// Why a download failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DownloadError {
    #[error("{0}")]
    Refused(String),
    #[error("the server could not be reached: {0}")]
    Unreachable(String),
    #[error("the download took too long")]
    Timeout,
    #[error("the server answered with HTTP status {0}{hint}", hint = status_hint(*.0))]
    Status(u16),
    #[error("the file is larger than {} MB", .max_bytes / (1024 * 1024))]
    TooLarge { max_bytes: u64 },
}

fn status_hint(status: u16) -> &'static str {
    match status {
        300..=399 => " (redirects are not followed; enter the final address)",
        401 | 403 => " (access denied)",
        404 | 410 => " (the file does not exist)",
        429 => " (too many requests)",
        _ => "",
    }
}

impl From<NotifyError> for DownloadError {
    fn from(e: NotifyError) -> Self {
        match e {
            NotifyError::Timeout => DownloadError::Timeout,
            NotifyError::InvalidConfig(m) => DownloadError::Refused(m),
            NotifyError::Unreachable(m) => DownloadError::Unreachable(m),
            NotifyError::Rejected { status, .. } => DownloadError::Status(status),
            e @ (NotifyError::Auth { .. } | NotifyError::RateLimited { .. }) => DownloadError::Refused(e.to_string()),
        }
    }
}

/// An answer whose body is read with [`Download::chunk`].
#[derive(Debug)]
pub struct Download {
    resp: reqwest::Response,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    received: u64,
    max_bytes: u64,
    deadline: Instant,
}

/// Request the file. `None` = not modified since the previous download.
pub async fn download(req: &DownloadRequest) -> Result<Option<Download>, DownloadError> {
    ensure_crypto_provider();
    let deadline = Instant::now() + req.timeout;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("ILIOS/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| DownloadError::Refused(format!("cannot build the HTTP client: {}", e.without_url())))?;
    let send = async {
        req.policy.check_url(&req.url).await?;
        let mut r = client.get(req.url.clone());
        if let Some(v) = &req.etag {
            r = r.header(IF_NONE_MATCH, v);
        }
        if let Some(v) = &req.last_modified {
            r = r.header(IF_MODIFIED_SINCE, v);
        }
        r.send().await.map_err(map_reqwest_error)
    };
    let resp = timeout_at(deadline.min(Instant::now() + STALL), send).await.map_err(|_| DownloadError::Timeout)??;
    let status = resp.status().as_u16();
    if status == 304 && (req.etag.is_some() || req.last_modified.is_some()) {
        return Ok(None);
    }
    if status != 200 {
        return Err(DownloadError::Status(status));
    }
    if resp.content_length().is_some_and(|n| n > req.max_bytes) {
        return Err(DownloadError::TooLarge { max_bytes: req.max_bytes });
    }
    let validator = |h: &HeaderMap, name| {
        h.get(name).and_then(|v: &reqwest::header::HeaderValue| v.to_str().ok()).filter(|v| v.len() <= 512).map(str::to_string)
    };
    let (etag, last_modified) = (validator(resp.headers(), ETAG), validator(resp.headers(), LAST_MODIFIED));
    Ok(Some(Download { resp, etag, last_modified, received: 0, max_bytes: req.max_bytes, deadline }))
}

impl Download {
    /// The next piece of the body, `None` at its end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, DownloadError> {
        let limit = self.deadline.min(Instant::now() + STALL);
        let c = timeout_at(limit, self.resp.chunk())
            .await
            .map_err(|_| DownloadError::Timeout)?
            .map_err(|e| DownloadError::from(map_reqwest_error(e)))?;
        let Some(c) = c else { return Ok(None) };
        self.received += c.len() as u64;
        if self.received > self.max_bytes {
            return Err(DownloadError::TooLarge { max_bytes: self.max_bytes });
        }
        Ok(Some(c.to_vec()))
    }

    /// The whole body.
    pub async fn bytes(mut self) -> Result<Vec<u8>, DownloadError> {
        let mut out = Vec::new();
        while let Some(c) = self.chunk().await? {
            out.extend_from_slice(&c);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::get;

    use super::*;

    async fn serve() -> String {
        let app = Router::new()
            .route(
                "/list",
                get(|h: HeaderMap| async move {
                    if h.get("if-none-match").is_some_and(|v| v == "\"v1\"") {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    ([("etag", "\"v1\"")], "192.0.2.1\n").into_response()
                }),
            )
            .route("/moved", get(|| async { Redirect::temporary("/list") }))
            .route("/secret-key/missing", get(|| async { (StatusCode::NOT_FOUND, "no secret-key here") }))
            // no Content-Length: the limit has to hold while reading
            .route(
                "/endless",
                get(|| async { Body::from_stream(futures::stream::repeat_with(|| Ok::<_, std::io::Error>(vec![b'x'; 4096]))) }),
            )
            .route(
                "/stuck",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    "late"
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        base
    }

    fn req(url: String) -> DownloadRequest {
        DownloadRequest {
            url: Url::parse(&url).unwrap(),
            policy: AddressPolicy::default(),
            etag: None,
            last_modified: None,
            max_bytes: 64 * 1024,
            timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn conditional_bounded_and_without_redirects() {
        let base = serve().await;
        let d = download(&req(format!("{base}/list"))).await.unwrap().expect("a body");
        let etag = d.etag.clone();
        assert_eq!((etag.as_deref(), d.bytes().await.unwrap()), (Some("\"v1\""), b"192.0.2.1\n".to_vec()));
        let again = DownloadRequest { etag, ..req(format!("{base}/list")) };
        assert!(download(&again).await.unwrap().is_none(), "not modified");

        assert_eq!(download(&req(format!("{base}/moved"))).await.unwrap_err(), DownloadError::Status(307));
        let e = download(&req(format!("{base}/secret-key/missing"))).await.unwrap_err();
        assert_eq!(e, DownloadError::Status(404));
        assert!(!e.to_string().contains("secret-key"), "{e}");

        let d = download(&req(format!("{base}/endless"))).await.unwrap().unwrap();
        assert_eq!(d.bytes().await.unwrap_err(), DownloadError::TooLarge { max_bytes: 64 * 1024 });
        let slow = DownloadRequest { timeout: Duration::from_millis(300), ..req(format!("{base}/stuck")) };
        assert_eq!(download(&slow).await.unwrap_err(), DownloadError::Timeout);
    }

    #[tokio::test]
    async fn the_address_policy_applies() {
        let base = serve().await;
        let deny = DownloadRequest { policy: AddressPolicy { allow_private_addresses: false }, ..req(format!("{base}/list")) };
        assert!(matches!(download(&deny).await, Err(DownloadError::Refused(_))));
        let meta = req("http://169.254.169.254/latest/meta-data/".into());
        assert!(matches!(download(&meta).await, Err(DownloadError::Refused(_))));
        let closed = req("http://127.0.0.1:1/secret-key".into());
        let e = download(&closed).await.unwrap_err().to_string();
        assert!(!e.contains("secret-key"), "{e}");
    }
}
