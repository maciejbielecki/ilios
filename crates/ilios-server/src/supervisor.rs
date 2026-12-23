//! Supervised background tasks.
//!
//! A task that must run as long as the server does is started with
//! [`Supervisor::spawn`]: when it panics or returns, it is started again
//! after a growing pause. A task that keeps failing ([`MAX_FAILURES`] times
//! within [`FAILURE_WINDOW`]) ends the server with an error, so that the
//! service manager starts a fresh process instead of leaving one that looks
//! alive and does nothing.
//!
//! Every task belongs to the running server: [`Supervisor::shutdown`] waits
//! for them, and dropping the [`AbortGuard`] of an aborted [`crate::App::run`]
//! stops them at once.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::FutureExt as _;
use serde::Serialize;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Failures within [`FAILURE_WINDOW`] after which the server gives up.
pub const MAX_FAILURES: usize = 6;
/// Period over which failures of one task are counted.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(600);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// What happened to one supervised task since the start of the process.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TaskStats {
    pub restarts: u64,
    pub last_failure_at: Option<DateTime<Utc>>,
    pub last_failure: String,
}

struct Inner {
    tasks: Mutex<JoinSet<()>>,
    stats: Mutex<BTreeMap<&'static str, TaskStats>>,
    /// Tasks finish their work and return.
    stop: CancellationToken,
    /// A task failed for good.
    fatal: CancellationToken,
    reason: Mutex<Option<String>>,
    first_backoff: Duration,
}

/// Handle to the supervised tasks (cheap to clone).
#[derive(Clone)]
pub struct Supervisor(Arc<Inner>);

impl std::fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Supervisor")
    }
}

impl Default for Supervisor {
    fn default() -> Self {
        Supervisor::with_backoff(Duration::from_secs(1))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Text of a panic payload.
pub fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    let s = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned());
    s.unwrap_or_else(|| "unknown panic".into()).chars().take(300).collect()
}

impl Supervisor {
    /// A supervisor whose first restart waits `first` (doubled up to a minute).
    pub fn with_backoff(first: Duration) -> Self {
        Supervisor(Arc::new(Inner {
            tasks: Mutex::new(JoinSet::new()),
            stats: Mutex::new(BTreeMap::new()),
            stop: CancellationToken::new(),
            fatal: CancellationToken::new(),
            reason: Mutex::new(None),
            first_backoff: first,
        }))
    }

    /// Cancelled when the tasks shall finish what they do and return.
    pub fn stop_token(&self) -> CancellationToken {
        self.0.stop.clone()
    }

    /// Run the future made by `make` for as long as the server runs.
    pub fn spawn<F, Fut>(&self, name: &'static str, mut make: F)
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        lock(&self.0.stats).entry(name).or_default();
        let inner = self.0.clone();
        let task = async move {
            let mut failures: VecDeque<Instant> = VecDeque::new();
            loop {
                let ended = AssertUnwindSafe(async { make().await }).catch_unwind().await;
                if inner.stop.is_cancelled() {
                    return;
                }
                let why = match ended {
                    Ok(()) => "ended unexpectedly".to_string(),
                    Err(p) => format!("panicked: {}", panic_text(p.as_ref())),
                };
                let now = Instant::now();
                failures.push_back(now);
                while failures.front().is_some_and(|t| now.duration_since(*t) > FAILURE_WINDOW) {
                    failures.pop_front();
                }
                {
                    let mut stats = lock(&inner.stats);
                    let s = stats.entry(name).or_default();
                    s.restarts += 1;
                    s.last_failure_at = Some(Utc::now());
                    s.last_failure = why.clone();
                }
                if failures.len() >= MAX_FAILURES {
                    let reason = format!("background task {name} failed {} times in a short time ({why})", failures.len());
                    tracing::error!("{reason}; stopping the server so that the service manager restarts it");
                    lock(&inner.reason).get_or_insert(reason);
                    inner.fatal.cancel();
                    return;
                }
                let pause = inner.first_backoff.saturating_mul(1 << (failures.len() - 1).min(16)).min(MAX_BACKOFF);
                tracing::error!(task = name, restart_in_ms = pause.as_millis() as u64, "background task {why}");
                tokio::select! {
                    _ = inner.stop.cancelled() => return,
                    _ = tokio::time::sleep(pause) => {}
                }
            }
        };
        lock(&self.0.tasks).spawn(task);
    }

    /// Restart counters by task name.
    pub fn stats(&self) -> BTreeMap<&'static str, TaskStats> {
        lock(&self.0.stats).clone()
    }

    /// End the server with an error.
    pub fn give_up(&self, reason: String) {
        tracing::error!("{reason}; stopping the server");
        lock(&self.0.reason).get_or_insert(reason);
        self.0.fatal.cancel();
    }

    /// Resolves with the reason once a task has failed for good.
    pub async fn failed(&self) -> String {
        self.0.fatal.cancelled().await;
        lock(&self.0.reason).clone().unwrap_or_default()
    }

    /// Ask every task to finish, wait up to `limit`, then abort the rest.
    pub async fn shutdown(&self, limit: Duration) {
        self.0.stop.cancel();
        let mut set = std::mem::take(&mut *lock(&self.0.tasks));
        let all = async { while set.join_next().await.is_some() {} };
        if tokio::time::timeout(limit, all).await.is_err() {
            tracing::warn!(tasks = set.len(), "background tasks did not finish within {} s and were stopped", limit.as_secs());
            set.shutdown().await;
        }
    }

    /// Stops every task when dropped (an aborted server must not keep working).
    pub fn abort_guard(&self) -> AbortGuard {
        AbortGuard(self.clone())
    }
}

/// See [`Supervisor::abort_guard`].
pub struct AbortGuard(Supervisor);

impl Drop for AbortGuard {
    fn drop(&mut self) {
        self.0.0.stop.cancel();
        lock(&self.0.0.tasks).abort_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn a_panicking_task_is_restarted_and_counted() {
        let s = Supervisor::with_backoff(Duration::from_millis(1));
        let n = Arc::new(AtomicU32::new(0));
        let (n2, stop) = (n.clone(), s.stop_token());
        s.spawn("t", move || {
            let (n, stop) = (n2.clone(), stop.clone());
            async move {
                match n.fetch_add(1, Ordering::SeqCst) {
                    0 => panic!("boom"),
                    1 => {} // returning is a failure as well
                    _ => stop.cancelled().await,
                }
            }
        });
        for _ in 0..200 {
            if n.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let st = s.stats();
        assert_eq!((n.load(Ordering::SeqCst), st["t"].restarts), (3, 2));
        assert_eq!(st["t"].last_failure, "ended unexpectedly");
        s.shutdown(Duration::from_secs(5)).await;
    }

    #[tokio::test]
    async fn repeated_failures_end_the_server() {
        let s = Supervisor::with_backoff(Duration::from_millis(1));
        s.spawn("broken", || async { panic!("always") });
        let why = tokio::time::timeout(Duration::from_secs(10), s.failed()).await.expect("gives up");
        assert!(why.contains("broken") && why.contains("always"), "{why}");
    }
}
