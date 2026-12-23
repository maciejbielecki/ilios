//! Engine runner: forwarder (ingestion channel → bounded internal queue, or
//! the table when that is full), worker (engine + external detectors on a
//! blocking thread → incidents), ticker (`Engine::tick`, behaviour
//! persistence, remediation expiry). See [`super::backlog`] for the durable
//! side. All of them are supervised and may be started again.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::Utc;
use ilios_core::{Event, EventCategory};
use ilios_detect::{DetectionSource, Engine};
use serde_json::Value;
use tokio::sync::mpsc;

use super::backlog::{self, Route};
use super::incidents::{self, Incoming};
use super::{Pipeline, hooks};
use crate::ingest::IngestedBatch;
use crate::state::AppState;

/// Interval of the check for rows that nobody evaluates.
const SELF_CHECK: Duration = Duration::from_secs(30);
/// Panics of the engine within one batch after which the behavioural
/// baselines are suspected too and start afresh.
const PANICS_BEFORE_BEHAVIOR_RESET: usize = 10;

struct Queued {
    at: Instant,
    batch: Arc<IngestedBatch>,
}

/// Spawn forwarder, worker, vulnerability matcher and ticker.
pub fn spawn(state: AppState, svc: Arc<Pipeline>, rx: mpsc::Receiver<Arc<IngestedBatch>>) {
    let (qtx, qrx) = mpsc::unbounded_channel();
    // a restarted task goes on with the same receiver
    let (rx, qrx) = (Arc::new(tokio::sync::Mutex::new(rx)), Arc::new(tokio::sync::Mutex::new(qrx)));
    let tasks = state.tasks.clone();
    {
        let (state, svc) = (state.clone(), svc.clone());
        tasks.spawn("pipeline.forwarder", move || forwarder(state.clone(), svc.clone(), rx.clone(), qtx.clone()));
    }
    {
        let (state, svc) = (state.clone(), svc.clone());
        tasks.spawn("pipeline.worker", move || worker(state.clone(), svc.clone(), qrx.clone()));
    }
    {
        let (state, svc) = (state.clone(), svc.clone());
        tasks.spawn("pipeline.vulnerabilities", move || super::vuln::matcher(state.clone(), svc.clone()));
    }
    tasks.spawn("pipeline.ticker", move || ticker(state.clone(), svc.clone()));
}

/// Always drains the ingestion channel (ingestion never waits on detection).
async fn forwarder(
    state: AppState,
    svc: Arc<Pipeline>,
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Arc<IngestedBatch>>>>,
    qtx: mpsc::UnboundedSender<Queued>,
) {
    let stop = state.tasks.stop_token();
    let mut rx = rx.lock().await;
    let mut last_warn: Option<Instant> = None;
    loop {
        let batch = tokio::select! {
            biased;
            b = rx.recv() => b,
            _ = stop.cancelled() => None,
        };
        let Some(batch) = batch else { return };
        forward(&state, &svc, batch, &qtx, &mut last_warn);
    }
}

fn forward(
    state: &AppState,
    svc: &Pipeline,
    batch: Arc<IngestedBatch>,
    qtx: &mpsc::UnboundedSender<Queued>,
    last_warn: &mut Option<Instant>,
) {
    let c = &svc.counters;
    let n = batch.events.len() as i64;
    let bytes = batch.bytes as i64;
    c.batches_received.fetch_add(1, Ordering::Relaxed);
    c.events_received.fetch_add(n as u64, Ordering::Relaxed);
    let max = state.settings.get_i64("pipeline.max_queue_events").max(1);
    let max_bytes = state.settings.get_i64("pipeline.max_queue_mb").max(1) * 1024 * 1024;
    let (queued, queued_bytes) = (c.queued_events.load(Ordering::Relaxed), c.queued_bytes.load(Ordering::Relaxed));
    let fits = queued <= 0 || (queued + n <= max && queued_bytes + bytes <= max_bytes);
    let id = batch.queue_id;
    let route = svc.gate.route(id, fits, || {
        c.queued_events.fetch_add(n, Ordering::Relaxed);
        c.queued_bytes.fetch_add(bytes, Ordering::Relaxed);
        c.queued_batches.fetch_add(1, Ordering::Relaxed);
        let _ = qtx.send(Queued { at: Instant::now(), batch });
    });
    match route {
        Route::Memory | Route::Done => {}
        Route::Table => {
            c.batches_deferred.fetch_add(1, Ordering::Relaxed);
            c.events_deferred.fetch_add(n as u64, Ordering::Relaxed);
            if !fits && last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                tracing::warn!(
                    queued_events = queued,
                    max_queue_events = max,
                    queued_mb = queued_bytes / 1024 / 1024,
                    "detection pipeline overloaded: events wait in the database and are evaluated later"
                );
                *last_warn = Some(Instant::now());
            }
        }
        // metric events only: no rule looks at them, plugins miss them
        Route::Lost => {
            c.batches_shed.fetch_add(1, Ordering::Relaxed);
            c.events_shed.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

async fn worker(state: AppState, svc: Arc<Pipeline>, qrx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Queued>>>) {
    let stop = state.tasks.stop_token();
    let mut qrx = qrx.lock().await;
    // batches from before the start, or the one a panicking worker had in hand
    svc.gate.catch_up();
    let mut checked = Instant::now();
    let mut limits_checked: Option<Instant> = None;
    loop {
        match qrx.try_recv() {
            Ok(q) => {
                from_memory(&state, &svc, q).await;
                continue;
            }
            Err(mpsc::error::TryRecvError::Disconnected) => return,
            Err(mpsc::error::TryRecvError::Empty) => {}
        }
        if stop.is_cancelled() {
            persist_behavior(&state, &svc).await;
            return;
        }
        if svc.gate.is_catching_up() {
            if limits_checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                if let Err(e) = backlog::enforce_limits(&state, &svc).await {
                    tracing::warn!("checking the limits of the detection backlog failed: {e}");
                }
                limits_checked = Some(Instant::now());
            }
            if let Err(e) = from_table(&state, &svc).await {
                tracing::warn!("reading the detection backlog failed, trying again: {e}");
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
            continue;
        }
        tokio::select! {
            biased;
            q = qrx.recv() => match q {
                Some(q) => from_memory(&state, &svc, q).await,
                None => return,
            },
            _ = stop.cancelled() => {}
            _ = svc.gate.wake.notified() => {}
            _ = tokio::time::sleep(SELF_CHECK.saturating_sub(checked.elapsed())) => {
                checked = Instant::now();
                match backlog::has_forgotten(&state).await {
                    Ok(true) => svc.gate.catch_up(),
                    Ok(false) => {}
                    Err(e) => tracing::warn!("checking the detection backlog failed: {e}"),
                }
            }
        }
    }
}

async fn from_memory(state: &AppState, svc: &Arc<Pipeline>, q: Queued) {
    let c = &svc.counters;
    let (n, bytes) = (q.batch.events.len() as i64, q.batch.bytes as i64);
    let _taken = OnDrop(|| {
        c.queued_events.fetch_sub(n, Ordering::Relaxed);
        c.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
        c.queued_batches.fetch_sub(1, Ordering::Relaxed);
    });
    lag(svc, q.at.elapsed().as_millis() as u64);
    evaluate(state, svc, q.batch).await;
}

/// Runs its closure when dropped, also when the task panics.
struct OnDrop<F: Fn()>(F);
impl<F: Fn()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

/// Evaluate some of the waiting batches (in order).
async fn from_table(state: &AppState, svc: &Arc<Pipeline>) -> Result<(), sqlx::Error> {
    let stop = state.tasks.stop_token();
    for e in backlog::next_entries(state, svc).await? {
        if stop.is_cancelled() {
            return Ok(());
        }
        let Some(batch) = backlog::load(state, svc, &e).await? else { continue };
        lag(svc, (Utc::now() - e.created_at).num_milliseconds().max(0) as u64);
        evaluate(state, svc, batch).await;
    }
    Ok(())
}

fn lag(svc: &Pipeline, ms: u64) {
    svc.counters.lag_ms_last.store(ms, Ordering::Relaxed);
    svc.counters.lag_ms_max.fetch_max(ms, Ordering::Relaxed);
}

/// Evaluate a batch, then remove its row. When the server stops before the
/// detections are stored, the row stays for the next start.
async fn evaluate(state: &AppState, svc: &Arc<Pipeline>, batch: Arc<IngestedBatch>) {
    let c = &svc.counters;
    let (n, id) = (batch.events.len() as u64, batch.queue_id);
    if process_batch(state, svc, batch).await.is_err() {
        return;
    }
    if let Some(id) = id
        && incidents::until_stored(state, || backlog::remove(state, svc, id)).await.is_err()
    {
        tracing::error!(batch = id, "an evaluated batch could not be removed from the detection queue; it is evaluated again");
    }
    c.batches_processed.fetch_add(1, Ordering::Relaxed);
    c.events_processed.fetch_add(n, Ordering::Relaxed);
    c.last_batch_at.store(Utc::now().timestamp_millis(), Ordering::Relaxed);
}

/// Lock the engine. After a panic elsewhere while it was locked, its open
/// windows cannot be trusted: they are dropped, rules and baselines stay.
pub fn lock_engine(engine: &Mutex<Engine>) -> MutexGuard<'_, Engine> {
    engine.lock().unwrap_or_else(|p| {
        engine.clear_poison();
        let mut e = p.into_inner();
        tracing::error!("the detection engine was interrupted by a panic; its open windows were reset");
        e.reset_state();
        e
    })
}

/// Evaluate events one by one; an event that makes the engine panic costs
/// only itself and the open windows.
fn run_engine(svc: &Pipeline, events: &[Event], behavior_on: bool) -> Vec<Incoming> {
    let mut order: Vec<&Event> = events.iter().filter(|e| e.category != EventCategory::Metric).collect();
    order.sort_by_key(|e| e.ts);
    let mut out: Vec<Incoming> = Vec::new();
    let mut panics = 0;
    let mut eng = lock_engine(&svc.engine);
    eng.arriving(Utc::now());
    for e in order {
        match std::panic::catch_unwind(AssertUnwindSafe(|| eng.process(e))) {
            Ok(dets) => out.extend(dets.into_iter().filter(|d| behavior_on || d.source != DetectionSource::Behavior).map(Incoming::engine)),
            Err(p) => {
                panics += 1;
                svc.counters.engine_panics.fetch_add(1, Ordering::Relaxed);
                tracing::error!(event_id = %e.id, "the detection engine panicked on an event: {}", crate::supervisor::panic_text(p.as_ref()));
                eng.reset_state();
                if panics == PANICS_BEFORE_BEHAVIOR_RESET {
                    tracing::error!("behavioural baselines are reset after repeated panics");
                    eng.reset_behavior();
                }
            }
        }
    }
    out
}

fn is_software_inventory(e: &Event) -> bool {
    e.category == EventCategory::Inventory && e.action == "software_inventory"
}

/// Run one batch through the engine and the external detectors, then the
/// incident stage. `Err`: the server stops and the detections are not all
/// stored yet.
pub async fn process_batch(state: &AppState, svc: &Arc<Pipeline>, batch: Arc<IngestedBatch>) -> Result<(), incidents::Stopped> {
    // inventory reports re-evaluate the agent's vulnerability findings
    if svc.switches.is_on("detect.vuln")
        && let Some(e) = batch.events.iter().rev().find(|e| is_software_inventory(e))
    {
        // events read from the table come without the package list
        let packages = e.fields.contains_key("packages").then(|| ilios_detect::InstalledPackage::from_event(e));
        svc.vuln.request(batch.agent_id, packages);
    }

    let reg = hooks::external_detectors(state);
    let (b, engine_svc) = (batch.clone(), svc.clone());
    let behavior_on = svc.switches.is_on("detect.behavior");
    let started = Instant::now();
    let res = tokio::task::spawn_blocking(move || {
        let mut out = run_engine(&engine_svc, &b.events, behavior_on);
        if !reg.is_empty() {
            for (name, dets) in hooks::run_all(&reg, &b) {
                out.extend(dets.into_iter().map(|d| Incoming::external(d, &name)));
            }
        }
        out
    })
    .await;
    svc.counters.engine_ms_last.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    let dets = match res {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("detection engine task failed: {e}");
            return if e.is_cancelled() { Err(incidents::Stopped) } else { Ok(()) };
        }
    };
    let ext = dets.iter().filter(|d| d.source == "plugin").count() as u64;
    svc.counters.external_detections.fetch_add(ext, Ordering::Relaxed);
    if dets.is_empty() {
        return Ok(());
    }
    incidents::handle(state, svc, Some(&batch), dets).await.map(|_| ())
}

async fn ticker(state: AppState, svc: Arc<Pipeline>) {
    let stop = state.tasks.stop_token();
    let mut last_persist = Instant::now();
    loop {
        let secs = state.settings.get_i64("pipeline.tick_secs").clamp(5, 600) as u64;
        let slept_at = Utc::now();
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
        }
        // the computer was suspended
        if (Utc::now() - slept_at).num_seconds() > secs as i64 + 60 {
            svc.interrupted.store(true, Ordering::Relaxed);
        }
        tick_once(&state, &svc).await;
        let persist_every = state.settings.get_i64("pipeline.behavior_persist_secs").max(30) as u64;
        if last_persist.elapsed() >= Duration::from_secs(persist_every) {
            persist_behavior(&state, &svc).await;
            last_persist = Instant::now();
        }
    }
}

/// One clock tick: absence detections and state expiry, then remediation
/// housekeeping.
pub async fn tick_once(state: &AppState, svc: &Arc<Pipeline>) {
    svc.counters.ticks.fetch_add(1, Ordering::Relaxed);
    let engine = svc.engine.clone();
    let now = Utc::now();
    // "nothing arrived in time" cannot be said while events are still waiting
    let waiting = svc.gate.is_catching_up();
    // nor right after a time in which none could arrive
    let interrupted = svc.interrupted.swap(false, Ordering::Relaxed);
    let dets = tokio::task::spawn_blocking(move || {
        let mut e = lock_engine(&engine);
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            if interrupted {
                e.resumed(now);
            }
            if waiting {
                e.expire(now);
                Vec::new()
            } else {
                e.tick(now)
            }
        }))
        .unwrap_or_else(|p| {
            tracing::error!("the clock tick of the detection engine panicked: {}", crate::supervisor::panic_text(p.as_ref()));
            e.reset_state();
            Vec::new()
        })
    })
    .await;
    match dets {
        Ok(d) if !d.is_empty() => {
            let behavior_on = svc.switches.is_on("detect.behavior");
            let inc: Vec<Incoming> =
                d.into_iter().filter(|d| behavior_on || d.source != DetectionSource::Behavior).map(Incoming::engine).collect();
            if incidents::handle(state, svc, None, inc).await.is_err() {
                tracing::error!("the server stopped before the detections of a clock tick were stored");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::error!("engine tick failed: {e}"),
    }
    if let Err(e) = super::remediation::housekeeping(state).await {
        tracing::warn!("remediation housekeeping failed: {e:#}");
        // most likely the database is away, and events are not accepted without it
        svc.interrupted.store(true, Ordering::Relaxed);
    }
}

const BEHAVIOR_KEY: &str = "behavior_state";

/// Save the behavioural baselines to `pipeline_state`.
pub async fn persist_behavior(state: &AppState, svc: &Arc<Pipeline>) {
    let engine = svc.engine.clone();
    let doc = tokio::task::spawn_blocking(move || {
        let e = lock_engine(&engine);
        let b = e.behavior()?;
        serde_json::to_value(b.export_state()).ok()
    })
    .await
    .ok()
    .flatten();
    let Some(doc) = doc else { return };
    let r = sqlx::query(
        "INSERT INTO pipeline_state (key, value, updated_at) VALUES ($1, $2, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(BEHAVIOR_KEY)
    .bind(&doc)
    .execute(&state.db_work)
    .await;
    if let Err(e) = r {
        tracing::warn!("saving behaviour baselines failed: {e}");
    }
}

/// Restore behavioural baselines saved by [`persist_behavior`].
pub async fn restore_behavior(state: &AppState, svc: &Arc<Pipeline>) {
    let v: Option<Value> =
        match sqlx::query_scalar("SELECT value FROM pipeline_state WHERE key = $1").bind(BEHAVIOR_KEY).fetch_optional(&state.db_work).await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("loading behaviour baselines failed: {e}");
                return;
            }
        };
    let Some(v) = v else { return };
    match serde_json::from_value::<ilios_detect::BehaviorState>(v) {
        Ok(s) => {
            if let Some(b) = lock_engine(&svc.engine).behavior_mut() {
                b.import_state(s);
                tracing::info!(entities = b.entity_count(), "behaviour baselines restored");
            }
        }
        Err(e) => tracing::warn!("stored behaviour baselines are unreadable and were ignored: {e}"),
    }
}
