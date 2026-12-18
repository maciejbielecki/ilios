//! Engine runner: forwarder (ingestion channel → bounded internal queue),
//! worker (engine + external detectors on a blocking thread → incidents),
//! ticker (`Engine::tick`, behaviour persistence, remediation expiry).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use chrono::Utc;
use ilios_core::{Event, EventCategory};
use ilios_detect::DetectionSource;
use serde_json::Value;
use tokio::sync::mpsc;

use super::incidents::{self, Incoming};
use super::{Pipeline, hooks};
use crate::ingest::IngestedBatch;
use crate::state::AppState;

struct Queued {
    at: Instant,
    batch: Arc<IngestedBatch>,
}

/// Spawn forwarder, worker and ticker.
pub fn spawn(state: AppState, svc: Arc<Pipeline>, rx: mpsc::Receiver<Arc<IngestedBatch>>) {
    let (qtx, qrx) = mpsc::unbounded_channel();
    tokio::spawn(forwarder(state.clone(), svc.clone(), rx, qtx));
    tokio::spawn(worker(state.clone(), svc.clone(), qrx));
    tokio::spawn(ticker(state, svc));
}

/// Always drains the ingestion channel (ingestion never waits on
/// detection); sheds batches when the internal queue is full.
async fn forwarder(state: AppState, svc: Arc<Pipeline>, mut rx: mpsc::Receiver<Arc<IngestedBatch>>, qtx: mpsc::UnboundedSender<Queued>) {
    let c = &svc.counters;
    let mut last_warn: Option<Instant> = None;
    let mut shed_since_warn = 0u64;
    while let Some(batch) = rx.recv().await {
        let n = batch.events.len() as i64;
        c.batches_received.fetch_add(1, Ordering::Relaxed);
        c.events_received.fetch_add(n as u64, Ordering::Relaxed);
        let max = state.settings.get_i64("pipeline.max_queue_events").max(1);
        let queued = c.queued_events.load(Ordering::Relaxed);
        if queued > 0 && queued + n > max {
            c.batches_shed.fetch_add(1, Ordering::Relaxed);
            c.events_shed.fetch_add(n as u64, Ordering::Relaxed);
            shed_since_warn += n as u64;
            if last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                tracing::warn!(
                    queued_events = queued,
                    max_queue_events = max,
                    events_shed = shed_since_warn,
                    "detection pipeline overloaded: batches are stored but not evaluated by the detection engine"
                );
                last_warn = Some(Instant::now());
                shed_since_warn = 0;
            }
            continue;
        }
        c.queued_events.fetch_add(n, Ordering::Relaxed);
        c.queued_batches.fetch_add(1, Ordering::Relaxed);
        if qtx.send(Queued { at: Instant::now(), batch }).is_err() {
            break;
        }
    }
}

async fn worker(state: AppState, svc: Arc<Pipeline>, mut qrx: mpsc::UnboundedReceiver<Queued>) {
    let c = &svc.counters;
    while let Some(q) = qrx.recv().await {
        if state.db.is_closed() {
            break;
        }
        let lag = q.at.elapsed().as_millis() as u64;
        c.lag_ms_last.store(lag, Ordering::Relaxed);
        c.lag_ms_max.fetch_max(lag, Ordering::Relaxed);
        let n = q.batch.events.len() as i64;
        process_batch(&state, &svc, q.batch).await;
        c.queued_events.fetch_sub(n, Ordering::Relaxed);
        c.queued_batches.fetch_sub(1, Ordering::Relaxed);
        c.batches_processed.fetch_add(1, Ordering::Relaxed);
        c.events_processed.fetch_add(n as u64, Ordering::Relaxed);
        c.last_batch_at.store(Utc::now().timestamp_millis(), Ordering::Relaxed);
    }
}

fn is_software_inventory(e: &Event) -> bool {
    e.category == EventCategory::Inventory && e.action == "software_inventory"
}

/// Run one batch through the engine and the external detectors, then the
/// incident stage. Errors are logged and counted; the pipeline continues.
pub async fn process_batch(state: &AppState, svc: &Arc<Pipeline>, batch: Arc<IngestedBatch>) {
    // inventory reports re-evaluate the agent's vulnerability findings
    let vuln_on = svc.switches.is_on("detect.vuln");
    for e in batch.events.iter().filter(|e| vuln_on && is_software_inventory(e)) {
        let pkgs = ilios_detect::InstalledPackage::from_event(e);
        let st = state.clone();
        let agent = batch.agent_id;
        tokio::spawn(async move {
            if let Err(err) = super::vuln::match_agent(&st, agent, Some(pkgs)).await {
                tracing::warn!(agent_id = %agent, "vulnerability matching failed: {err:#}");
            }
        });
    }

    let engine = svc.engine.clone();
    let reg = hooks::external_detectors(state);
    let b = batch.clone();
    let behavior_on = svc.switches.is_on("detect.behavior");
    let started = Instant::now();
    let res = tokio::task::spawn_blocking(move || {
        let mut out: Vec<Incoming> = Vec::new();
        {
            let mut order: Vec<&Event> = b.events.iter().filter(|e| e.category != EventCategory::Metric).collect();
            order.sort_by_key(|e| e.ts);
            if let Ok(mut eng) = engine.lock() {
                for e in order {
                    out.extend(
                        eng.process(e).into_iter().filter(|d| behavior_on || d.source != DetectionSource::Behavior).map(Incoming::engine),
                    );
                }
            }
        }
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
            return;
        }
    };
    let ext = dets.iter().filter(|d| d.source == "plugin").count() as u64;
    svc.counters.external_detections.fetch_add(ext, Ordering::Relaxed);
    if dets.is_empty() {
        return;
    }
    if let Err(e) = incidents::handle(state, svc, Some(&batch), dets).await {
        svc.counters.storage_errors.fetch_add(1, Ordering::Relaxed);
        tracing::error!(agent_id = %batch.agent_id, "storing detections failed: {e:#}");
    }
}

async fn ticker(state: AppState, svc: Arc<Pipeline>) {
    let mut last_persist = Instant::now();
    loop {
        let secs = state.settings.get_i64("pipeline.tick_secs").clamp(5, 600) as u64;
        tokio::time::sleep(Duration::from_secs(secs)).await;
        if state.db.is_closed() {
            break;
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
    let dets = tokio::task::spawn_blocking(move || engine.lock().map(|mut e| e.tick(now)).unwrap_or_default()).await;
    match dets {
        Ok(d) if !d.is_empty() => {
            let behavior_on = svc.switches.is_on("detect.behavior");
            let inc: Vec<Incoming> =
                d.into_iter().filter(|d| behavior_on || d.source != DetectionSource::Behavior).map(Incoming::engine).collect();
            if let Err(e) = incidents::handle(state, svc, None, inc).await {
                svc.counters.storage_errors.fetch_add(1, Ordering::Relaxed);
                tracing::error!("storing tick detections failed: {e:#}");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::error!("engine tick failed: {e}"),
    }
    if let Err(e) = super::remediation::housekeeping(state).await {
        tracing::warn!("remediation housekeeping failed: {e:#}");
    }
}

const BEHAVIOR_KEY: &str = "behavior_state";

/// Save the behavioural baselines to `pipeline_state`.
pub async fn persist_behavior(state: &AppState, svc: &Arc<Pipeline>) {
    let engine = svc.engine.clone();
    let doc = tokio::task::spawn_blocking(move || {
        let e = engine.lock().ok()?;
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
    .execute(&state.db)
    .await;
    if let Err(e) = r {
        tracing::warn!("saving behaviour baselines failed: {e}");
    }
}

/// Restore behavioural baselines saved by [`persist_behavior`].
pub async fn restore_behavior(state: &AppState, svc: &Arc<Pipeline>) {
    let v: Option<Value> =
        match sqlx::query_scalar("SELECT value FROM pipeline_state WHERE key = $1").bind(BEHAVIOR_KEY).fetch_optional(&state.db).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("loading behaviour baselines failed: {e}");
                return;
            }
        };
    let Some(v) = v else { return };
    match serde_json::from_value::<ilios_detect::BehaviorState>(v) {
        Ok(s) => {
            if let Ok(mut e) = svc.engine.lock()
                && let Some(b) = e.behavior_mut()
            {
                b.import_state(s);
                tracing::info!(entities = b.entity_count(), "behaviour baselines restored");
            }
        }
        Err(e) => tracing::warn!("stored behaviour baselines are unreadable and were ignored: {e}"),
    }
}
