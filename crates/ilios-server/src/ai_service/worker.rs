//! Analysis jobs: load the incident and its event snapshots, run the task,
//! store every attempt in `ai_analyses`, update the advisory incident
//! fields, write the timeline, propose remediations (policy permitting),
//! verify with a second model and publish `AiAnalysisCompleted`.
//!
//! What AI output may change on an incident (ARCHITECTURE.md "AI safety
//! rules"): `ai_status`, `ai_summary`, `potential_impact` and
//! `recommended_response` (only while empty or still holding the previous AI
//! text — rule-provided text is never overwritten) and `confidence`, by at
//! most ±[`MAX_CONFIDENCE_DELTA`] around the deterministic confidence. Status,
//! severity, assignment and closing are never touched. Only the verdict
//! tasks (classification, investigation) update the incident; other tasks
//! are stored and listed on the timeline.

use std::sync::Arc;

use futures::FutureExt as _;
use ilios_ai::{
    AiTask, AllowedAction, AnalysisInput, AnalysisOutput, AnalysisRun, AnalysisStatus, DetectionSummary, IncidentContext, LlmError,
    ModelRef, Route, Router, RouterConfig, RunMeta, SystemContext, TokenBudget, Verdict, VerificationOutput, combine,
};
use ilios_core::{Event, OsFamily, Severity};
use ilios_notify::Trigger;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sqlx::Row;
use tokio::sync::{Semaphore, mpsc};
use uuid::Uuid;

use super::{AiPolicy, AiService, Job};
use crate::audit::{self, ActorType, AuditEntry};
use crate::bus::DomainEvent;
use crate::notify_service::outbox;
use crate::pipeline::incidents::until_stored;
use crate::state::AppState;

/// Largest change AI output may make to an incident's confidence.
pub const MAX_CONFIDENCE_DELTA: f32 = 0.15;
/// Event snapshots loaded per incident (the analyzer selects from these).
pub const MAX_EVENTS_LOADED: i64 = 1000;

/// Tasks whose result updates the incident's advisory fields.
pub fn is_verdict_task(t: AiTask) -> bool {
    matches!(t, AiTask::Classification | AiTask::Investigation)
}

/// Analyses older than this are not caught up after a restart.
const REQUEUE_MAX_AGE_DAYS: i32 = 7;

/// Incidents left at `pending` by the previous process: their jobs were only
/// in memory. Must be called before new jobs can arrive.
pub async fn unfinished(state: &AppState) -> Result<Vec<(Uuid, bool)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, last_event_at > now() - make_interval(days => $1) AS recent FROM incidents WHERE ai_status = 'pending'
         ORDER BY severity DESC, last_event_at DESC",
    )
    .bind(REQUEUE_MAX_AGE_DAYS)
    .fetch_all(&state.db_work)
    .await?;
    rows.iter().map(|r| Ok((r.try_get("id")?, r.try_get("recent")?))).collect()
}

/// Queue the analyses of [`unfinished`] again. An incident for which that is
/// not possible any more (old, or AI analysis is off) gets a final status.
pub async fn requeue(state: &AppState, svc: &Arc<AiService>, incidents: Vec<(Uuid, bool)>) -> anyhow::Result<()> {
    if incidents.is_empty() {
        return Ok(());
    }
    let on = AiPolicy::load(&state.settings).enabled && super::analysis_module_enabled(state).await;
    let task = super::auto_task(svc).filter(|_| on);
    let (mut queued, mut given_up) = (0, 0);
    for (id, recent) in incidents {
        match task {
            Some(task) if recent => {
                if !svc.claim(id) {
                    continue; // the incident changed meanwhile and is queued already
                }
                let job = Job { analysis_id: Uuid::now_v7(), incident_id: id, task, model_id: None, requested_by: None, automatic: true };
                // waits for a free place: there may be more than the queue holds
                svc.jobs.send(job).await?;
                queued += 1;
            }
            _ => {
                failed_status(state, id, "none").await?;
                given_up += 1;
            }
        }
    }
    tracing::info!(queued, given_up, "AI analyses that the previous run of the server did not finish");
    Ok(())
}

/// Consume the job queue with bounded concurrency until the server stops.
pub async fn run_queue(state: AppState, svc: Arc<AiService>, rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Job>>>) {
    let stop = state.tasks.stop_token();
    let sem = Arc::new(Semaphore::new(super::MAX_CONCURRENT_JOBS));
    let mut rx = rx.lock().await;
    loop {
        let job = tokio::select! {
            _ = stop.cancelled() => return,
            job = rx.recv() => job,
        };
        let Some(job) = job else { return };
        let Ok(permit) = sem.clone().acquire_owned().await else { return };
        let (state, svc) = (state.clone(), svc.clone());
        tokio::spawn(async move {
            let error = match std::panic::AssertUnwindSafe(run_job(&state, &svc, &job)).catch_unwind().await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!("{e:#}")),
                Err(p) => Some(format!("panic: {}", crate::supervisor::panic_text(p.as_ref()))),
            };
            if let Some(e) = error {
                tracing::error!(incident = %job.incident_id, task = %job.task, "AI analysis job failed: {e}");
                if is_verdict_task(job.task)
                    && let Err(e) = failed_status(&state, job.incident_id, "failed").await
                {
                    tracing::warn!(incident = %job.incident_id, "status of the failed AI analysis not stored: {e}");
                }
            }
            drop(permit);
            if job.automatic && svc.release(job.incident_id) {
                // the incident changed (escalated) while it was analysed
                if let Err(e) = super::maybe_auto_analyze(&state, &svc, job.incident_id).await {
                    tracing::warn!(incident = %job.incident_id, "AI re-analysis not queued: {e:#}");
                }
            }
        });
    }
}

/// Final status of an incident without a new result. A failed re-run does not
/// hide an earlier successful analysis.
async fn failed_status(state: &AppState, incident: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE incidents SET ai_status = CASE WHEN EXISTS (SELECT 1 FROM ai_analyses WHERE incident_id = $1 AND status = 'ok'
                AND task IN ('classification', 'investigation')) THEN 'analyzed' ELSE $2 END
         WHERE id = $1 AND ai_status IN ('none', 'pending', 'failed', 'skipped')",
    )
    .bind(incident)
    .bind(status)
    .execute(&state.db)
    .await?;
    Ok(())
}

/// Incident facts used by a job.
pub struct IncidentData {
    pub id: Uuid,
    pub severity: Severity,
    pub confidence: f32,
    /// Deterministic confidence (highest detection confidence, else the
    /// incident's current confidence).
    pub base_confidence: f32,
    pub agent_id: Option<Uuid>,
    pub input: AnalysisInput,
}

/// Load the incident, its detections and event snapshots.
pub async fn load_incident(state: &AppState, id: Uuid) -> anyhow::Result<Option<IncidentData>> {
    let Some(r) = sqlx::query(
        "SELECT i.title, i.description, i.severity, i.confidence, i.category, i.status, i.first_event_at, i.last_event_at,
                i.event_count, i.agent_id, i.host, i.mitre, s.criticality, a.hostname, a.os_family
         FROM incidents i JOIN systems s ON s.id = i.system_id LEFT JOIN agents a ON a.id = i.agent_id
         WHERE i.id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Ok(None);
    };
    let severity = Severity::from_i16(r.try_get("severity")?);
    let confidence: f32 = r.try_get("confidence")?;
    let mitre: Vec<String> = r.try_get("mitre")?;
    let det_rows = sqlx::query(
        "SELECT rule_id, rule_name, severity, summary, confidence FROM detections
         WHERE incident_id = $1 AND NOT suppressed ORDER BY ts LIMIT 50",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    let mut base: Option<f32> = None;
    let mut detections = Vec::new();
    for d in det_rows {
        let c: f32 = d.try_get("confidence")?;
        base = Some(base.map_or(c, |b| b.max(c)));
        detections.push(DetectionSummary {
            rule_id: d.try_get("rule_id")?,
            rule_name: d.try_get("rule_name")?,
            severity: Severity::from_i16(d.try_get("severity")?),
            description: d.try_get("summary")?,
            mitre: mitre.clone(),
        });
    }
    let events: Vec<Event> =
        sqlx::query_scalar::<_, Value>("SELECT snapshot FROM incident_events WHERE incident_id = $1 ORDER BY event_ts LIMIT $2")
            .bind(id)
            .bind(MAX_EVENTS_LOADED)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Event>(v).ok())
            .collect();
    let hostname: Option<String> = r.try_get("hostname")?;
    let host: String = r.try_get("host")?;
    let os: Option<String> = r.try_get("os_family")?;
    let os = os.and_then(|o| match o.as_str() {
        "windows" => Some(OsFamily::Windows),
        "linux" => Some(OsFamily::Linux),
        _ => None,
    });
    let criticality = Severity::from_i16(r.try_get("criticality")?).as_str().to_string();
    let category: String = r.try_get("category")?;
    let event_count: i32 = r.try_get("event_count")?;
    let incident = IncidentContext {
        title: r.try_get("title")?,
        description: r.try_get("description")?,
        severity,
        category: (!category.is_empty()).then_some(category),
        status: Some(r.try_get("status")?),
        first_seen: Some(r.try_get("first_event_at")?),
        last_seen: Some(r.try_get("last_event_at")?),
        event_count: event_count.max(0) as u64,
        detections,
        systems: vec![SystemContext {
            hostname: hostname.filter(|h| !h.is_empty()).unwrap_or(host),
            os,
            roles: Vec::new(),
            criticality: Some(criticality),
        }],
    };
    Ok(Some(IncidentData {
        id,
        severity,
        confidence,
        base_confidence: base.unwrap_or(confidence),
        agent_id: r.try_get("agent_id")?,
        input: AnalysisInput { incident, events, allowed_actions: Vec::new() },
    }))
}

/// Remediation action types AI may propose: enabled policies with
/// `allow_ai_proposal`, but never host actions. Empty table = no proposals.
pub async fn allowed_actions(db: &sqlx::PgPool) -> anyhow::Result<Vec<AllowedAction>> {
    let types: Vec<String> =
        sqlx::query_scalar("SELECT action_type FROM remediation_policies WHERE enabled AND allow_ai_proposal ORDER BY action_type")
            .fetch_all(db)
            .await?;
    Ok(types
        .into_iter()
        .filter(|t| crate::host_actions::kind_of(t).is_none())
        .map(|t| {
            let description = crate::pipeline::remediation::action(&t)
                .map(|d| format!("{} — params (JSON Schema): {}", d.description, d.params_schema))
                .unwrap_or_default();
            AllowedAction { action_type: t, description }
        })
        .collect())
}

fn failed<T>(task: AiTask, e: LlmError) -> AnalysisRun<T> {
    AnalysisRun {
        task,
        status: match &e {
            LlmError::BlockedByPolicy(_) => AnalysisStatus::BlockedByPolicy,
            LlmError::InvalidOutput(_) => AnalysisStatus::InvalidOutput,
            _ => AnalysisStatus::Error,
        },
        output: None,
        error: Some(e),
        meta: RunMeta { task: Some(task), ..Default::default() },
        pseudonyms: Default::default(),
    }
}

/// A router that runs `task` on one specific model (on-demand override).
async fn override_router(
    state: &AppState,
    svc: &AiService,
    policy: &AiPolicy,
    task: AiTask,
    model_id: Uuid,
) -> Result<Arc<Router>, String> {
    let row = sqlx::query("SELECT provider_id, model, context_tokens, enabled FROM llm_models WHERE id = $1")
        .bind(model_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| format!("loading the model: {e}"))?
        .ok_or_else(|| "the requested model no longer exists".to_string())?;
    let enabled: bool = row.try_get("enabled").unwrap_or(false);
    if !enabled {
        return Err("the requested model is disabled".into());
    }
    let pid: Uuid = row.try_get("provider_id").map_err(|e| e.to_string())?;
    let provider = svc.router().provider(pid).ok_or_else(|| "the model's provider is disabled or not usable".to_string())?;
    let mut m = ModelRef::new(pid, row.try_get::<String, _>("model").map_err(|e| e.to_string())?);
    if let Some(c) = row.try_get::<Option<i32>, _>("context_tokens").ok().flatten().filter(|c| *c > 0) {
        m = m.with_context(c as u32);
    }
    let base = svc.router().route(task);
    let r = Router::new(RouterConfig { local_only: policy.local_only, ..RouterConfig::default() });
    r.upsert_provider(pid, provider);
    r.set_route(
        task,
        Route {
            model: m,
            fallbacks: Vec::new(),
            temperature: base.as_ref().map_or(0.1, |b| b.temperature),
            max_output_tokens: base.as_ref().map_or(1500, |b| b.max_output_tokens),
            enabled: true,
        },
    );
    r.set_token_budget(Some(svc.budget().clone() as Arc<dyn TokenBudget>));
    Ok(Arc::new(r))
}

/// Run one job end to end.
pub async fn run_job(state: &AppState, svc: &AiService, job: &Job) -> anyhow::Result<()> {
    let policy = AiPolicy::load(&state.settings);
    svc.sync_policy(&policy);
    let Some(mut inc) = load_incident(state, job.incident_id).await? else {
        return Ok(()); // incident deleted meanwhile
    };
    inc.input.allowed_actions = allowed_actions(&state.db).await?;
    let ctx = JobCtx { state, job, inc: &inc };

    if job.task == AiTask::Verification {
        return verify_latest(&ctx, svc, &policy).await;
    }

    let run = match job.model_id {
        Some(mid) => match override_router(state, svc, &policy, job.task, mid).await {
            Ok(r) => svc.analyzer(&policy, r).analyze(job.task, &inc.input).await,
            Err(msg) => failed(job.task, LlmError::Config(msg)),
        },
        None => svc.analyzer(&policy, svc.router().clone()).analyze(job.task, &inc.input).await,
    };
    let out = run.output_restored();
    let mut extra = Map::new();
    let mut new_conf = None;
    if let (Some(o), true) = (&out, is_verdict_task(job.task)) {
        let c = adjusted_confidence(inc.base_confidence, o);
        extra.insert("confidence_base".into(), json!(inc.base_confidence));
        extra.insert("confidence_applied".into(), json!(c));
        new_conf = Some(c);
    }
    let (verdict, sev, conf) = match &out {
        Some(o) => (Some(o.verdict.as_str()), Some(o.severity.as_i16()), Some(o.confidence)),
        None => (None, None, None),
    };
    ctx.insert_analysis(job.analysis_id, &run, &Map::new(), &extra, verdict, sev, conf).await?;

    let mut final_id = job.analysis_id;
    match &out {
        Some(o) => {
            if is_verdict_task(job.task) {
                ctx.apply_primary(o, new_conf.unwrap_or(inc.confidence)).await?;
            }
            ctx.timeline_for(&run, "ai_analysis", &primary_summary(&run, o), job.analysis_id).await;
            ctx.propose_remediations(&run, o, job.analysis_id).await?;
            if is_verdict_task(job.task) && policy.verify_applies(inc.severity) && svc.route_usable(AiTask::Verification) {
                let analyzer = svc.analyzer(&policy, svc.router().clone());
                final_id = ctx.verify(&analyzer, &policy, &run, o, job.analysis_id, Uuid::now_v7()).await?;
            }
        }
        None => {
            if is_verdict_task(job.task) {
                let s = if run.status == AnalysisStatus::BlockedByPolicy { "skipped" } else { "failed" };
                ctx.set_failed_status(s).await?;
            }
            let summary = format!(
                "AI {} {}: {}",
                job.task,
                run.status.as_str().replace('_', " "),
                run.error.as_ref().map(|e| e.to_string()).unwrap_or_default()
            );
            ctx.timeline_for(&run, "ai_analysis", &summary, job.analysis_id).await;
        }
    }
    ctx.completed(final_id).await
}

/// Verdict signal → bounded confidence adjustment around `base`.
pub fn adjusted_confidence(base: f32, o: &AnalysisOutput) -> f32 {
    let c = o.confidence.clamp(0.0, 1.0);
    let signal = match o.verdict {
        Verdict::TruePositive => c,
        Verdict::FalsePositive | Verdict::Benign => -c,
        Verdict::NeedsReview => 0.0,
    };
    (base + MAX_CONFIDENCE_DELTA * signal).clamp(0.0, 1.0)
}

fn primary_summary(run: &AnalysisRun<AnalysisOutput>, o: &AnalysisOutput) -> String {
    format!("AI {}: {} (confidence {:.2}) by {}", run.task, o.verdict.as_str().replace('_', " "), o.confidence, model_label(&run.meta))
}

fn model_label(m: &RunMeta) -> String {
    if m.model.is_empty() { "no model".into() } else { format!("{}/{}", m.provider_name, m.model) }
}

/// `recommended_response` text for a list of recommended actions.
pub fn response_text(actions: &[String]) -> String {
    actions.iter().map(|a| format!("- {}", a.trim())).collect::<Vec<_>>().join("\n")
}

struct JobCtx<'a> {
    state: &'a AppState,
    job: &'a Job,
    inc: &'a IncidentData,
}

impl JobCtx<'_> {
    /// Insert one `ai_analyses` row for `run`.
    #[allow(clippy::too_many_arguments)]
    async fn insert_analysis<T: Serialize + DeserializeOwned + Clone>(
        &self,
        id: Uuid,
        run: &AnalysisRun<T>,
        extra_result: &Map<String, Value>,
        extra_meta: &Map<String, Value>,
        verdict: Option<&str>,
        severity: Option<i16>,
        confidence: Option<f32>,
    ) -> anyhow::Result<()> {
        insert_analysis(
            &self.state.db,
            id,
            Some(self.inc.id),
            run,
            AnalysisFacts { requested_by: self.job.requested_by, automatic: self.job.automatic, verdict, severity, confidence },
            extra_result,
            extra_meta,
        )
        .await
    }

    async fn apply_primary(&self, o: &AnalysisOutput, confidence: f32) -> anyhow::Result<()> {
        // previous AI text, so a re-analysis may replace what an earlier analysis wrote
        let prev: Option<Value> = sqlx::query_scalar(
            "SELECT result FROM ai_analyses WHERE incident_id = $1 AND status = 'ok' AND task IN ('classification', 'investigation')
             AND id <> $2 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(self.inc.id)
        .bind(self.job.analysis_id)
        .fetch_optional(&self.state.db)
        .await?;
        let prev_impact = prev.as_ref().and_then(|p| p["potential_impact"].as_str().map(str::to_string));
        let prev_resp = prev.as_ref().and_then(|p| {
            p["recommended_actions"]
                .as_array()
                .map(|a| response_text(&a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>()))
        });
        sqlx::query(
            "UPDATE incidents SET ai_status = 'analyzed', ai_summary = $2,
                potential_impact = CASE WHEN potential_impact = '' OR potential_impact = $3 THEN $4 ELSE potential_impact END,
                recommended_response = CASE WHEN recommended_response = '' OR recommended_response = $5 THEN $6 ELSE recommended_response END,
                confidence = $7, updated_at = now()
             WHERE id = $1",
        )
        .bind(self.inc.id)
        .bind(&o.summary)
        .bind(prev_impact)
        .bind(&o.potential_impact)
        .bind(prev_resp)
        .bind(response_text(&o.recommended_actions))
        .bind(confidence)
        .execute(&self.state.db)
        .await?;
        Ok(())
    }

    /// Everything about the analysis is stored: tell people and the UI. An
    /// analysis is stored in several steps over minutes, so the intent of the
    /// notification follows the last of them instead of sharing a transaction.
    async fn completed(&self, analysis_id: Uuid) -> anyhow::Result<()> {
        until_stored(self.state, || async {
            let mut conn = self.state.db_work.acquire().await?;
            outbox::enqueue(&mut conn, Trigger::IncidentAiAnalyzed, self.inc.id, json!({})).await
        })
        .await?;
        self.state.bus.publish(DomainEvent::AiAnalysisCompleted { incident_id: self.inc.id, analysis_id });
        Ok(())
    }

    async fn set_failed_status(&self, status: &str) -> anyhow::Result<()> {
        Ok(failed_status(self.state, self.inc.id, status).await?)
    }

    async fn timeline_for<T>(&self, run: &AnalysisRun<T>, kind: &str, summary: &str, analysis_id: Uuid) {
        let data = json!({
            "analysis_id": analysis_id,
            "task": run.task.as_str(),
            "status": run.status.as_str(),
            "provider": run.meta.provider_name,
            "model": run.meta.model,
            "injection_suspected": run.meta.injection.suspected,
            "automatic": self.job.automatic,
        });
        let actor_id = run.meta.provider_id.map(|p| p.to_string());
        let name = if run.meta.model.is_empty() { "ai-service".to_string() } else { model_label(&run.meta) };
        timeline(&self.state.db, self.inc.id, kind, "ai", actor_id, &name, summary, data).await;
    }

    /// Insert AI remediation proposals allowed by `remediation_policies`.
    async fn propose_remediations(&self, run: &AnalysisRun<AnalysisOutput>, o: &AnalysisOutput, analysis_id: Uuid) -> anyhow::Result<()> {
        if o.proposed_remediations.is_empty() {
            return Ok(());
        }
        let model = model_label(&run.meta);
        for p in o.proposed_remediations.iter().take(ilios_ai::output::MAX_REMEDIATIONS) {
            let mut tx = self.state.db.begin().await?;
            // re-check the policy at insert time (it may have changed during the analysis)
            let allowed: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM remediation_policies WHERE action_type = $1 AND enabled AND allow_ai_proposal)",
            )
            .bind(&p.action_type)
            .fetch_one(&mut *tx)
            .await?;
            if !allowed || crate::host_actions::kind_of(&p.action_type).is_some() {
                tracing::info!(action = %p.action_type, "AI remediation proposal dropped: not allowed by remediation_policies");
                continue;
            }
            let id = Uuid::now_v7();
            let rationale: String = p.rationale.chars().take(4000).collect();
            // policy_decision stays empty: the remediation service validates the
            // parameters against the catalog and records the decision when it
            // sees RemediationProposed
            sqlx::query(
                "INSERT INTO remediation_actions (id, incident_id, action_type, agent_id, params, rationale, proposed_by_type, proposed_by, status)
                 VALUES ($1, $2, $3, $4, $5, $6, 'ai', $7, 'proposed')",
            )
            .bind(id)
            .bind(self.inc.id)
            .bind(&p.action_type)
            .bind(self.inc.agent_id)
            .bind(Value::Object(p.params.clone()))
            .bind(&rationale)
            .bind(&model)
            .execute(&mut *tx)
            .await?;
            audit::append(
                &mut tx,
                &AuditEntry::new("remediation.propose")
                    .actor(ActorType::Ai, run.meta.provider_id.map(|p| p.to_string()), model.clone())
                    .target("remediation", id)
                    .details(json!({ "incident_id": self.inc.id, "action_type": p.action_type, "analysis_id": analysis_id })),
            )
            .await?;
            outbox::enqueue(&mut tx, Trigger::RemediationPending, id, json!({})).await?;
            tx.commit().await?;
            timeline(
                &self.state.db,
                self.inc.id,
                "remediation_proposed",
                "ai",
                run.meta.provider_id.map(|p| p.to_string()),
                &model,
                &format!("AI proposed remediation {} (awaiting approval)", p.action_type),
                json!({ "remediation_id": id, "action_type": p.action_type, "analysis_id": analysis_id }),
            )
            .await;
            self.state.bus.publish(DomainEvent::RemediationProposed { remediation_id: id, incident_id: Some(self.inc.id) });
        }
        Ok(())
    }

    /// Verify `run` with the verification route; returns the verification's analysis id.
    async fn verify(
        &self,
        analyzer: &ilios_ai::Analyzer,
        policy: &AiPolicy,
        run: &AnalysisRun<AnalysisOutput>,
        primary: &AnalysisOutput,
        primary_id: Uuid,
        id: Uuid,
    ) -> anyhow::Result<Uuid> {
        let mut vrun = analyzer.verify(&self.inc.input, run, policy.verify_with_different_model).await;
        let mut same_model = !policy.verify_with_different_model;
        if policy.verify_with_different_model
            && vrun.status != AnalysisStatus::Ok
            && !vrun.meta.attempts.is_empty()
            && vrun.meta.attempts.iter().all(|a| a.outcome == "skipped_excluded")
        {
            // no different model is routed for verification: use the same one, and say so
            vrun = analyzer.verify(&self.inc.input, run, false).await;
            same_model = true;
        }
        let vout: Option<VerificationOutput> = vrun.output_restored();
        let mut extra = Map::new();
        extra.insert("primary_analysis_id".into(), json!(primary_id));
        extra.insert(
            "same_model_as_primary".into(),
            json!(same_model && vrun.meta.model == run.meta.model && vrun.meta.provider_id == run.meta.provider_id),
        );
        let consensus = vout.as_ref().map(|v| combine(primary, v));
        if let Some(c) = &consensus {
            extra.insert("agrees_with_primary".into(), json!(c.status == ilios_ai::ConsensusStatus::Verified));
            extra.insert("consensus".into(), serde_json::to_value(c).unwrap_or(Value::Null));
        }
        let meta_extra: Map<String, Value> =
            [("primary_analysis_id".to_string(), json!(primary_id)), ("same_model_fallback".to_string(), json!(same_model))]
                .into_iter()
                .collect();
        let (verdict, sev, conf) = match &vout {
            Some(v) => (Some(v.verdict.as_str()), v.severity.map(|s| s.as_i16()), Some(v.confidence)),
            None => (None, None, None),
        };
        self.insert_analysis(id, &vrun, &extra, &meta_extra, verdict, sev, conf).await?;
        match (&vout, &consensus) {
            (Some(v), Some(c)) => {
                let verified = c.status == ilios_ai::ConsensusStatus::Verified;
                // The timeline entry is written before the status flips, so anyone who
                // reacts to `ai_status` (UI, notifications, tests) already finds it.
                let summary = format!(
                    "AI verification by {}: {} ({} — verifier verdict {})",
                    model_label(&vrun.meta),
                    if verified { "verified" } else { "disputed" },
                    c.notes,
                    v.verdict.as_str().replace('_', " "),
                );
                self.timeline_for(&vrun, "ai_verification", &summary, id).await;
                if verified {
                    sqlx::query("UPDATE incidents SET ai_status = 'verified', updated_at = now() WHERE id = $1")
                        .bind(self.inc.id)
                        .execute(&self.state.db)
                        .await?;
                } else {
                    // disputed: the AI confidence adjustment is withdrawn
                    sqlx::query("UPDATE incidents SET ai_status = 'disputed', confidence = $2, updated_at = now() WHERE id = $1")
                        .bind(self.inc.id)
                        .bind(self.inc.base_confidence)
                        .execute(&self.state.db)
                        .await?;
                }
            }
            _ => {
                let summary = format!(
                    "AI verification {}: {}",
                    vrun.status.as_str().replace('_', " "),
                    vrun.error.as_ref().map(|e| e.to_string()).unwrap_or_default()
                );
                self.timeline_for(&vrun, "ai_verification", &summary, id).await;
            }
        }
        Ok(id)
    }
}

/// On-demand `verification` task: verify the latest successful verdict analysis.
async fn verify_latest(ctx: &JobCtx<'_>, svc: &AiService, policy: &AiPolicy) -> anyhow::Result<()> {
    let row = sqlx::query(
        "SELECT id, task, provider_id, provider_name, model, result FROM ai_analyses
         WHERE incident_id = $1 AND status = 'ok' AND task IN ('classification', 'investigation')
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(ctx.inc.id)
    .fetch_optional(&ctx.state.db)
    .await?;
    let primary = row.and_then(|r| {
        let mut result: Value = r.try_get("result").ok()?;
        if let Value::Object(m) = &mut result {
            m.remove("injection_suspected");
        }
        let out: AnalysisOutput = serde_json::from_value(result).ok()?;
        let task: AiTask = r.try_get::<String, _>("task").ok()?.parse().ok()?;
        let meta = RunMeta {
            task: Some(task),
            provider_id: r.try_get("provider_id").ok()?,
            provider_name: r.try_get("provider_name").ok()?,
            model: r.try_get("model").ok()?,
            ..Default::default()
        };
        let id: Uuid = r.try_get("id").ok()?;
        Some((id, AnalysisRun { task, status: AnalysisStatus::Ok, output: Some(out), error: None, meta, pseudonyms: Default::default() }))
    });
    let Some((pid, prun)) = primary else {
        let run: AnalysisRun<VerificationOutput> =
            failed(AiTask::Verification, LlmError::Config("no successful classification or investigation to verify".into()));
        ctx.insert_analysis(ctx.job.analysis_id, &run, &Map::new(), &Map::new(), None, None, None).await?;
        ctx.timeline_for(&run, "ai_verification", "AI verification not possible: no successful analysis to verify", ctx.job.analysis_id)
            .await;
        return ctx.completed(ctx.job.analysis_id).await;
    };
    let Some(pout) = prun.output.clone() else { return Ok(()) };
    let router = match ctx.job.model_id {
        Some(mid) => match override_router(ctx.state, svc, policy, AiTask::Verification, mid).await {
            Ok(r) => r,
            Err(msg) => {
                let run: AnalysisRun<VerificationOutput> = failed(AiTask::Verification, LlmError::Config(msg));
                ctx.insert_analysis(ctx.job.analysis_id, &run, &Map::new(), &Map::new(), None, None, None).await?;
                return ctx.completed(ctx.job.analysis_id).await;
            }
        },
        None => svc.router().clone(),
    };
    let analyzer = svc.analyzer(policy, router);
    let id = ctx.verify(&analyzer, policy, &prun, &pout, pid, ctx.job.analysis_id).await?;
    ctx.completed(id).await
}

/// Facts stored next to a run.
pub struct AnalysisFacts<'a> {
    pub requested_by: Option<Uuid>,
    pub automatic: bool,
    pub verdict: Option<&'a str>,
    pub severity: Option<i16>,
    pub confidence: Option<f32>,
}

/// Insert one `ai_analyses` row. `result` holds the de-pseudonymized output
/// (for display) plus `injection_suspected`; `request_meta` holds what was
/// sent (never secrets or real values of pseudonymized data).
pub async fn insert_analysis<T: Serialize + DeserializeOwned + Clone>(
    db: &sqlx::PgPool,
    id: Uuid,
    incident_id: Option<Uuid>,
    run: &AnalysisRun<T>,
    facts: AnalysisFacts<'_>,
    extra_result: &Map<String, Value>,
    extra_meta: &Map<String, Value>,
) -> anyhow::Result<()> {
    let injection = run.meta.injection.suspected;
    let mut result = match run.output_restored().and_then(|o| serde_json::to_value(o).ok()) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    result.insert("injection_suspected".into(), json!(injection));
    for (k, v) in extra_result {
        result.insert(k.clone(), v.clone());
    }
    let mut meta = match run.request_meta() {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    meta.insert("injection_suspected".into(), json!(injection));
    meta.insert("redaction_summary".into(), serde_json::to_value(run.meta.redactions).unwrap_or(Value::Null));
    meta.insert("trigger".into(), json!(if facts.automatic { "automatic" } else { "on_demand" }));
    for (k, v) in extra_meta {
        meta.insert(k.clone(), v.clone());
    }
    let error: String = run.error.as_ref().map(|e| e.to_string()).unwrap_or_default().chars().take(2000).collect();
    let tok = |v: Option<u32>| v.map(|n| n.min(i32::MAX as u32) as i32);
    sqlx::query(
        "INSERT INTO ai_analyses (id, incident_id, task, provider_id, provider_name, model, status, result, verdict, severity,
                                  confidence, request_meta, error, prompt_tokens, completion_tokens, duration_ms, requested_by)
         VALUES ($1, (SELECT id FROM incidents WHERE id = $2), $3, (SELECT id FROM llm_providers WHERE id = $4), $5, $6, $7, $8, $9, $10,
                 $11, $12, $13, $14, $15, $16, (SELECT id FROM users WHERE id = $17))",
    )
    .bind(id)
    .bind(incident_id)
    .bind(run.task.as_str())
    .bind(run.meta.provider_id)
    .bind(&run.meta.provider_name)
    .bind(&run.meta.model)
    .bind(run.status.as_str())
    .bind(Value::Object(result))
    .bind(facts.verdict)
    .bind(facts.severity)
    .bind(facts.confidence.map(|c| c.clamp(0.0, 1.0)))
    .bind(Value::Object(meta))
    .bind(error)
    .bind(tok(run.meta.usage.prompt_tokens))
    .bind(tok(run.meta.usage.completion_tokens))
    .bind(i32::try_from(run.meta.duration_ms).unwrap_or(i32::MAX))
    .bind(facts.requested_by)
    .execute(db)
    .await?;
    Ok(())
}

/// Append an `incident_timeline` row (best effort: the incident may have been deleted).
#[allow(clippy::too_many_arguments)]
pub async fn timeline(
    db: &sqlx::PgPool,
    incident: Uuid,
    kind: &str,
    actor_type: &str,
    actor_id: Option<String>,
    actor_name: &str,
    summary: &str,
    data: Value,
) {
    let summary: String = summary.chars().take(1000).collect();
    let r = sqlx::query(
        "INSERT INTO incident_timeline (incident_id, kind, actor_type, actor_id, actor_name, summary, data)
         SELECT $1, $2, $3, $4, $5, $6, $7 WHERE EXISTS (SELECT 1 FROM incidents WHERE id = $1)",
    )
    .bind(incident)
    .bind(kind)
    .bind(actor_type)
    .bind(actor_id)
    .bind(actor_name)
    .bind(summary)
    .bind(data)
    .execute(db)
    .await;
    if let Err(e) = r {
        tracing::warn!(incident = %incident, kind, "timeline entry not written: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(v: Verdict, c: f32) -> AnalysisOutput {
        serde_json::from_value(json!({
            "verdict": v.as_str(), "severity": "high", "confidence": c, "summary": "s", "potential_impact": "",
            "recommended_actions": [], "reasoning": "", "mitre": [], "false_positive_likelihood": 0.0,
            "proposed_remediations": [], "dropped_remediations": 0, "dropped_mitre": 0
        }))
        .unwrap()
    }

    #[test]
    fn confidence_is_bounded() {
        assert!((adjusted_confidence(0.5, &out(Verdict::TruePositive, 1.0)) - 0.65).abs() < 1e-6);
        assert!((adjusted_confidence(0.5, &out(Verdict::Benign, 1.0)) - 0.35).abs() < 1e-6);
        assert!((adjusted_confidence(0.5, &out(Verdict::NeedsReview, 1.0)) - 0.5).abs() < 1e-6);
        assert_eq!(adjusted_confidence(0.95, &out(Verdict::TruePositive, 1.0)), 1.0);
        assert_eq!(response_text(&["a".into(), " b ".into()]), "- a\n- b");
    }
}
