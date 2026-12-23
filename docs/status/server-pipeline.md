# PIPELINE — status

Work package PIPELINE in `crates/ilios-server`: event → detection → incident
pipeline, its REST API, remediation. Last update: 2026-12-17 (follow-ups: module switches, `set_status` reuse, full-suite run).

Files: `src/pipeline/{mod,hooks,runner,rule_store,incidents,timeline,vuln,remediation}.rs`,
`src/api/{incidents,rules,suppressions,threat_intel,vulnerabilities,remediation}.rs`,
`migrations/0010_pipeline.sql`, `tests/pipeline_{flow,api}.rs` + `tests/pipeline_common/mod.rs`.
Dependency added: `ilios-detect.workspace = true`.

## Summary

* Builds warning-free; `cargo clippy -p ilios-server --tests` reports nothing in PIPELINE files.
* Tests (PIPELINE): 7 unit tests (inside the 64 lib unit tests) + 9 integration tests
  (`pipeline_flow` 6, `pipeline_api` 3). All pass on **Windows** and **Linux (WSL)**.
* Full `cargo test -p ilios-server` (2026-12-17, run started 20:17 local), identical on Windows and Linux:
  lib 64/64, main 0/0, `ainotify_ai` 9/9, `ainotify_modules` 5/5, `ainotify_notify` 4/4,
  `integration` 18/18, `pipeline_api` 3/3, `pipeline_flow` 6/6, doctests 0 (3 ignored). No failures.
* `cargo tree -p ilios-server -e normal --prefix none` has no `aws-lc`, `openssl`, `native-tls`.
* Real run on Windows (dev config, database `ilios`) with the **real `ilios-agent`**: agent
  event → custom rule → incident; remediation `disable_agent` approved → the running agent was
  refused by the server (`PermissionDenied: agent is disabled`). Both processes stopped afterwards.

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| Rule store: seed/refresh built-in pack, never overwrite admin `enabled`/override | verified | `rules_crud_validation_hot_reload_and_dry_run` (re-seed keeps disabled flag), real run log `inserted=56` | migration 0010 adds `detection_rules.overridden`, `pack_hash`; unchanged built-ins are updated when the pack changes (version+1) |
| Hot reload on every rule/TI/suppression change | verified | custom rule fires without restart; disabled rule stops firing; suppression disable takes effect | engine keeps state of rules whose detection logic is unchanged |
| `hit_count` / `last_hit_at` for rules, suppressions, indicators | verified | flow tests | updated outside the incident transaction, sorted (lock order) |
| Engine runner off async threads, `tick` every `pipeline.tick_secs` (30) | verified (processing), implemented (tick) | all flow tests; `tick_once` is called by the ticker | `spawn_blocking`; ticks also run remediation housekeeping |
| Behaviour state persisted/restored | implemented, not verified | — | `pipeline_state` table, every `pipeline.behavior_persist_secs` (300); up to that much learning is lost on a crash/stop |
| Bounded queue, lag, overload behaviour, stats | verified (stats/lag), implemented (shedding) | `/pipeline/stats` asserted in tests and real run | see "Overload" |
| External detector hook `pipeline/hooks.rs` | verified | `threat_intel_and_external_detector_hits` (register, detection with `source=plugin`, identity filled from batch, unregister) | panics in a detector are caught and logged |
| Detections → incidents: persist all, suppression, race-safe grouping | verified | `concurrent_detections_with_one_key_create_one_incident` (16 concurrent → 1 incident, 16 detections, max severity) | `INSERT … ON CONFLICT (group_key) WHERE live DO NOTHING` + retry; deadlock/serialization retry |
| Attach: counters, time range, MITRE/tags union, escalate (never lower), event snapshots (cap `pipeline.incident_max_linked_events`=500), timeline, bus | verified | `bruteforce_lifecycle_escalation_sequence_and_reopen` | escalation via rule override to critical; reset to high does not lower |
| Resolved/closed + new hit → new incident | verified | same test | |
| Sequence rule → incident | verified | same test (`auth-success-after-failures`) | |
| Suppressions (stored `suppressed=true`, no incident) | verified | `suppression_records_detection_without_incident` | |
| Threat intel incl. bulk import with per-line results | verified | `threat_intel_and_external_detector_hits`, real run | |
| OSV import, matching on import and on inventory change, findings | verified | `osv_import_matches_inventory` (finding created; newer inventory → `fixed`) | |
| Incident API (list filters/sort, stats MTTA/MTTR, manual create, detail, PATCH, events, detections, timeline, comments, decisions, merge) | verified | `incident_api_filters_patch_comments_decisions_merge_rbac`, real run | per-field timeline + audit |
| Rules API (CRUD from YAML, diagnostics, enable/disable, validate, dry-run with limits, reset) | verified | `rules_crud_validation_hot_reload_and_dry_run`, real run | |
| Remediation catalog, policies, propose/approve/reject, server execution, manual tasks, AI rows, expiry | verified | `remediation_policy_approval_execution_and_manual_tasks`, real run | |
| WebSocket frame for a new incident; bus events | verified | flow test (cookie WS `incident_created`; `IncidentCreated`, `Escalated`) | |
| `module_manifests()` | verified | used by `/modules` (AI-NOTIFY registry) | `detect.*` + `core.incidents` + `core.remediation` |
| Module switches `modules.enabled` for `detect.rules` / `detect.threat_intel` (no restart) | verified | `detection_module_switches_apply_without_restart` (disabled → matching events produce no detection, `/modules` health `disabled`, `/pipeline/stats.modules`; re-enabled → detections again; audited) | `PATCH /modules/{id} {enabled}` calls `pipeline::reload_modules`; rules off = empty rule set (window state is dropped), TI off = empty indicator set |
| Module switches `detect.behavior` / `detect.vuln` | implemented, not verified | — | behaviour off: its detections are discarded (baselines keep learning); vuln off: no matching on import/inventory (advisories are still stored), switching on re-matches every agent from the stored inventory (creates/re-opens, never marks fixed) |
| `core.incidents`, `core.remediation` switches | not supported (by design) | test: `PATCH /modules/core.incidents` → 409 `toggle_not_supported` | always on |

## API notes for FRONTEND

All routes under `/api/v1`, permission guard on each, every state change audited.

* `{id}` of incident routes accepts UUID, `INC-000042` or `42`. Responses carry `number` and `ref`.
* `GET /incidents` filters: `status` (comma list, `live` = open,investigating,contained), `severity_min`,
  `system_id`, `agent_id`, `assignee_id`, `category` (comma list), `source`, `rule_id`, `q` (title/description/host/rule/number),
  `range|from|to` (activity overlap), `sort` = number|severity|title|status|confidence|event_count|last_event_at(default)|created_at, `order` asc|desc, `limit/offset`.
* `GET /incidents/stats?range=` → `{from,to,total,open_now,by_status,by_severity,by_category,by_system[{system_id,system_name,count}],mtta_secs{avg,median,samples},mttr_secs{…}}`; MTTA = first user status change/assignment, MTTR = `resolved_at - created_at`.
* `GET /incidents/{id}` adds `rule{…}`, `latest_analysis`, `counters{events_linked,detections,comments,analyses,remediations,remediations_open}`.
* `PATCH /incidents/{id}` fields: status, severity, assignee_id (null clears), title, description, tags, resolution, category. Reopening when another live incident has the same group key → 409 `live_incident_exists` (`details.incident_id`; merge instead). `resolved_at` set on resolved/closed/false_positive, `closed_at` on closed; both cleared on reopen.
* `GET /incidents/{id}/timeline?kind=a,b&limit=` (oldest first, default 1000, max 5000).
* `POST /incidents/{id}/comments {text}`; `POST /incidents/{id}/decisions {decision: true_positive|false_positive|benign|accepted_risk|escalate, note}`; `POST /incidents/{id}/merge {into_id}` (source closed, resolution "Merged into INC-…"; 409 `already_merged`).
* `GET /detections` filters: rule_id, system_id, agent_id, incident_id, suppressed, source, severity_min, range.
* Rules: list items have `kind`, `overridden`, `load_errors`; detail has `yaml`, `definition`, `builtin_yaml`. Validation errors: 422 `validation_failed`, `details.errors=[{line?,column?,message}]` (embedded `tests:` failures are reported too). `PUT` keeps the DB `enabled` flag (YAML `enabled` only at creation); id must match. DELETE built-in → 409 `builtin_rule`. **Additions:** `POST /rules/{id}/reset` (restore pack version), `GET /pipeline/stats` (rules:read).
* `POST /rules/test {yaml|rule_id, range|from|to, system_id?, agent_id?, limit?}` → `{events_scanned, truncated, detection_count, detections[≤1000], duration_ms}`; window ≤ `rules.test_max_range_days` (7), events ≤ `rules.test_max_events` (50 000), 60 s timeout.
* `POST /threat-indicators/import {kind, source, severity?, description?, expires_at?, values}` → `{total, imported, duplicates, invalid, skipped, results:[{line,value,status: imported|duplicate|invalid,message?,id?}]}`; ≤ 100 000 lines.
* `POST /vulnerabilities/advisories/import` body = OSV object or array → `{imported, findings_created, errors}`. `PATCH /vulnerabilities/findings/{id} {status: open|accepted|fixed}`.
* Remediation: `GET /remediation/catalog` (16 actions: `action_type,label,description,params_schema,os,risk,executor,requires_agent,requires_incident`); `GET /remediation/policies`, `PUT /remediation/policies/{action}` (settings:write; `require_approval:false` → 422). `POST /incidents/{id}/remediations {action_type, agent_id?, params, rationale}` → 201 row (`status` proposed or blocked_by_policy, `policy_decision`, `expires_at`). `POST /remediations/{id}/approve|reject {note?}` (remediation:approve). **Additions:** `GET /remediations/{id}`, `POST /remediations/{id}/result {status: succeeded|failed, note}` (remediation:propose; manual tasks only). Manual approvals return `status: approved`, `result{executor:"manual", executed_by_system:false, task_status:"pending", instructions:{<os>:[steps]}}`.

## Overload behaviour

Ingestion never waits for detection: a forwarder always drains the ingestion channel into an
internal queue bounded by **events** (`pipeline.max_queue_events`, default 500 000). When full,
whole batches are **shed**: they are stored (events table) but not evaluated by the engine.
Shedding is counted (`queue.batches_shed/events_shed`), logged as a warning at most once a
minute, and visible in `GET /pipeline/stats` together with `lag_ms_last/max` (enqueue → processing)
and `engine_ms_last`. Shedding was not provoked in a test.

## Limitations

* Behaviour baselines are saved periodically only (no shutdown hook); a stop loses ≤ 5 min of learning.
* After a merge, new detections of the merged incident's group key open a new incident (no alias).
* Manual remediation actions are operator tasks. Only the three host actions (`src/host_actions.rs`, off by default) are carried out by an agent.
* Automatic (approval-free) remediation is not supported; `max_auto_severity` must stay null.
* `disable_agent`/`revoke_agent` call `api::agents::set_status` (now `pub(crate)`), the same code as `POST /agents/{id}/disable|revoke`; the agent audit record does not carry the remediation id (the `remediation.execute` record does).
* Threshold extensions fire at doubling milestones (10, 20, 40 …), so later hits attach at those points.

## Requests to MASTER

1. Document in REST.md the additions above (`/pipeline/stats`, `/rules/{id}/reset`, `/remediations/{id}`, `/remediations/{id}/result`, `rule_id` filter) and that `PATCH /modules/{id} {enabled}` now works for `detect.*`.
2. Test harness (`tests/integration/common.rs`, SERVER-FOUNDATION): `TestDb::drop` ignores a failed `DROP DATABASE`. In my last runs two databases were left over (one from `pipeline_api::rules_crud_…` on Linux, one from a foundation users test on Windows), both idle afterwards; the cause was not identified. Suggest logging the error and retrying.
3. AI-NOTIFY timing assumption (not changed by me): `ainotify_ai::auto_analysis_verified_by_second_model` waits for `incidents.ai_status = 'verified'` and then immediately asserts the `ai_verification` timeline entry, but `ai_service/worker.rs` sets `ai_status` (≈ line 532) before it writes that timeline entry (≈ line 551) in a separate statement, so under load the assertion can run in between. Fix: wait for the timeline entry (or write both in one transaction). The earlier `remediation_proposals_follow_policy` flake was an immediate assert that the current test file already replaced with a 10 s wait.

DB hygiene: before my run I dropped 6 idle `ilios_test_%` databases created 19:57–20:05 local (before the run start); after it I dropped the 2 idle leftovers of my own run. 0 remain.

## Reproduce

```
cargo test -p ilios-server --test pipeline_flow --test pipeline_api
cargo test -p ilios-server
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-server
cargo clippy -p ilios-server --tests
cargo tree -p ilios-server -e normal --prefix none
```

Real run (Windows): `.\target\debug\ilios-server.exe --config data\dev-server\server.toml run`;
CA from `GET /api/v1/pki/ca` (`ca_pem` field); Windows `curl.exe --cacert ca.pem --ssl-no-revoke`.
Setup was already done on `ilios`, so an admin `pipeline-run` was created with
`ilios-server admin create-user` (password kept in the session scratchpad only). Steps run:
rules list/create/invalid (422 with lines), stats, catalog (13), system, TI import (1 imported,
1 invalid), manual incident, PATCH, comment, remediation proposal, stats (MTTA sample 1).
Then a real `ilios-agent` was enrolled with a bundle (temp state dir) into system
`pipeline-manual-run`; custom rule `manual-run-marker` (match `agent_start`) created INC-000002 from
the agent's start event (46 events processed, lag 0 ms); `disable_agent` policy enabled, proposed,
approved → `succeeded`, agent log `PermissionDenied: agent is disabled`; policy disabled again.
Left in the `ilios` DB: user `pipeline-run`, system `pipeline-manual-run` with the disabled agent,
rule `manual-run-marker`, indicator `192.0.2.200` (source manual-run), 2 incidents.

Nothing was installed in WSL.
