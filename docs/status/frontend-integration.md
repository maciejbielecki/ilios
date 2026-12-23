# FRONTEND-INTEGRATION — status

Scope: make every remaining UI page and control in `web/` work against the real `ilios-server` API (source of truth: the
handlers in `crates/ilios-server/src/api/*.rs` and the server status notes, not REST.md). Last update: 2026-12-18.

Live server used: `https://localhost:9443` (Windows, real agent `win-e2e`, real incident INC-000001), driven with
`pwsh scripts/e2e/api.ps1 -BaseUrl https://localhost:9443 -Dir data/e2e/win/client <METHOD> <path> [json]`.
Test fixtures are trimmed copies of real responses (`web/src/test/fixtures/{incidents,rules,reports,ai,integrations,modules}/`),
with host names replaced (DESKTOP-… → WIN-HOST-01, receiver hosts → `receiver.example.test`) and no secrets (secrets are
only ever the server's mask `********`).

How the work was done: the parent split the scope into three parallel parts: A = incidents, remediation, overview; B = rules,
reports, agent updates; C = AI, providers, integrations, modules. Part A finished with its own notes (kept verbatim below). Parts B
and C were stopped by a usage limit before they wrote notes. Their code, tests and fixtures were on disk and complete enough to pass
the gate. The B and C sections below come from that code and from the parent's own live re-checks on 2026-12-18.
Those sections cannot list each individual mismatch B and C fixed; they list what the pages do now and what was checked.

## Verification run (2026-12-18, Windows 10, Node 26)

```
cd web
npm run typecheck   # tsc -b --noEmit   -> 0 errors
npm run lint        # eslint .          -> 0 problems
npm test            # vitest run        -> 20 files, 114 tests passed
npm run build       # tsc -b && vite build -> dist built
```

New page tests (vitest + Testing Library, fake server from `src/test/harness.tsx` with real payload fixtures, real `AuthProvider`
with role permission sets mirrored from `crates/ilios-core/src/rbac.rs`):

| File | Tests |
|---|---|
| `pages/incidents/IncidentsPage.test.tsx` | 2 |
| `pages/incidents/IncidentDetailPage.test.tsx` | 4 |
| `pages/incidents/AiPanel.test.tsx` | 4 |
| `pages/incidents/RemediationPanel.test.tsx` | 5 |
| `pages/settings/RemediationTab.test.tsx` | 3 |
| `pages/rules/RulesPage.test.tsx` | 4 |
| `pages/rules/RuleEditorPage.test.tsx` | 5 |
| `pages/rules/IndicatorsPanel.test.tsx` | 5 |
| `pages/reports/ReportsPage.test.tsx` | 6 |
| `pages/settings/AgentUpdatesTab.test.tsx` | 3 |
| `pages/ai/AiCenterPage.test.tsx` | 5 |
| `pages/ai/ProvidersPage.test.tsx` | 6 |
| `pages/integrations/IntegrationsPage.test.tsx` | 5 |
| `pages/modules/ModulesPage.test.tsx` | 5 |

**No browser visual pass was done in this package.** Logging the in-app browser in to the live server needs the test admin's password.
The session's auto-permission mode blocked reading it, so no page was rendered against the live server in a browser. Everything below
marked "live" was checked through the API with the same request bodies the UI sends. Rendering was checked with tests built on real
payloads. MASTER's visual check on `http://localhost:5173` is still outstanding.

## Shared changes

* **Real-time** (`realtime/invalidation.ts`, `RealtimeProvider.tsx`): frames follow `bus.rs` `DomainEvent`.
  * `incident_updated`, `ai_analysis_completed`, `remediation_proposed` and `remediation_decided` now invalidate the whole `/incidents` prefix. Before, they invalidated `/incidents/<uuid>`, which missed detail pages keyed by `INC-000042`.
  * `notification_delivery` also refreshes `/notifications/channels`, so the last-delivery column stays current.
  * A `lagged` frame now refetches every query, because the client missed bus events.
  * These frames were not observed over a live WebSocket in this package (see "Not verified").
* **`components/ui.tsx` `Switch`**: the accessible name is now the label only, and the hint is announced as the description (`aria-labelledby`/`aria-describedby`). Before, the hint text was part of the name.
* **`src/test/harness.tsx`**: a fake server with a route table, recorded requests, the error envelope, a bare 404 for unknown routes, and role permission sets.

## Incidents, Overview (incident widgets), Settings → Remediation (part A)

Live server: `https://localhost:9443`, captured with `scripts/e2e/api.ps1` (admin session).

Test data created:
* manual incident INC-000002 "fi-a merge source", merged into INC-000003 and now closed
* manual incident INC-000003 "fi-a merge target", now `false_positive` through a `mark_false_positive` remediation
* remediation rows on both

Policies were restored (`mark_false_positive` is disabled again). INC-000001 was only read, apart from one analyze attempt that got 409 `ai_disabled`.

Fixtures are in `web/src/test/fixtures/incidents/*.json`, with a typed `index.ts`. Host and user names are neutralised (WIN-HOST-01, operator, admin).

### Incidents list (`IncidentsPage.tsx`)

Endpoints:
* `GET /incidents`, with `status`, `severity_min`, `system_id`, `agent_id`, `assignee_id`, `category`, `q`, `from`, `to`, `sort`, `order`, `limit`, `offset`
* `GET /incidents/stats?range=30d` (new)
* `GET /users?limit=500`, only with `users:manage`
* `POST /incidents`

Fixed:
1. List rows were typed as the full `Incident`, but the list returns `summary_json` only. A new `IncidentListItem` type has no description, rule or counters.
2. A KPI row now shows real `/incidents/stats` data: open now, new in 30 days, and MTTA/MTTR (median, average and sample count).
   * The stats shape was typed wrongly before: `mtta_secs` is `{avg, median, samples}`, `by_system` is an array, and there is an `open_now` field.
3. The category filter is an exact comma list on the server. It was presented as a search; the placeholder now says so.

Exercised live:
* the list with `q=fi-a&status=live&sort=number&order=asc`
* stats
* manual create (201 returns the full detail)

RBAC:
* The list needs `incidents:read`.
* Create needs `incidents:write`; the button is hidden otherwise.
* The assignee filter needs `/users`, which needs `users:manage`. Other roles get "Assigned to me" only.

### Incident detail (`IncidentDetailPage.tsx`, `IncidentTimeline.tsx`, `IncidentEvidence.tsx`)

Endpoints:
* `GET /incidents/{INC-…|uuid}`, `PATCH /incidents/{uuid}`
* `GET /incidents/{uuid}/timeline?limit=5000`
* `POST …/comments {text}`, `POST …/decisions {decision, note}`, `POST …/merge {into_id}`
* `GET …/events?limit=500`, `GET …/detections?limit=500`
* `GET /incidents?status=live` for merge targets

Fixed:
1. **`/incidents/{id}/events` shape.**
   * The UI expected `{event_id, event_ts, snapshot}`.
   * The server returns `{id, ts, added_at, agent_id, system_id, os, host, module, category, action, outcome, severity, message, data}`, with the snapshot in `data`. A new `IncidentEventRow` type matches it.
   * Before the fix, the panel rendered empty cells and the drawer got no id.
   * Panel titles now show "shown of total" (the server page limit is 500).
2. **Detail type.**
   * Added `group_key` and `counters`.
   * `rule` has `name: null` when the rule was deleted; the page shows "(deleted)" instead of a dead link.
   * `latest_analysis` is a reduced row (`LatestAnalysis`, which has `summary` and no `result`). It was typed as a full `AiAnalysis`.
3. **Detection rows** gained `system_name`, `agent_name` and `incident_ref`. Severity is always a string. A new Agent column shows the OS chip.
4. **Timeline.**
   * `TimelineEntry` has no `incident_id`; the field was removed.
   * Merge timeline entries now link the other incident (`into_id`/`into_ref`, `from_id`/`from_ref`).
   * The timeline and the decision panel share one query with `limit=5000`, the server maximum. Before, they used 500, while the server default is 1000.
5. **PATCH errors** were only a toast; they are now an inline alert. A 409 `live_incident_exists` links `details.incident_id` and tells the user to merge.
6. **Merged incidents** (`closed`, with resolution "Merged into INC-…") show a banner, and the merge control is hidden (the server would answer 409 `already_merged`). A successful merge navigates to the returned target, because `merge` returns the target's detail.
7. **Decision and merge errors** are shown inline. The decision toast says that a decision does not change the status.
8. **UUIDs for sub-resources.** All sub-resource requests and invalidations use the UUID, because the AI routes reject `INC-…` (see requests). They invalidate the `/incidents` prefix, since the detail may be keyed by `INC-…`.

Exercised live:
* GET by `INC-000001` and by UUID
* PATCH of status, severity and assignee (200), with timeline entries `status_change`, `severity_change` and `assignment`
* PATCH unassign (`assignee_id:null`)
* PATCH with a bogus status: 422 with `details.fields.status`
* comment (201) and decision `benign` (201)
* merge INC-000002 into INC-000003 (200, returns the target's detail); a second merge gave 409 `already_merged`
* reopening the merged source was accepted (200); it was closed again afterwards

**Not reproduced live:** 409 `live_incident_exists`. It needs a second live incident with the same group key, and reproducing it would have reopened INC-000001. It was checked against the handler code and a unit test.

RBAC, checked against the handler guards:
* Reading needs `incidents:read`.
* PATCH, comments, decisions and merge need `incidents:write` (analyst and above).
* Viewers get disabled selects and no edit, comment, decision or merge controls.

### AI panel (`AiPanel.tsx`)

Endpoints:
* `GET /incidents/{uuid}/analyses`: a bare array of up to 200 rows
* `POST /incidents/{uuid}/analyze {task, model_id?}`: 202 `{analysis_id, task, status:"queued"}`
* `GET /ai/status` and `GET /ai/models`: only with `ai:read` and `ai:analyze`

Fixed:
* **Row fields.** Analysis rows carry `injection_suspected` (at the top level), `requested_by_name`, `automatic` and `advisory`. Severity is a name or null.
* **Preflight from `/ai/status`.**
  * When `enabled:false`, the panel says so and disables "Analyze now".
  * When the chosen task is not in `routed_tasks` and no explicit model is picked, the panel explains this and disables the button.
* **Refusals.** Server refusals (`ai_disabled`, `no_route`, `queue_full`, 422) are shown inline with the server's message and a hint.
* **Model list.** Disabled and unavailable models are hidden.
* **Model picker.** It is hidden without `ai:read`: the analyze guard is `ai:analyze`, but `/ai/models` needs `ai:read`.

Exercised live:
* By part A: `POST /analyze` gave 409 `ai_disabled`, because the AI policy was disabled at that time.
* By the parent on 2026-12-18, after routing to a local mock: 202 queued, then the stored run. See the AI section.

### Remediation panel (`RemediationPanel.tsx`) and Settings → Remediation (`RemediationTab.tsx`)

Endpoints:
* `GET /incidents/{uuid}/remediations`
* `POST /incidents/{uuid}/remediations {action_type, agent_id?, params, rationale}`
* `GET /remediations?status=proposed|approved`
* `POST /remediations/{id}/approve|reject {note?}`
* `POST /remediations/{id}/result {status: succeeded|failed, note}` (was missing in the UI)
* `GET /remediation/catalog` (a bare array)
* `GET /remediation/policies`, `PUT /remediation/policies/{action}`

Fixed:
1. **Row type.**
   * Added `incident_ref`, `label`, `executor`, `risk`, `os_family`, `decided_by_name` and `expires_at`.
   * `result` is now typed for both cases: a server result, or a manual task with `instructions{os:[steps]}`, `task_status` and `outcome`.
   * `policy_decision` is now typed.
2. **Manual tasks were a dead end.**
   * Approving a manual action yields `status: approved` plus instructions, but the UI had no way to record the outcome.
   * Added "Record outcome" (needs `remediation:propose`) in the incident panel, and an "Open manual tasks" list in Settings.
   * Both show the per-OS instructions, target OS first with the OS chip, and state clearly that ILIOS does not execute them.
3. **Catalog.**
   * `os` is always an array. Added `executor`, `requires_agent` and `requires_incident`.
   * The propose dialog shows actions disabled by policy, or not available for the incident's OS, as disabled options.
   * A target agent is required only for `requires_agent` actions, and `agent_id` is sent only for those.
4. **Blocked proposals** show the policy's reason (`policy_decision.reason`). A `blocked_by_policy` answer to a proposal is reported as such.
5. **Approve results** are reported by outcome: manual task created, executed, or execution failed. 409 `invalid_state`, `expired` and `blocked_by_policy` are shown in the dialog.
6. **Policies.**
   * The server accepts only `enabled` and `allow_ai_proposal`, and refuses `require_approval:false` with 422.
   * The UI used to send all three fields and offered an "Approval required" switch that could only fail.
   * Now only the changed field is sent, and approval is shown as "required" (locked).
   * Actions without a stored policy show "no policy" instead of made-up defaults.
   * The target agent column has the OS chip.

Exercised live:
* catalog (13 actions) and policies
* proposals:
  * `block_ip` (manual): 201 `proposed`, with `expires_at` 72 h later
  * `add_threat_indicator` with its policy disabled: 201 `blocked_by_policy`, reason "the action is disabled by policy"
  * invalid params: 422 on `params.ip`
* manual flow:
  * approving the manual action gave `approved` with Windows instructions; approving again gave 409 `invalid_state`
  * recording result `succeeded` set the status to `succeeded`, with `result.outcome`; recording again gave 409 `invalid_state`
  * approving a blocked row gave 409 `invalid_state`
* PUT with `require_approval:false`: 422
* server action: enabled `mark_false_positive` and proposed it twice. One proposal was rejected (200 `rejected`). The other was approved and the server executed it (`succeeded`, `output.status = false_positive`). The policy was restored.

RBAC:
* List, catalog and policies need `remediation:read` (all roles).
* Proposing and recording an outcome need `remediation:propose` (analyst, operator, admin).
* Approve and reject need `remediation:approve` (admin only).
* Policy PUT needs `settings:write` (admin only).
* The Settings tab is visible with `remediation:read`.

### Overview (incident and detection widgets)

* `/dashboard/overview` and `/dashboard/timeseries?metric=incidents&group_by=severity` match the UI: `by_os` objects, `incidents.open`, `by_severity`, and `recent_incidents` as summary rows with `os_family`.
* `IncidentSummary` was made exact (no optional fields). No functional change was needed.
* Recent incidents without an agent show the host without an OS chip, because the server has no OS for incidents without an agent.

### Known limitations (part A)

* The linked events and detections lists show the first 500 rows (the server's page maximum) with "N of total". There is no paging inside the incident view.
* The category filter is free text, matched exactly on the server. There is no category catalog endpoint.
* Assignee choices need `users:manage` (`GET /users`). Other roles can only assign themselves.

## Detection Rules, suppressions, threat indicators, vulnerabilities (part B)

Pages: `pages/rules/RulesPage.tsx` (tabs: rules, suppressions, indicators, vulnerabilities), `RuleEditorPage.tsx`, `SuppressionsPanel.tsx`,
`IndicatorsPanel.tsx`, `VulnerabilitiesPanel.tsx`, `SourceBadge.tsx`.

What the pages show and which endpoints they call:
* **Rules list.**
  * Endpoints: `GET /rules`, `POST /rules/{id}/enable|disable`, and `GET /pipeline/stats` for the pipeline load (queue, lag, shed batches).
  * Columns: rule kind (single, sequence, threshold, …), source (built-in, custom, plugin), an "overridden" marker for edited built-ins, and the per-rule `load_errors`.
* **Rule editor.**
  * Endpoints: `GET /rules/{id}`, `POST /rules`, `PUT /rules/{id}`, `DELETE /rules/{id}`, `POST /rules/{id}/reset`, `POST /rules/validate`, and `POST /rules/test` with `{yaml|rule_id, range|from|to, system_id?, agent_id?, limit?}`.
  * The YAML is validated live on the server, about 0.7 s after typing stops.
  * Diagnostics arrive by two paths: validate answers 200 `{valid:false, errors:[{line, column, message}]}`, and save answers 422 `details.errors`. Both are shown as a list that jumps to the line, and the editor marks the lines.
  * Dry-run shows events scanned, whether the result was truncated, the detection count, the duration, and detections with host, agent and OS chip.
  * "Reset" appears only for overridden built-ins.
  * Deleting a built-in is refused by the server with 409 `builtin_rule`; the message is shown.
  * The new-rule template follows the `ilios-detect` YAML format.
* **Suppressions.** `GET/POST /suppressions`, `PATCH/DELETE /suppressions/{id}`, covering conditions, scope (rule, system, agent), expiry and hit counts.
* **Threat indicators.**
  * CRUD: `GET/POST /threat-indicators`, `PATCH/DELETE /threat-indicators/{id}`.
  * Bulk import: `POST /threat-indicators/import`, with per-line results (`imported`, `duplicate`, `invalid`, plus message) and the totals.
* **Vulnerabilities.**
  * `GET /vulnerabilities/advisories`, `POST /vulnerabilities/advisories/import` (an OSV object or array, giving `{imported, findings_created, errors}`).
  * `GET /vulnerabilities/findings`, `PATCH /vulnerabilities/findings/{id} {status}`, with the agent and OS chip on findings.

Live checks by the parent on 2026-12-18:
* **Validate.** `POST /rules/validate` with broken YAML returned 200 `valid:false` and `errors:[{line:6,column:1,message}]`. The editor handles this path and the 422 save path.
* **Dry-run.** `POST /rules/test {rule_id:"windows-powershell-encoded", range:"24h"}` found 53 real detections on the Windows agent's events.
* **Import.** `POST /threat-indicators/import` with one valid, one invalid and one repeated value gave 1 imported, 1 invalid ("invalid IP address") and 1 duplicate ("repeated in this import"), with per-line results. This matches the fixture and the UI. The test indicator was deleted afterwards.
* **List fields.** The `GET /rules` item fields match the type: `kind`, `overridden`, `load_errors`, `created_by`, and so on.
* **RBAC.** List, get, validate, test and stats need `rules:read`, so viewers can validate and dry-run. Create, replace, delete, enable, disable and reset need `rules:write`, and the UI hides them without it.

Fixture-only:
* The suppression and vulnerability panels, OSV import and finding status changes were checked against captured payloads, not re-run live by the parent.
* The 409 `builtin_rule`, reset and overridden flows were verified by part B before it stopped. Its notes were lost, so the parent did not re-run them.

## Reports (part B)

Pages: `pages/reports/ReportsPage.tsx`, `ReportViewPage.tsx`, `kinds.ts`, `download.ts`.

Endpoints:
* `GET /reports`
* `POST /reports {kind, params, title?, use_ai?, audience?}`:
  * `incident` needs `params.incident_id`
  * `system_summary` needs `params.system_id` and `range`
  * `security_overview` and `compliance_audit` need `range`
* `GET /reports/{id}`, `GET /reports/{id}?download=1` (file name from `Content-Disposition`), `DELETE /reports/{id}`
* `GET /ai/status`, used to explain whether an AI narrative is possible (`report` in `routed_tasks`)

What the pages show:
* The list shows kind, title, the AI model when an AI narrative was added, the author and the size.
* The report view renders the deterministic Markdown (tables, escaped cells), and labels the advisory AI section with its model.
* A 422 field error (for example `params.range`) is shown next to its field.

Live check by the parent: `POST /reports {kind:"security_overview", params:{range:"7d"}, use_ai:true}` gave 201, `ai_generated:true`, `ai_model:"fi-c-mock/mock-analyst"`. This report ("fi live AI overview") was left on the server for MASTER's visual check.

RBAC: reading needs `reports:read`; generate and delete need `reports:write`, which viewers lack (tested).

## Settings → Agent updates (part B)

Page: `pages/settings/AgentUpdatesTab.tsx`.

Endpoints:
* `GET /agent-updates`
* `POST /agent-updates`, multipart: `version`, `os`, `arch`, `package` (msi, deb, rpm or binary), optional `release_notes`, `file`
* `DELETE /agent-updates/{id}`

A duplicate upload gets 409, shown with the server's message.

Live: `GET /agent-updates` returned an empty list on 2026-12-18; part B's test upload had been removed. Upload and delete are covered by tests with the real response shape. **The parent did not re-run an upload live.**

## AI page and LLM Providers (part C)

Pages: `pages/ai/AiCenterPage.tsx`, `ProvidersPage.tsx`.

Endpoints:
* `GET /ai/status`: `enabled`, `local_only`, provider counts, `analyses_24h`, `routed_tasks`, `breakers`, `budget`, `queue`
* `GET/PUT /ai/policy`
* `GET /ai/routes`, `PUT /ai/routes/{task}`: the route rows carry `configured`, `usable`, `is_local` and the model and provider names
* `GET /ai/analyses`, `GET /ai/analyses/{id}`
* `GET /ai/provider-kinds`
* `GET/POST /ai/providers`, `PATCH/DELETE /ai/providers/{id}`
* `POST /ai/providers/{id}/test`, giving `{ok, detail, error_kind, latency_ms, models_found}`
* `POST /ai/providers/{id}/refresh-models`, giving `{found, added, marked_unavailable, models}`
* `GET/POST /ai/models`, `PATCH/DELETE /ai/models/{id}`

Behaviour:
* **Policy.** The body contains only the policy fields: `enabled`, `local_only`, `auto_analyze_min_severity`, `verify_min_severity`, `verify_with_different_model`, `max_events_per_prompt`, `daily_token_budget` (0 or empty is sent as `null`, meaning unlimited), and the `external`/`local` data policy flags (`allow_cmdline`, `allow_usernames`, `allow_ips`, `allow_hostnames`, `allow_file_paths`, `allow_raw`). Field errors are shown next to their fields.
* **Write-only secrets.**
  * The key is shown as "Configured (write-only)" from `has_api_key`. Extra headers are shown by name from `extra_header_names`.
  * PATCH sends only changed fields. `api_key` is sent only when typed, and as `""` only when the user ticks "remove".
* **Local-only mode.**
  * While it is on, test and refresh of non-local providers are disabled with "Blocked by local-only mode".
  * A 409 `local_only_mode`, or a 502 `provider_error`, is shown on the provider card with the server's message.
  * In routing, a primary model that is not local is flagged.
* **Analyses.** The list opens the stored run (result, meta, attempts, tokens, error).

Live, by the parent on 2026-12-18:
* **Mock LLM.** `scripts/e2e/mock-llm.mjs` was started on `127.0.0.1:18180`; provider `fi-c-mock` (local) points there.
* **Test and refresh.** Test gave `ok`, 2 models. Refresh gave `found:2, added:2, marked_unavailable:2`: the earlier mock's models are now unavailable.
* **Routes.** Six routes were re-pointed with the UI's route body to `mock-analyst`, and verification to `mock-verifier`. All answered `usable:true`.
* **Analyze-now.**
  * `POST /incidents/{uuid}/analyze {task:"classification"}` gave 202 `queued`.
  * `GET /ai/analyses/{id}` then showed a stored run with `error: "invalid model output: verdict must be one of true_positive, …"`. This is because MASTER's mock answers `verdict:"suspicious"` (see requests).
  * The UI shows such runs with their error.

Earlier, before the restart, part C exercised the following; details were not preserved:
* provider CRUD
* key set, keep and clear
* extra headers
* `local_only_mode` on `fi-c-external`

Provider `fi-c-external` (not local) still exists.

RBAC:
* Reading needs `ai:read`.
* Provider, model, route and policy writes need `ai:write` (operator and admin).
* Viewers see the policy read-only and get no write controls (tested).

## Notifications page (part C)

Page: `pages/integrations/IntegrationsPage.tsx`, with tabs for channels, policies and the delivery log.

Endpoints:
* `GET /notifications/channel-kinds`: real JSON schemas with `x-secret`/`writeOnly`, `x-order` and `x-multiline`
* `GET/POST /notifications/channels`, `PATCH/DELETE /notifications/channels/{id}`, `POST /notifications/channels/{id}/test`
* `GET/POST /notifications/policies`, `PATCH/DELETE /notifications/policies/{id}`
* `GET /notifications/deliveries?status=&channel_id=&trigger=&limit=&offset=`

Secrets (this corrects frontend.md assumption #12):
* The masked config carries `"********"` for each stored secret.
* The edit form starts secret fields empty, meaning "keep".
* The PATCH omits unchanged keys and untouched secrets, sends a typed secret, sends `null` to remove a stored value, and keeps the `"********"` entries of secret maps (webhook headers).

Triggers:
* The policy form offers the server's `POLICY_TRIGGERS`. `system_health` is not offered, since the server rejects it.
* `test` and `throttle_digest` appear only as delivery-log triggers.

Channel display:
* A test send shows ok or failed, `error_code`, the attempt count and the detail.
* The channel list shows `last_delivery_status` and `last_sent_at`.

Live, by the parent on 2026-12-18:
* **Receiver.** A local receiver ran on `127.0.0.1:18181`.
* **Test send.** `POST /notifications/channels/{fi-c-ntfy}/test` gave `{ok:true, attempts:1, detail:"message published"}`, and the receiver logged the POST to `/fi-c`.
* **Masked PATCH.** A PATCH with `access_token:"********"` kept the token: the response stayed masked and the following test still published.
* **Deliveries.** `GET /notifications/deliveries` returned the `test` row and a real automatic `incident_created` delivery for INC-000001. That delivery `failed` after 3 attempts because the old `e2e webhook` receiver on port 18080 is gone. It shows the failure path with real data. Rows carry `incident_ref` and `policy_name`.

RBAC: reading needs `integrations:read`; writes and test sends need `integrations:write`. Viewers get no add, test, edit or delete controls, and the enable switches are disabled (tested).

## Modules (part C, server modules and plugins part)

Page: `pages/modules/ModulesPage.tsx`, tab "Advanced" with "Server modules & plugins" and "Trusted signers". The "Agent modules" tab is from the earlier frontend team and was not regressed.

Endpoints:
* `GET /modules` (a bare array, with `health`, `source`, `signature_status`, `signer_name`, `running`, `toggle_supported`, `settings_supported` and `plugin`)
* `GET/PATCH /modules/{id}`, `DELETE /modules/{id}` (plugins only)
* `POST /modules/install` (multipart field `file`)
* `GET/POST /modules/signers`, `DELETE /modules/signers/{id}`

Behaviour:
* **Enable switch.**
  * It is disabled, with the reason, for modules the server refuses: `core.server` (`cannot_disable`), and `core.incidents` and `core.remediation` (`toggle_not_supported`).
  * It is also disabled for plugins without a verified signature (`signature_not_verified`).
  * Any 409 refusal is still shown in a banner with its code, message and `details.missing`/`required_by`.
* **Settings.** `ai.analysis` links to the AI policy; other modules show a settings dialog only when `settings_supported` is set.
* **Upload.** A rejected upload shows the server's field error. A new plugin shows its signature state and the note that it stays disabled.
* **Signers.** Managing signers needs `pki:manage`.

Live, by the parent on 2026-12-18:
* `GET /modules` returned 26 built-ins.
* `PATCH /modules/detect.vuln {enabled:false}` gave 200 (health `disabled`, "disabled by an operator"). It was re-enabled at once (200, `healthy`).
* `PATCH /modules/core.incidents {enabled:false}` gave 409 `toggle_not_supported`.
* **Server inconsistency found.** `GET /modules` still reports `toggle_supported:false` for `detect.*` (see requests).
  * The UI therefore allows the switch for built-in `detect.*` modules. A refusal would still appear from the 409.
  * The detail drawer's "Enable switch" row uses the same rule.

Plugin upload and signers were exercised by part C before it stopped; that live record was lost. They are covered by tests with real error shapes. The parent did not re-run them.

## Not verified

* **Browser rendering** against the live server. The in-app browser login was blocked; see above.
* **Live WebSocket refresh** of open pages: `incident_*`, `ai_analysis_completed`, `remediation_*` and `notification_delivery`. The mapping is unit-tested, and the frame names and payloads were checked against `bus.rs`.
* **409 `live_incident_exists`** live, for the reason given in part A.
* **A successful (`ok`) AI analysis** created during this package's live runs. The mock currently routed produces `invalid_output`, as described above.
* **Re-runs after the interruption.** The parent did not re-run these live after the interruption:
  * plugin upload and signer CRUD
  * agent-update upload
  * OSV import and finding status changes
  * suppression CRUD
  * rule create, reset and delete
* Network, Files, Databases and Applications explorer pages: outside this package; they were verified by the earlier frontend pass.

## Left running and left on the server

* **Mock processes** started by the parent, left running so AI and notifications stay usable for MASTER's visual check. Their PIDs are in `scratchpad/fi-mocks.pid`.
  * `node scripts/e2e/mock-llm.mjs 18180 <scratchpad>/fi-llm.jsonl`, PID 2892
  * `node <scratchpad>/fi-recv.mjs 18181`, PID 13700, a notification receiver
* **Server data:**
  * providers `fi-c-mock` (local) and `fi-c-external`, with AI routes pointing at `fi-c-mock`
  * channels `fi-c-ntfy`, `fi-c-webhook` and `e2e webhook`
  * report "fi live AI overview"
  * incidents INC-000002/3 and their remediation rows (part A)

## Requests to MASTER

1. **`toggle_supported` is wrong for `detect.*`.** `GET /api/v1/modules` returns `toggle_supported:false` for `detect.rules`, `detect.behavior`, `detect.threat_intel` and `detect.vuln`, yet `PATCH /api/v1/modules/detect.vuln {"enabled":false}` returns 200. Expected `toggle_supported:true` for them. Cause: `modules.rs:99` still uses `!is_pipeline_module(&id)`. The UI works around it; see `toggleBlockReason` in `ModulesPage.tsx`.
2. **The AI routes accept only a UUID.** `GET /incidents/{id}/analyses` and `POST /incidents/{id}/analyze` reject other forms, unlike every other incident route.
   * Request: `POST /api/v1/incidents/INC-000001/analyze {"task":"classification"}`.
   * Actual: 422 `validation_failed` ("UUID parsing failed").
   * Expected: 202, resolving `INC-…` and numbers like the other incident routes.
   * The UI always uses the UUID.
3. **Merged incidents can be reopened.** `PATCH {status:"open"}` on a merged incident returns 200, and the incident can then be merged again. Suggest 409 on reopening a merged incident.
4. **Assignee list for non-admins.** `GET /users` needs `users:manage`, so analysts and operators can only assign incidents to themselves. A minimal assignable-users list (`id`, `username`, `display_name`, guarded by `incidents:write`) is needed.
5. **`scripts/e2e/mock-llm.mjs` answers in a format the server rejects.** Its classification answer has `verdict:"suspicious"`, which the server rejects (`verdict` must be `true_positive|false_positive|benign|needs_review`). Every run through it ends with an `invalid model output` error. Its verifier answer (`agreement`, `verdict:"suspicious"`) probably has the same problem. Please align it with the `ilios-ai` output schema if it is meant to produce `ok` runs.
6. **REST.md** (owned by the other team) should document:
   * the `/incidents/{id}/events` row shape
   * `counters` and `latest_analysis` on the incident detail
   * the `/incidents/stats` shape
   * that `PUT /remediation/policies/{action}` takes only `enabled` and `allow_ai_proposal`
   * the 200 `{valid:false, errors[]}` answer of `/rules/validate`, as opposed to the 422 on save
   * the `/ai/status` fields (`routed_tasks`, `breakers`, `budget`, `queue`)
   * `toggle_supported` and `settings_supported` on modules
7. **A browser visual pass** of all pages on `http://localhost:5173` is still needed; this package could not log a browser in (see above).
