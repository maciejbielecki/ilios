# SERVER AI-NOTIFY: status

This package wires `ilios-ai`, `ilios-notify` and `ilios-plugin` into `crates/ilios-server`. It covers AI analysis, notifications, the module/plugin registry and reports. Last update: 2026-12-17.

## Summary

* **Code.** It lives in `src/ai_service/`, `src/notify_service/`, `src/plugins/` and `src/api/{ai,notifications,modules,reports}.rs`. No migration was needed: `0001_init.sql` already has every table.
* **Build.** `cargo build`/`test -p ilios-server` builds with no warnings on Windows (`x86_64-pc-windows-gnu`) and on Linux (WSL).
* **Tests.** There are 18 AI-NOTIFY integration tests, split across `tests/ainotify_ai.rs` (9), `tests/ainotify_notify.rs` (4) and `tests/ainotify_modules.rs` (5). The crate also has 64 unit tests in total, one of them `ai_service::worker::tests::confidence_is_bounded`.
  * All 18 integration tests pass on Windows and on Linux.
  * They run against real PostgreSQL 18. Each test gets its own `ilios_test_<random>` database.
  * The LLMs (OpenAI-compatible) and notification receivers (webhook, ntfy) are mocks running in the test process on ephemeral ports.
  * The full crate suite has one failure on both OSes, and it is not in this package: the foundation test `integration::rbac::unknown_routes_and_missing_resources` still expects `/incidents` to be unrouted (see Requests to MASTER).
* **TLS dependencies.** `cargo tree -p ilios-server -e normal --prefix none` shows no `aws-lc*`, `openssl*` or `native-tls`. Checked for the Windows host target and for `--target x86_64-unknown-linux-gnu`. Only `openssl-probe` appears (documented exception) and `ring`.
* **Manual run.** Done on Windows, with real binary and HTTPS. See "Manual run".

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| AI providers CRUD, secrets sealed (`SecretBox`, AAD `ai_providers.*:<id>`), write-only | verified | `provider_crud_secrets_test_and_models` | Responses carry `has_api_key`, `has_extra_headers`, `extra_header_names`. `api_key: ""` clears the key. Secrets never appear in responses, audit details or errors (checked in the test and in the manual run). |
| Provider kinds, test, refresh-models, manual models | verified | same test, plus the manual run | Refresh returns `{found, added, marked_unavailable, models}`. A failure returns 502 `provider_error`. |
| Routes per task, policy (settings), status | verified | `routes_policy_and_status` | The `ai.analysis` module settings are the same AI policy. |
| Hot-reloaded router (providers/models/routes/policy) | verified | every AI test changes config through the API and then analyses | |
| Bus worker: bounded queue (256), 2 concurrent jobs, per-incident de-duplication | verified (dedup/queue indirectly) | auto-analysis tests; `on_demand_analysis_rules` | A full queue gives 503 `queue_full`. Queue saturation itself is not tested. |
| Every attempt stored in `ai_analyses` (status, model, attempts, tokens, duration, redactions, injection flag) | verified | `invalid_output_leaves_incident_untouched`, auto-analysis tests | |
| Incident advisory update (ai_status, ai_summary, impact/response, bounded confidence ±0.15) | verified | `auto_analysis_verified_by_second_model` | Impact and response are only filled when empty or still the previous AI text. Humans' edits win. |
| Verification by a different model, verified/disputed | verified | `auto_analysis_verified_by_second_model`, `verification_disagreement_marks_disputed` | If the only usable model is the primary one, verification falls back to it and records this in meta. `disputed` resets confidence to its base value. |
| `invalid_output` handling | verified | `invalid_output_leaves_incident_untouched` | |
| Local-only mode never contacts non-local providers | verified | `local_only_never_contacts_external_provider` | The external mock sees zero requests. Runs are stored as `blocked_by_policy`. Test and refresh of a non-local provider return 409 `local_only_mode`. |
| Prompt-injection resistance | verified | `prompt_injection_does_not_change_behaviour` | The event text cannot add actions, change status or approve anything. The flag is recorded. |
| AI remediation proposals restricted to `remediation_policies` (`enabled AND allow_ai_proposal`) | verified | `remediation_proposals_follow_policy` | Also covers the empty-table case. Rows are inserted as `proposed_by_type='ai'`, `status='proposed'` and an empty `policy_decision`. PIPELINE's watcher validates them. AI never approves or executes. |
| `POST /incidents/{id}/analyze` returns 202 `{analysis_id, task, status}`, `GET /incidents/{id}/analyses` | verified | `on_demand_analysis_rules` | Errors: 404, 409 `ai_disabled`, 422 task, 409 `no_route`, 503 `queue_full`. |
| Daily token budget | implemented, not verified | — | `daily_token_budget` in the policy is enforced by the router's `TokenBudget`. |
| Notification channel kinds, CRUD with validate/merge/mask/encrypt | verified | `channel_crud_masks_and_preserves_secrets` | PATCH: `"********"` keeps a secret, `null` removes it, and an empty string is ignored. |
| Channel test (`test` delivery row, last_test_*) | verified | same test | |
| Policies CRUD and matching by trigger/severity/system/category | verified | `policies_match_by_severity_system_and_category` | `min_severity` accepts a name or 0..4. Triggers are `POLICY_TRIGGERS`; `system_health` is rejected (no event source). |
| Throttle with one digest, dedup | verified | `burst_is_throttled_with_one_digest_and_duplicates_are_suppressed` | The digest is sent by the periodic `flush_digests` (every 2 s). |
| Failures recorded with attempts, module health degraded | verified | `failures_are_recorded_with_attempts_and_degrade_health` | |
| Every delivery persisted (`sent/failed/throttled/deduplicated`), timeline `notification`, `NotificationDelivery` published | verified | notify tests, manual run | |
| Triggers incident_created/escalated/status_changed/ai_analyzed, agent_offline/online, remediation_pending | partial | incident_created and incident_ai_analyzed are verified (tests plus manual run) | The other triggers are mapped from the bus but not exercised by a test. |
| Deep links from `notifications.public_base_url` | verified | ntfy `X-Click` asserted in the policy test | |
| Module registry seeding (core.server, ai.*, notify.*, PIPELINE manifests) | verified | `module_registry_is_seeded_and_switches_work` | Upsert keeps `enabled`/`settings`, and stale built-ins are removed. |
| Module health, enable/disable, settings | verified | same test | Refused with 409: disabling `core.server` (`cannot_disable`), toggling PIPELINE modules (`toggle_not_supported`), settings on modules other than `ai.analysis`/plugins (`settings_not_supported`). |
| Plugin install (multipart), stored under `<data_dir>/plugins`, always disabled | verified | `plugin_install_verify_enable_detect_and_revoke`, `unsigned_plugin_is_never_enabled` | Errors: garbage gives 422, duplicate 409 `already_installed`, built-in id 409 `id_reserved`. |
| Enable requires verified signature and dependencies | verified | same tests | 409 `signature_not_verified`. Dependency check: implemented, not verified (the fixture has no dependencies). |
| Signers CRUD (`pki:manage`), revoke disables plugins | verified | same test, plus RBAC test | |
| Plugin detection through PIPELINE's `ExternalDetector` hook | verified | same test: enrolled agent sends `process_start` `/tmp/evil.sh` | Rule id `example.exec_from_dir:exec_from_dir`, `source = plugin`. The incident is created by PIPELINE. |
| Plugin auto-disable on repeated failure | implemented, not verified | — | The health loop (15 s) uses `lifecycle().auto_disabled()` and audits `module.auto_disable`. No faulty fixture plugin exists. |
| Plugin delete (plugins only) | verified | same test | The package file is removed. |
| Reports: incident, system_summary, security_overview, compliance_audit (deterministic Markdown) | verified | `reports_are_factual_with_optional_ai_narrative` | |
| Optional AI narrative, labelled with model | verified | same test | Section "AI-generated narrative (advisory)" with `provider/model`, placed after the facts. When there is no route or AI is disabled, the report says why instead. |
| Reports list/get/download (`?download=1`, `text/markdown` attachment)/delete | verified | same test | |
| RBAC on all routes, audit of every state change | verified (representative) | `rbac_on_ai_notify_routes`, audit asserts in tests, manual run | |

## Manual run (Windows, 2026-12-17)

* **Setup.** The binary `target\debug\ilios-server.exe` ran with `data\dev-server\server.toml` (HTTPS, internal CA). I verified the CA fingerprint against the startup log.
  * Next to it ran a Python mock with an OpenAI-compatible LLM (`127.0.0.1:18080`) and a webhook receiver (`127.0.0.1:18081`).
  * I created a test admin `ainotify-run` with the CLI. Its password was generated, kept in the session scratchpad and not printed.
* **Configured with curl:**
  * provider `mock-local` (openai_compatible, local); refresh found 1 model, test was ok
  * routes for classification and verification
  * policy: enabled, local-only, auto ≥ medium, verify ≥ high
  * webhook channel with an HMAC secret; the response showed it as `********`
  * notification policy for `incident_created` and `incident_ai_analyzed`
* **Incident.** I created a system and a high-severity incident with `POST /incidents`. Within seconds:
  * classification `ok`
  * verification `ok`, giving `ai_status = verified`
  * deliveries `incident_created` and `incident_ai_analyzed`, both `sent` on attempt 1
  * the receiver logged both webhook bodies, and the LLM mock logged the two chat calls
* **Secret check.** The secret did not appear in the server log, the API responses or the audit log.
* **Cleanup.** I logged out and stopped the server and the mocks I started.
* **Left in the dev database:** the test user, provider, channel, policy, system and incident from this run.

## Reproduce

* Windows: `cargo test -p ilios-server --test ainotify_ai --test ainotify_notify --test ainotify_modules`
* Linux: `pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-server --test ainotify_ai --test ainotify_notify --test ainotify_modules`
* `ILIOS_TEST_DATABASE_URL` overrides the admin URL. If the database is unreachable, the tests are skipped.

## API notes (for FRONTEND)

* AI provider objects never contain secrets. Use `has_api_key` / `extra_header_names`.
  * To keep the key, omit `api_key`. To clear it, send `""`.
  * Models are listed under `GET /ai/models?provider_id=`.
* `GET /ai/analyses/{id}` returns one stored run. The `result` and `meta` JSON are already de-pseudonymised.
* Notification channel `config` is masked: secret fields come back as `"********"`. Send them back unchanged to keep them.
* Delivery statuses are `sent | failed | throttled | deduplicated`, plus `test` rows from the channel test. The digest uses trigger `throttle_digest`.
* Module objects include live `health`, `source` (`builtin|plugin`), `signature_status`, `signer_name` and `running` (plugins).
  * Install: `POST /modules/install`, multipart field `file`, maximum 32 MiB.
  * A new plugin is always disabled. Enable it with `PATCH {enabled:true}`.
* Reports: `POST /reports {kind, params, title?, use_ai?}` returns the full report with `content`, `ai_generated` and `ai_model`.

## Limitations

* PIPELINE modules (`core.*`, `detect.*`) cannot be toggled from `/modules` (409 `toggle_not_supported`). PIPELINE does not read `modules.enabled`.
* Only `detection` plugins run. `enrichment` plugins are refused with 409 `plugin_kind_unsupported`.
* Built-in manifests are checked with `ModuleManifest::validate()` only. The `ai.<kind>` manifests do not pass the stricter plugin validator, because their schema requires a `name` that `default_settings` lacks.
* The `system_health` notification trigger is not offered, because there is no event source for it.
* Six `ilios_test_%` databases were present after the runs. Other packages run tests concurrently, so I did not drop them.

## Requests to MASTER

1. **Failing foundation test.** `tests/integration/rbac.rs::unknown_routes_and_missing_resources` asserts that `GET /incidents` returns 404. PIPELINE now serves that route, so the test fails on both OSes. Please update the foundation test; it is not owned by this package.
2. **Module toggles.** PIPELINE should honour `modules.enabled` for its detection modules so they can be toggled. Until then they return 409.
3. **REST.md updates.** Please document:
   * trigger `throttle_digest`
   * routes `GET /ai/analyses/{id}`, `POST /modules/install` (multipart field `file`) and `/modules/signers*`
   * error codes `local_only_mode`, `queue_full`, `no_route`, `ai_disabled`, `signature_not_verified`, `plugin_kind_unsupported`, `toggle_not_supported`
