# SERVER-FOUNDATION — status

Crate `crates/ilios-server` (lib `ilios_server` + bin `ilios-server`). Last
update: 2026-12-17.

## Summary

* Builds warning-free on Windows (`x86_64-pc-windows-gnu`) and Linux (WSL).
* Tests: **53 unit + 18 integration**. All pass on Windows and Linux. Integration
  tests use a real PostgreSQL 18, one temporary `ilios_test_<random>` database
  per test, dropped afterwards. After a full run no `ilios_test_%` database was
  left over.
* `cargo tree -p ilios-server -e normal --prefix none` shows no `aws-lc*`, `openssl*` or
  `native-tls` for the Windows host target or for `--target x86_64-unknown-linux-gnu`.
* Manual run on Windows (data dir `F:\projects\ilios\data\dev-server`, database
  `ilios`, HTTPS with the internal CA): `/setup` completed, curl login, all REST
  sections exercised, UI served from `web/dist`, process stopped (see "Manual run").

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| A. `App::build(config)` / `app.run(shutdown)`, port 0, bound addresses | verified | every integration test starts the server on `127.0.0.1:0` | `App::http_addr()`, `grpc_addr()`, `http_tls()`, `state()` |
| A. TOML config + `ILIOS_<SECTION>__<KEY>` env overrides + validation | verified | unit tests `config::tests::*`; `config check` on the dev config | Unknown sections/keys (file or env) are errors; all problems are listed at once |
| A. `config/server.example.toml` | verified | unit test `example_parses_and_validates`; `ilios-server config example` | |
| A. CLI `run`, `migrate`, `config check`, `config example`, `admin create-user / reset-password / list-users`, `version` | partial | `run`, `config check`, `version` were run manually. `migrate` and `admin *` were built but not run | Admin commands read the password from stdin (one line) and audit as actor `system`/`cli` |
| A. Logging text/JSON, graceful shutdown | verified (text) | manual run log; tests stop the server through the shutdown future | JSON format: implemented, not verified |
| A. OTLP | not implemented | unit test `validation_lists_all_problems` | A non-empty `telemetry.otlp_endpoint` is **rejected** at start with "OpenTelemetry export is not implemented in this version" |
| B. sqlx pool, embedded migrations on start, `migrate` command | verified | every test runs the migrations on a fresh database | Runtime-checked queries only |
| B. Migration `0002_metric_event_ids.sql` | verified | `full_agent_path` (sending a metric batch twice stores samples once) | Needed because `metric_samples` has no key: event ids of metric events are kept for idempotent re-sends |
| B. Daily partitions, retention (event partitions, metric pruning) | partial | partition creation runs at start in every test | The retention job (daily, from settings `retention.*`) is implemented but was not exercised in a test |
| C. Master key (`ILIOS_MASTER_KEY` or `<data_dir>/master.key`, owner-only) | verified | tests create it in a temp data dir; the manual run logged `source=GeneratedFile` | |
| C. Secret box (XChaCha20-Poly1305, versioned, AAD `table.column:row_id`) | verified | unit tests (round trip, wrong AAD, tamper, version); `health_setup_and_pki_endpoints` checks the PKI keys at rest | Used for `users.mfa_*_enc`, `pki_authorities.private_enc` and the server TLS key file |
| D. Argon2id passwords, policy, lockout | verified | `setup_login_csrf_and_lockout` | Lockout answers **423 `account_locked`** with `Retry-After` |
| D. Opaque sessions (hashed at rest, HttpOnly/SameSite=Strict, `Secure` with TLS, idle + absolute expiry, revocation) | verified | `session_expiry_revocation_and_password_change`, `https_internal_tls_and_security_headers` | |
| D. CSRF for cookie-authenticated mutations | verified | `setup_login_csrf_and_lockout` | Header `X-CSRF-Token`; the token comes from login / mfa verify / `/auth/me` |
| D. API tokens (scopes ∩ role, expiry, revocation, hash only) | verified | `api_tokens_scopes_and_revocation` | Bearer callers get **403 `session_required`** for account-security operations |
| D. TOTP MFA + recovery codes, pending sessions, `require_mfa_for_admins` | verified | `mfa_enrollment_login_and_recovery`, `require_mfa_for_admins_restricts_session` | A TOTP step cannot be reused (replay protection, per process) |
| D. Permission guard on every protected route (RBAC matrix) | verified | `permission_matrix_per_role` (4 roles × 20 routes) | |
| D. Per-IP rate limiting (general + strict auth class) | verified | `rate_limits` | Strict class: login, setup, mfa verify, password change, mfa disable, gRPC Enroll |
| D. Hash-chained audit log, serialized appends, `/audit/verify` | verified | `audit_chain_verifies_and_detects_tampering` (edit and delete detected) | Truncating the tail is detected by a sealed mark in the data directory (`deleted_newest_audit_entries_are_noticed`) |
| D. Security headers, body limit, timeouts, no CORS, trusted proxies | verified | `https_internal_tls_and_security_headers` (HSTS, CSP, nosniff, frame denial, no ACAO, 413) | `X-Forwarded-For` is honoured only from `http.trusted_proxies` (unit tests in `clientip`) |
| E. Agent CA + Ed25519 update key (load or create, encrypted) | verified | tests; manual run | Stored in `pki_authorities` |
| E. Server certificate for `server.hostnames`, re-issue on change/expiry | verified | unit tests `pki::tests::*`; manual run | Fixed a bug found by the unit tests: the stored certificate was re-issued on every start |
| E. HTTPS `tls = internal \| files \| off` | partial | `internal` and `off` verified in tests; `files` implemented, not verified | |
| E. gRPC over tokio-rustls (`server_config(chain, key, agent CA, optional)`), peer certificate → agent | verified | `full_agent_path` | |
| F. Enrollment (strict rate limit, atomic token use, audited, returns the update public key) | verified | `full_agent_path` (a token is single-use) | |
| F. AgentLink Hello / Heartbeat / SendEvents / GetConfig / RenewCertificate / CheckUpdate / DownloadUpdate | verified | `full_agent_path` | Identity comes only from the verified certificate; disabled → PERMISSION_DENIED, revoked → PERMISSION_DENIED, foreign CA → handshake refused |
| F2. AgentLink Retire | verified | `re_enrollment_retires_the_previous_agent` | An agent can only retire itself, in favour of an active agent of the same system that enrolled in the last 15 minutes; audited as `agent.replace` |
| G. Ingestion (validation, idempotent bulk insert, counts, identity stamping, metrics, inventory, pipeline channel) | verified | `full_agent_path` (accepted/duplicates/rejected counts, spoofed ids overwritten, re-send idempotent) | Inventory upsert: implemented, not verified |
| H. Effective config layering global→system→agent, version bump of affected agents only, JSON Schema validation | verified | `full_agent_path` | Pure-Rust validator (`boon`); external `$ref` is refused |
| H. Liveness online/offline + bus events | verified | `liveness_goes_offline` | |
| H. Signed agent updates (upload → SHA-256 → Ed25519 signature → `<data_dir>/updates`) | verified | `full_agent_path` (download, resume from offset, signature checks, wrong context fails) | |
| I. REST sections (Health, Auth, Users, Dashboard, Systems, Agents/enrollment/updates, Module configuration, Events, Audit/settings) | verified | integration tests + manual curl run | See "API notes" |
| J. Domain bus + WebSocket hub (ticket or cookie + same origin, permission-filtered frames, ping) | verified | `websocket_ticket_cookie_and_permission_filter` | |
| K. UI hosting (SPA fallback, cache headers, "UI not built" page) | verified | `ui_hosting_and_spa_fallback`; manual run served `web/dist` | |
| L. Reserved stubs for PIPELINE / AI-NOTIFY | verified | compiled and mounted; the `/incidents` stub answers a bare 404 | See "Extension guide" |
| M. Linux SIGTERM/SIGINT + `sd_notify` READY/STOPPING | implemented, not verified | — | Not run under systemd |
| M. Windows SCM service + `service install / uninstall / start / stop` | not verified (needs Administrator) | — | Commands are under "Windows service" |

## How to run locally

```powershell
cargo build -p ilios-server
.\target\debug\ilios-server.exe --config data\dev-server\server.toml config check
.\target\debug\ilios-server.exe --config data\dev-server\server.toml run
```

`data/dev-server/server.toml` (written for the manual run) sets:

* `server.data_dir = "F:/projects/ilios/data/dev-server"`
* database `postgres://ilios:ilios_dev_only@127.0.0.1:5432/ilios`
* HTTPS `127.0.0.1:8443` (`tls = "internal"`) and gRPC `127.0.0.1:8444`
* `static_dir = "F:/projects/ilios/web/dist"`

Then:

1. Fetch the CA from `GET /api/v1/pki/ca` and compare its fingerprint with the one in the start-up log.
2. `POST /api/v1/setup` `{username, password}`. The password must not contain the username.
3. `POST /api/v1/auth/login`.

With Windows curl (Schannel) use `--cacert ca.pem --ssl-no-revoke`. The internal CA publishes no CRL/OCSP, so the revocation lookup fails; chain and hostname checks still apply.

Tests:

```
cargo test -p ilios-server
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-server
```

`ILIOS_TEST_DATABASE_URL` sets the admin URL. The default is `postgres://ilios:ilios_dev_only@127.0.0.1:5432/postgres`. When it is unreachable, the tests print `SKIPPED` and pass.

### Manual run (2026-12-17, Windows)

* The server started on the empty `ilios` database. It created the master key, the agent CA, the update key and the server certificate for `localhost`, `127.0.0.1`.
* Health and setup:
  * `/health` 200; `/health/ready` 200.
  * `/setup` 201; a second `/setup` 409.
  * Login 200. The cookie had `HttpOnly; SameSite=Strict; Secure`.
* CSRF: a mutation without `X-CSRF-Token` got 403.
* Writes:
  * `POST /systems` 201.
  * `POST /enrollment-tokens` 201, with an `ILIOS1.` bundle and install commands.
  * `PUT /settings/ui.instance_name` 200.
  * `POST /auth/ws-ticket` 200.
* GET 200 on all of these:
  * `/systems`, `/agents`, `/enrollment-tokens`
  * `/events`, `/events/top`, `/events/histogram`
  * `/dashboard/overview`, `/dashboard/timeseries`
  * `/module-catalog`, `/module-configs`, `/agent-policies`, `/agent-updates`
  * `/users`, `/settings`, `/audit`
  * `/audit/verify` (`ok: true`, 10 entries)
  * `/auth/sessions`, `/auth/tokens`
* 404 handling: an unknown API route got a bare 404 with an empty body. A missing system got 404 with the envelope.
* UI: `/` served `web/dist/index.html`, and `/incidents/42` got the SPA fallback (200).
* The process was then stopped; the ports were free afterwards.
* Not covered: no agent was enrolled during the manual run. The agent path is covered by the integration test.

### Windows service

Not verified: it needs an elevated shell. Run from an Administrator PowerShell:

```powershell
.\ilios-server.exe --config C:\ProgramData\ILIOS\server\server.toml service install
.\ilios-server.exe service start
.\ilios-server.exe service stop
.\ilios-server.exe service uninstall
```

`install` registers `ilios-server` (automatic start, LocalSystem) running `<exe> --config <abs path> service run`.

### Linux (systemd)

The unit uses `Type=notify` and `ExecStart=/usr/bin/ilios-server --config /etc/ilios/server.toml run`. The `service *` subcommands refuse on Linux with a pointer to systemd.

## API notes (decisions on ambiguities; FRONTEND-relevant)

* **Errors**: the envelope is `{"error":{"code","message","details?"}}`.
  * Validation errors are `422 validation_failed` with `details.fields = {"<field>": "<message>"}`. This also covers body or query deserialization errors and malformed path ids.
  * Unknown `/api/*` routes answer a bare 404 with an empty body.
* **Login**:
  * Wrong credentials: 401 `invalid_credentials`. Unknown users look the same.
  * Locked: **423 `account_locked`**, with `Retry-After` and `details.retry_after_secs`.
  * Disabled: 403 `account_disabled`.
  * Login response: `{mfa_required:false, user, permissions, csrf_token, mfa_enrollment_required}`, or `{mfa_required:true}`.
* **Restricted sessions**: if `must_change_password` is set, everything except `/auth/me`, `/auth/logout` and `/auth/password` returns 403 `password_change_required`. If `security.require_mfa_for_admins` is on and an admin has no MFA, the same applies with 403 `mfa_enrollment_required`, plus `/auth/mfa/setup|enable` allowed.
* **`/auth/me`**: `{user, permissions, csrf_token (null for tokens), mfa_enabled, mfa_enrollment_required, auth_method}`.
* **List shapes**:
  * Lists use `{items,total,limit,offset}`, including `/auth/sessions` and `/auth/tokens` (full lists).
  * `GET /events` is keyset-paginated: `{items, next_cursor, from, to}`. Each row has the projected columns, `agent_name`, `system_name`, severity as a string, and the full event in `data`.
  * `/events/top` returns a bare array `[{value,count}]`.
* **Time windows**: every `range` also accepts `from`/`to`, which take precedence; the window is `[from, to)`. `/events` defaults to `events.default_range_hours` (24 h). `/agents/{id}/metrics` defaults to 1 h.
* **Buckets**: `bucket` takes a duration (`1m`, `5m`, `1h`, ...) or bare seconds. With no bucket the server picks about 48 buckets; the maximum is 2000. Responses also carry `bucket_secs`.
* **`/events/histogram`**: optional `group_by=category` (default) or `severity|os|module|outcome|system|agent|none`. Series keys are strings; severities are names.
* **`/dashboard/timeseries`**: `group_by` defaults to `none`. For `system` the key is the system name; for `os` it is the agent's OS, or `unknown`.
* **`/dashboard/overview`**:
  * `agents.by_os` is `{windows:{total,online,offline}, linux:{...}}`.
  * Incident counts use the incident tables as they are; they stay 0 until PIPELINE writes incidents.
  * `detections.total` excludes suppressed detections.
* **`/agents/{id}/config`**: `{config, source_scope:{module_id: "global"|"system"|"agent"|"default"}, policy_scopes, applied_version}`.
* **`/agents/{id}/metrics`**: `{from,to,bucket_secs,series:[{name,labels,points:[[ts,avg]]}],truncated}`. Points are bucket averages; at most 200 series.
* **`/agents` filters**: `online=true|false` is applied after the query, so `total` counts the filtered items. Only revoked agents can be deleted (409 `agent_not_revoked`). Enable/disable on a revoked agent returns 409 `agent_revoked`.
* **`PUT /module-configs`**:
  * Settings are merged over the module's `default_settings` and then validated against its `config_schema`. A failure is 422 with `details.fields.settings`.
  * The schema comes from agent reports (`/module-catalog`) or the `modules` table. For a module unknown to the server the override is accepted with `validated:false`.
  * The response adds `validated` and `agents_affected`.
  * `DELETE /agent-policies/{id}` was added for symmetry.
* **`/module-catalog`**: `{items:[{manifest, agents_reporting, capability_summary:{os:{cap:{status:n}}}, health_summary:{os:{agents, off, working, limited, needs_attention, not_available}}}], total, limit, offset}`. `health_summary` (added later, `src/agents/module_health.rs`) counts agents per verdict; the classes are described in REST.md.
* **`/enrollment-tokens`**: records carry a derived `status` (`active|used|expired|revoked`). `install.windows` / `install.linux` are command lines that embed the bundle.
* **`/agent-updates` POST**: multipart fields `version`, `os` (windows|linux), `arch`, `package` (msi|deb|rpm|binary), optional `release_notes`, and `file`. The upload limit is `http.max_upload_bytes` and the upload has no request timeout. A duplicate version/os/arch/package returns 409.
* **`/settings`**: `{key:{value, default, description, schema}}`. `PUT` returns the updated entry. `GET /settings/{key}` was added.
* **`/audit`** filters:
  * `actor` matches the name, case-insensitively, or the id.
  * `action` matches the exact action or a prefix (`auth` → `auth.*`).
  * Also `actor_type`, `target_type`, `target_id`, `outcome`, `range|from|to`.
  * Rows include hex `hash` and `prev_hash`.
* **Generic audit**: a state-changing call that the handler does not audit itself (validation failures, permission denials, ...) is recorded as `http.<method> <route>` with `details.status`.
* **WebSocket** `GET /api/v1/ws?ticket=` (from `POST /auth/ws-ticket`, single use, 30 s), or the cookie with a same-origin `Origin`.
  * Frames are `{type, ts, data}`, with `type`/`data` snake_case exactly as `DomainEvent`.
  * Extra frames: `hello`, `ping` every 30 s, and `lagged` with `data.missed`.
  * When the credential becomes invalid the socket is closed with code 4401.
* **gRPC**:
  * Batches larger than `ingest.max_batch_events` → INVALID_ARGUMENT.
  * Storage failures → UNAVAILABLE, so the agent retries.
  * Events with timestamps more than `ingest.max_future_skew_secs` in the future are clamped. They are tagged `ilios:ts_clamped`, with `fields.ilios_original_ts`.
  * Events older than the retention window are rejected.

## Extension guide (for PIPELINE and AI-NOTIFY)

* **Reserved files**: they start with `// RESERVED for work package <NAME> — do not implement here`. Replace the body; keep the signatures.
  * `src/pipeline/mod.rs` — `pub async fn start(state: AppState, rx: mpsc::Receiver<Arc<IngestedBatch>>) -> anyhow::Result<()>`. The stub drains `rx`. `IngestedBatch { agent_id, system_id, events: Vec<ilios_core::Event> }` is sent once per committed batch and holds only newly inserted, non-metric events. The channel has capacity 1024; ingestion waits up to 5 s and then drops the batch with a warning.
  * `src/ai_service/mod.rs`, `src/notify_service/mod.rs`, `src/plugins/mod.rs` — `pub async fn start(state: AppState) -> anyhow::Result<()>`.
  * `src/api/{incidents,rules,suppressions,threat_intel,vulnerabilities,remediation}.rs` (PIPELINE) and `src/api/{ai,notifications,modules,reports}.rs` (AI-NOTIFY) — `pub fn router() -> Router<AppState>`. They are already merged under `/api/v1` with timeout, body limit, rate limit, generic audit and security headers. Write paths relative to `/api/v1`, e.g. `.route("/incidents", get(list))`.
* **State** (`ilios_server::AppState`, `Clone`, derefs to `state::Inner`):
  * Data and config: `config`, `db` (PgPool), `secrets` (SecretBox), `bus`, `settings`.
  * PKI: `pki` (`sign_update`, `ca_pem`, ...).
  * Runtime: `rate`, `agents` (registry), `tickets`, `ingest_tx`, `trusted_proxies`, `http_tls`.
  * Your own services go in the type map: `state.ext.insert::<T>(Arc<T>)` / `state.ext.get::<T>() -> Option<Arc<T>>`.
* **Auth in handlers**:
  * Use the extractor `Authorized<perm::IncidentsWrite>` (derefs to `AuthContext`). There are 28 marker types in `auth::perm`.
  * Alternatively, use `AuthContext` and call `ctx.require(Permission::X)?`.
  * `ctx.require_session()` makes an operation interactive-only.
* **Audit**: inside your transaction, call `audit::append(&mut tx, &auth.audit("incident.update").target("incident", id).details(json!({..}))).await?`. This also marks the request as audited, so the middleware adds nothing. Outside a request, use `audit::record(&db, &AuditEntry::new(..).actor(ActorType::System, None, "pipeline"))`.
* **Errors**: return `ApiResult<T>`. Use the `ApiError::{validation(field,msg), validation_fields(map), not_found(what), conflict(code,msg), forbidden, bad_request, not_implemented, internal}` constructors. `?` converts sqlx errors: unique violation → 409 `already_exists`, FK violation → 409 `referenced`, check violation → 422. Use `crate::error::{Json, Query, Path}` instead of the axum extractors so rejections are enveloped.
* **Pagination and time helpers** (`api::common`):
  * Paging: `PageParams` (`limit()` ≤ 500, `offset()`), `Paginated::new(items, total, &p)` / `from_vec`.
  * Time: `time_window(range, from, to, default)` → `[from,to)`, `bucket_width`, `bucket_starts`.
  * Values: `parse_severity`, `severity_str`, `comma_list`, `like_escape`, `bounded`.
  * Event row JSON is in `api::events`; incident summaries in the dashboard follow the `IncidentSummary` shape.
  * Dynamic SQL inside the crate uses `sqlf!(...)` (= `sqlx::AssertSqlSafe(format!(..))`) for structure only; values are always bound.
* **Bus**: `state.bus.publish(DomainEvent::IncidentCreated { incident_id })`. Each variant's required permission (`required_permission()`) is enforced by the WebSocket hub.
* **Settings**: register typed keys with `state.settings.register(vec![SettingDef { .. }])` at start. They then appear in `/settings`.
* **Agent config**: after changing anything that affects agents, call `agents::config::bump_for_scope(&mut tx, scope, scope_id)`.

## Limitations / known gaps

* OTLP export is not implemented; it is rejected at start.
* Audit chain: deleting the newest entries together with the mark `audit-chain.tail` in the data directory is visible only as an `audit.tail_created` entry.
* TOTP replay protection is per process (in memory).
* `X-Forwarded-For` is only honoured from `http.trusted_proxies`.
* The retention job, `tls = files`, the inventory upsert, JSON logging, the CLI `migrate` and `admin` commands, systemd notify and the Windows service are implemented but not verified (see the feature table).
* Inventory: packages that disappear from later reports are not removed (`last_seen` shows staleness).
* Server-certificate renewal swaps the TLS configs for new connections; open connections keep the old certificate.
* `/agents?online=` is filtered in memory; this is fine for thousands of agents.

## Requests to MASTER

1. REST.md: please document **423 `account_locked`** (login and mfa/verify) and **403 `session_required`** (API-token callers on `/auth/password`, `/auth/mfa/*`, `POST /auth/tokens`).
2. REST.md: please add the small additions listed under "API notes":
   * `DELETE /agent-policies/{id}` and `GET /settings/{key}`
   * the `group_by` parameter on `/events/histogram`
   * `validated` / `agents_affected` on module-config upserts
   * `status` on enrollment tokens
   * `{items,next_cursor}` for `GET /events`
3. Migration `0002_metric_event_ids.sql` was added (idempotent metric ingestion). Please record it in ARCHITECTURE.md §database if migrations are listed there.
