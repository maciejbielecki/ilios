# ILIOS Architecture

ILIOS is a self-hosted, open-source (AGPL-3.0-or-later) infrastructure security
monitoring platform. A central **Management Server** receives telemetry from
native **Agents** on Windows and Linux hosts, normalizes and stores it, runs
deterministic detection and behavioural analysis, opens incidents, optionally
asks configurable LLMs for analysis, and notifies administrators.

Nothing in ILIOS requires a cloud service, an external account or telemetry to
the developers. Every external integration (LLM provider, notification channel)
is optional and administrator-configured.

This document is the contract between components. Code in `crates/ilios-core`
and `crates/ilios-proto` is the machine-checked part of it. It was revised on
2026-12-17 to match the as-built code; where this document and the code differ,
the code is authoritative and this document is the one to fix. What has been
verified, and how, is listed in [../VERIFIED_FEATURES.md](../VERIFIED_FEATURES.md).

## 1. Components

```
                         ┌────────────────────────────────────────────────────┐
  Windows host           │                ILIOS Management Server             │
 ┌──────────────────┐    │  (one binary: ilios-server, Windows or Linux)      │
 │ ilios-agent      │    │                                                    │
 │  ├ collectors    │gRPC│  gRPC :8444 ── Enrollment (TLS + one-time token)   │
 │  │  windows.*    ├────┼──►           └ AgentLink  (mutual TLS)             │
 │  │  agent.*      │mTLS│        │                                           │
 │  ├ SQLite buffer │    │        ▼                                           │
 │  └ transport     │    │   ingest ─► validate/stamp ─► PostgreSQL (events)  │
 └──────────────────┘    │        │                                           │
  Linux host             │        ▼                                           │
 ┌──────────────────┐    │   detection engine (rules, thresholds, sequences,  │
 │ ilios-agent      │    │   absence, behaviour, threat intel, plugins)       │
 │  ├ collectors    ├────┼──►     │                                           │
 │  │  linux.*      │    │        ▼ suppression / grouping                    │
 │  │  agent.*      │    │   incidents ─► domain event bus                    │
 │  ├ SQLite buffer │    │        │            ├─► AI analysis (LLM router)   │
 │  └ transport     │    │        │            ├─► notifications              │
 └──────────────────┘    │        │            └─► WebSocket hub              │
                         │  HTTPS :8443 ── REST /api/v1 + /api/v1/ws + UI     │
                         └────────────────────────────────────────────────────┘
                                         ▲
                                         │ browser (React + TypeScript SPA)
```

On each monitored host the agent runs either as one process (`single`) or as
two processes (`separated`: unprivileged main process + privileged collector
helper, see §5). The installed services always use `separated`.

### Repository layout

| Path | Purpose |
|------|---------|
| `crates/ilios-core` | Shared contracts: event model, module manifest/capabilities/health, collector traits, agent payloads, RBAC. No I/O, no OS code. |
| `crates/ilios-proto` | gRPC protocol (`proto/ilios/agent/v1/agent.proto`), compiled without `protoc`. |
| `crates/ilios-pki` | CA, certificates, CSRs, pinned-CA and mTLS rustls configs, Ed25519 signing, enrollment bundle, owner-only file helpers. |
| `crates/ilios-server` | Management server binary: REST, WebSocket, gRPC, PKI, ingestion, pipeline, AI and notification services, plugin host, persistence. |
| `crates/ilios-detect` | Detection engine library (pure logic, no I/O) and the built-in rule pack (`rules/builtin`). |
| `crates/ilios-ai` | LLM provider abstraction, routing, data policy, injection-hardened prompts, analysis tasks. |
| `crates/ilios-notify` | Notification channels (8 kinds), formatting, policies, throttling, deduplication. |
| `crates/ilios-plugin` | Plugin packages (`.ilpkg`), signature verification, WebAssembly sandbox (wasmi), `ilios-plugin` CLI. |
| `crates/ilios-agent` | Agent binary: runtime, buffer, transport, privilege separation, service integration, updates. |
| `crates/ilios-collectors` | Cross-platform collectors (`agent.*` modules). |
| `crates/ilios-platform-windows` | Native Windows collectors (`windows.*` modules). |
| `crates/ilios-platform-linux` | Native Linux collectors (`linux.*` modules). |
| `crates/ilios-winres` | Build-time helper (no dependencies) that embeds a Windows `VERSIONINFO` resource into `ilios-server.exe` and `ilios-agent.exe`. |
| `web/` | React + TypeScript management UI. |
| `deploy/` | Docker image and Compose files, server systemd unit. |
| `packaging/` | `.deb`, `.rpm`, MSI (WiX) and Windows install scripts. |
| `scripts/` | Release build, Linux install scripts, operations (backup/restore/upgrade/update publishing), e2e and dev helpers. |
| `docs/` | Architecture, API, installation, administration, security, module development, status. |

## 2. Technology and build rules

* Rust 2024 edition, Tokio, Axum 0.8, Tonic 0.14, sqlx 0.9 (PostgreSQL),
  rusqlite (agent buffer, bundled SQLite), wasmi (plugin sandbox),
  React 19 / TypeScript / Vite (UI).
* **TLS policy: rustls with the `ring` provider only.** No `aws-lc-rs`,
  `native-tls` or OpenSSL anywhere in the dependency tree — the project must
  build on `x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc` and Linux with
  nothing but a C compiler. Every binary (and every test that touches TLS)
  starts by installing the ring provider: `ilios_pki::tls::install_default_provider()`
  (crates that do not depend on `ilios-pki` call
  `rustls::crypto::ring::default_provider().install_default().ok()` under
  `#[allow(deprecated)]`, see CONTRIBUTING.md rule 1). The one tolerated
  `openssl*` crate is `openssl-probe`, a pure-Rust helper that locates CA
  bundle files on Linux and links nothing (`scripts/build/check-deps.sh`).
  `reqwest` is used with `rustls-no-provider` (see root `Cargo.toml`). TLS 1.3
  and TLS 1.2 are both enabled by `ilios-pki`.
* No `protoc`, no system libraries: SQLite is bundled, protobuf is compiled
  with `protox`.
* sqlx is used with runtime-checked queries (`sqlx::query`/`query_as`), never
  the compile-time `query!` macros, so builds need no database.
* OS-specific code lives only in the two platform crates (and small
  `#[cfg]`-gated service-integration modules in `ilios-agent` /
  `ilios-server`). Shared logic never assumes an OS.
* The release profile uses the default `panic = "unwind"`: the agent isolates
  panicking collectors with `catch_unwind`, which `abort` would defeat.

## 3. Event model

`ilios_core::Event` (see `crates/ilios-core/src/event.rs`) is the single
normalized record. Its JSON form is used unchanged in the agent buffer, on the
wire, in `events.data`, by detection rules (dotted paths such as
`process.cmdline`, `auth.src_ip`, `fields.db.engine`), by AI prompts and by the
UI. `category` + `action` follow the vocabulary documented on `Event`; the
complete vocabulary actually emitted, per module and OS, is in
[EVENT_VOCABULARY.md](EVENT_VOCABULARY.md). (The `event.rs` table lists the
core actions; collectors emit further actions that are documented there.)

* `id` is a UUIDv7 created by the agent → ingestion is idempotent.
* `agent_id`, `system_id`, `os` and `host` are stamped by the server from the
  mTLS identity and the agent record; values sent by the agent are overwritten.
* Timestamps more than `ingest.max_future_skew_secs` in the future are clamped
  and tagged `ilios:ts_clamped` (original in `fields.ilios_original_ts`);
  events older than the retention window are rejected. Events larger than
  `ingest.max_event_bytes` are rejected.
* `category = metric` events carry `metrics[]`; the server stores them in
  `metric_samples` instead of `events` (their event ids are kept for idempotent
  re-sends, migration `0002_metric_event_ids.sql`).
* `category = inventory`, `action = software_inventory` events carry
  `fields.packages = [...]`; the server upserts them into `software_inventory`
  and still stores a summary event. Packages that disappear from later reports
  are not removed (`last_seen` shows staleness).

## 4. Modules

Every module has a `ModuleManifest` (id, version, description, dependencies,
config JSON Schema, capabilities, permissions, docs), lifecycle methods and a
`ModuleHealth`. Module id prefixes:

| Prefix | Runs in | Crate |
|--------|---------|-------|
| `windows.*` | agent (Windows) | `ilios-platform-windows` |
| `linux.*` | agent (Linux) | `ilios-platform-linux` |
| `agent.*` | agent (both) | `ilios-collectors` |
| `core.*` (`core.server`, `core.incidents`, `core.remediation`), `detect.*`, `ai.*`, `notify.*` | server | built-in server modules |
| anything else | server sandbox | third-party plugin (`ilios-plugin`) |

There are no `report.*` modules; reports are a server feature
(`crates/ilios-server/src/api/reports.rs`).

Agent collectors implement `ilios_core::Collector` (`manifest` → `probe` →
`run`) plus the domain interface they fulfil (`ProcessMonitor`,
`FileSystemMonitor`, `NetworkMonitor`, `AuthenticationMonitor`,
`ServiceMonitor`, `EventCollector`). Each platform crate exposes
`pub fn adapter() -> Box<dyn PlatformAdapter>`; the agent's registry
(`crates/ilios-agent/src/runtime.rs`) combines the adapter's collectors with
`ilios_collectors::collectors()`.

**Honesty rule.** `probe()` reports `Capability { status: supported | limited |
unavailable | not_implemented, mechanism, detail, requires_privilege }` per
capability. Nothing may be reported `supported` unless it is implemented and
working on that host. The UI shows these statuses verbatim. Example:
`windows.etw` reports `not_implemented`; `linux.auditd` reports `unavailable`
inside WSL2 and containers.

Module configuration is layered `global → system → agent` (`module_configs`,
plus `agent-policies` for agent-wide settings such as privacy), so every
module is independently configurable per monitored system. Settings are
validated against the module's JSON Schema (pure-Rust validator, external
`$ref` refused). The server computes the effective `AgentRuntimeConfig` and
bumps `config_version` of the affected agents only; agents see the new version
in the heartbeat response, fetch it with `GetConfig` and restart only the
changed modules.

Server modules: `core.server` cannot be disabled (409 `cannot_disable`);
`core.incidents` and `core.remediation` are always on (409
`toggle_not_supported`); `detect.rules`, `detect.behavior`,
`detect.threat_intel` and `detect.vuln` can be switched with
`PATCH /modules/{id}` without a restart (`pipeline::SWITCHABLE_MODULES`). Only plugins of kind `detection` run;
`enrichment` plugins are refused.

## 5. Agent ⇄ server protocol

Defined in `crates/ilios-proto/proto/ilios/agent/v1/agent.proto`; full
reference in [../api/AGENT_PROTOCOL.md](../api/AGENT_PROTOCOL.md).

### Identity and enrollment

1. On first start the server creates an internal **agent CA** (ECDSA P-256,
   CA:TRUE pathlen 0, private key encrypted with the master key, stored in
   `pki_authorities`) and an Ed25519 **update-signing key**. The gRPC listener
   uses a server certificate issued by this CA for the configured
   `server.hostnames` (re-issued when the list changes or the certificate
   nears expiry), and presents the chain *leaf + CA*.
2. An administrator creates an enrollment token for a system. The UI/API
   returns a single **enrollment bundle** string
   `ILIOS1.<base64url(JSON)>` containing the gRPC URL
   (`server.public_grpc_url`), the CA certificate SHA-256 fingerprint and the
   one-time secret. The API response also carries ready-made install command
   lines for Windows and Linux that embed the bundle. The exact encoding is in [../api/AGENT_PROTOCOL.md](../api/AGENT_PROTOCOL.md).
3. `ilios-agent enroll --bundle-file <PATH>` / `--bundle-stdin` (or `--bundle <value>`, or `--server/--token` with
   `--ca-fingerprint` or `--ca-file`) connects with TLS, accepting the server
   only if the presented chain contains a CA certificate whose SHA-256
   fingerprint equals the pinned one and the leaf verifies against it (name
   check included). It generates a P-256 key pair locally and sends a CSR with
   the token (`Enrollment.Enroll`). Enroll is rate-limited in the strict class.
4. The server validates the token (hash lookup, expiry, single use, atomic),
   allocates the agent id, **ignores the CSR subject and extensions** (only the
   public key is used, proof of possession is verified), and issues a client
   certificate with `CN=<agent uuid>`, SAN URI `urn:ilios:agent:<uuid>`, EKU
   clientAuth. The validity is the runtime setting `agents.certificate_days`
   (default 90, clamped to 1–825). Serial + fingerprint are recorded in
   `agent_certificates`. The response also carries the update-signing public
   key, which the agent pins.
5. The agent stores `agent.key` (owner-only permissions), `agent.crt`,
   `ca.crt` and `identity.json` in its state directory.

### AgentLink (mutual TLS)

Enrollment and AgentLink share one listener, so a client certificate is
optional at the TLS layer and **required per call** for every AgentLink RPC.
It must chain to the agent CA; a certificate from another CA is refused in the
handshake. The server derives the agent id **only** from the verified
certificate, then checks that the serial is known and not revoked and that the
agent is not disabled or revoked (`PERMISSION_DENIED` otherwise). There is no
CRL/OCSP; revocation is the server-side serial lookup.

* `Hello` — host facts, module manifests, capability reports, privilege mode.
* `Heartbeat` — `AgentHealth`; the response carries `config_version`,
  `renew_certificate`, `update_available`, `resend_hello`.
* `SendEvents` — at-least-once batches (gzip accepted); acked after the
  transaction commits with accepted / duplicates / rejected counts; batches
  over `ingest.max_batch_events` → `INVALID_ARGUMENT`; storage failures →
  `UNAVAILABLE` so the agent retries.
* `GetConfig` — the full effective `AgentRuntimeConfig` (always the full
  config, whatever version the agent reports).
* `RenewCertificate` — rotation, requested by the server flag or by the agent
  when less than 1/3 of the lifetime remains. The previous certificate is not
  revoked when a new one is issued.
* `Retire` — sent with the old certificate by a computer that has just
  enrolled anew: the server revokes the calling agent in favour of a named
  agent of the same system that enrolled in the last 15 minutes, so the
  computer is not listed twice.
* `CheckUpdate` / `DownloadUpdate` — signed agent builds, resumable download;
  the agent verifies SHA-256 and the Ed25519 signature against the key pinned
  at enrollment before anything is applied. Builds are published by an
  administrator (`updates:manage`); the server signs
  the SHA-256 together with version, OS, architecture and package type
  (`ILIOS-UPDATE-V2`; `ILIOS-UPDATE-V1` for earlier agents) with the update key,
  which is stored
  sealed with the master key. A published build is offered at once to every
  enabled agent of the same OS, architecture and package type with a lower
  version (no staged rollout).

### Agent runtime

* Collectors → bounded channel → privacy stage (redaction regexes, command
  line / raw record switches, length limit, salted username pseudonyms) →
  **SQLite buffer** (WAL) → batcher (gzip) → gRPC.
* Reconnect with exponential backoff + jitter; the buffer survives restarts
  and outages; when it exceeds its size limit the oldest lowest-severity
  events are dropped first and a `buffer_overflow` agent event is recorded.
  An agent that is not enrolled yet, or whose identity is revoked, keeps
  buffering.
* Collectors that read a log save their position (journal cursor, event log
  bookmark, file offset, kernel log sequence) only when the events up to it are
  in the buffer (`ilios_core::delivery`: `DeliveryTracker`, `CursorKeeper`); for
  collectors in the helper the acknowledgement of the main process decides.
  After a crash of either process, or a power loss, they read the rest again.
  Such events can therefore appear twice. Records of the journal, the Windows
  event log, `/dev/kmsg`, the audit log and the container engine get the same
  event id each time, which buffer and server ignore; lines of plain text files
  do not, so there a crash can leave doubles.
* **Privilege separation.** In `separated` mode the agent runs as two
  cooperating processes: the *main* process (unprivileged account; owns
  identity, buffer and the network connection) and a *privileged collector
  helper* (root / LocalSystem; no identity material) that runs only the
  collectors that need elevation and streams events to the main process over
  a local IPC channel (length-delimited JSON frames, 16 MiB cap; Unix domain
  socket 0600 + `SO_PEERCRED` uid check / Windows named pipe with a DACL, a
  client SID check and an owner check). The helper keeps event batches until the
  main process confirms that they are in the buffer. Helper placement is derived from the manifests' free-text
  permissions; `helper_modules` in `agent.toml` adds modules. `single` mode
  runs everything in one process. `AgentHello.privilege_separated` reports the
  active mode.
* Services: Linux `ilios-agent.service` (user `ilios-agent`) +
  `ilios-agent-helper.service` (root), both `Type=notify`; Windows services
  `ilios-agent` (`NT SERVICE\ilios-agent`) + `ilios-agent-helper` (LocalSystem).
  The Windows service setup has not been verified (needs Administrator).
* Binary updates are applied by atomic replacement and exit code 75, which
  the service manager turns into a restart; the previous executable comes back
  when the new version does not work (`rollback.rs`). Package updates (deb/rpm/msi) run
  through the helper only with `update.allow_package_updates = true`. The helper
  verifies its own copy against its own pinned key, both in `<state_dir>-helper`.
* One process per state directory: `run` locks `state_dir` and `helper` its own
  `<state_dir>-helper` for as long as they live (`state_lock.rs`; the operating
  system releases the lock when the process ends in any way). A second process waits
  up to 10 s for the first one to end, then exits with code 1 and says that the service
  is probably running; this does not count as a failed start of an update.

Default paths:

| | Windows | Linux |
|-|---------|-------|
| agent config | `%ProgramData%\ILIOS\agent\agent.toml` | `/etc/ilios/agent.toml` |
| agent state | `%ProgramData%\ILIOS\agent\state\` | `/var/lib/ilios-agent/` |
| agent helper IPC | `\\.\pipe\ilios-agent-helper` | `/run/ilios-agent/helper.sock` |
| server config | `%ProgramData%\ILIOS\server\server.toml` | `/etc/ilios/server.toml` |
| server data | `%ProgramData%\ILIOS\server\data\` | `/var/lib/ilios/` |

## 6. Management server

### Configuration (`server.toml`, every key overridable as `ILIOS_<SECTION>__<KEY>`)

Unknown sections or keys (in the file or in the environment) are errors; all
problems are reported at once. `ilios-server config example` prints the
commented reference, `ilios-server config check` validates a file.

```toml
[server]
data_dir = "..."                      # master.key, tls/, updates/, plugins/
hostnames = ["localhost"]             # SANs of the gRPC/HTTPS server certificate
public_grpc_url = "https://localhost:8444"   # embedded in enrollment bundles

[database]
url = "postgres://ilios:...@127.0.0.1:5432/ilios"
max_connections = 20
connect_timeout_secs = 10

[http]
bind = "0.0.0.0:8443"
tls = "internal"                      # internal (cert from the ILIOS CA) | files | off
cert_file = ""                        # tls = "files"
key_file = ""
static_dir = "web/dist"               # the built UI
trusted_proxies = []                  # X-Forwarded-For honoured only from these
max_body_bytes = 2097152
max_upload_bytes = 536870912          # agent-update uploads
request_timeout_secs = 30

[grpc]
bind = "0.0.0.0:8444"

[security]
session_idle_minutes = 30
session_absolute_hours = 12
login_max_failures = 5
login_lockout_minutes = 15
require_mfa_for_admins = false
rate_limit_per_minute = 600           # per client IP, API
auth_rate_limit_per_minute = 20       # login, setup, MFA, password change, enrollment

[retention]
events_days = 30                      # defaults for the runtime settings retention.*
metrics_days = 14

[syslog]                              # devices without an agent; off while the addresses are empty
udp_bind = ""
tcp_bind = ""
tls_bind = ""
max_per_second = 2000

[telemetry]
otlp_endpoint = ""                    # OpenTelemetry export is NOT implemented: a non-empty value is rejected at start

[logging]
level = "info"
format = "text"                       # text | json
```

Behaviour that is tunable at run time lives in **runtime settings** stored in
the database (`GET/PUT /api/v1/settings/{key}`), e.g. `agents.certificate_days`,
`agents.offline_after_secs`, `ingest.*`, `pipeline.*`, `retention.*`,
`rules.*`, `notifications.public_base_url`. The full list is in
[../admin/ADMIN_GUIDE.md](../admin/ADMIN_GUIDE.md).

Secrets at rest (MFA secrets, CA and update-signing private keys, the server
TLS key file, LLM provider API keys and headers, notification channel
configurations, access keys of threat lists) are encrypted with XChaCha20-Poly1305 (AAD
`table.column:row_id`, versioned) under a 32-byte **master key** taken from
`ILIOS_MASTER_KEY` (base64) or `<data_dir>/master.key` (generated on first
start, owner-only permissions). Without the master key the server refuses to
start against a database that holds secrets.

Database migrations are embedded and run at start (`migrate` applies them
and exits): `0001_init.sql`, `0002_metric_event_ids.sql`, `0010_pipeline.sql`,
`0011_llm_provider_trust.sql` (`llm_providers.trusted_endpoint`),
`0012_events_process_cmdline.sql`, and `0020` to `0025` (durable detection queue,
notification outbox, offline state of agents, default notification policy,
advisory lookup, event search), `0060_passkeys.sql` and `0061_oidc.sql` (login
provider).
Events are stored in daily partitions; a daily retention job drops old event
partitions and prunes metrics.

### Authentication and authorization

* Passwords: Argon2id, password policy, lockout after repeated failures
  (`423 account_locked` with `Retry-After`). The first administrator is
  created through `POST /api/v1/setup` (only while no user exists) or
  `ilios-server admin create-user`.
* Sessions: opaque random token in an `HttpOnly`, `SameSite=Strict` cookie
  (`Secure` when TLS is on); only its hash is stored. Idle + absolute expiry,
  server-side revocation. Cookie-authenticated mutating requests must send
  `X-CSRF-Token`.
* API tokens: `Authorization: Bearer ilios_pat_...`, hashed at rest, effective
  permissions = token scopes ∩ the owner's role, optional expiry. Account
  security operations require an interactive session (`403 session_required`).
* MFA: TOTP (RFC 6238) with one-time recovery codes; with
  `require_mfa_for_admins` an administrator without MFA can only enrol MFA.
* RBAC: four fixed roles (`admin`, `operator`, `analyst`, `viewer`) mapped to
  30 permissions in `crates/ilios-core/src/rbac.rs`; every route declares the
  permission it requires. Admin-only permissions include `remediation:approve`,
  `updates:manage` (publishing agent updates) and `ai:egress` (decisions about
  what data may leave the server for an LLM); token scopes cannot add them.
* Audit: every authentication event and every state-changing API call is
  written to the hash-chained `audit_log` (calls a handler does not audit
  itself are recorded as `http.<method> <route>`). `GET /audit/verify` detects
  edited and deleted entries; truncation of the newest entries is not
  detectable without an external anchor.
* Rate limiting per client IP; a strict class for login, setup, MFA verify,
  password change, MFA disable and gRPC Enroll.

### REST API conventions (`/api/v1`)

* JSON everywhere; timestamps RFC 3339 UTC; severities as lowercase strings
  (`info|low|medium|high|critical`); ids as UUID strings (incidents also accept
  `INC-000042` or `42` on most routes).
* Errors: HTTP status + `{"error": {"code": "snake_case", "message": "...", "details": {...}}}`;
  validation errors are `422 validation_failed` with `details.fields`.
  Unknown `/api/*` routes answer a **bare 404 with an empty body**.
* Collections: `?limit=` (default 50, max 500) `&offset=` →
  `{"items": [...], "total": n, "limit": l, "offset": o}`. Some small catalogs
  and configuration lists return a bare JSON array. Events use keyset
  pagination (`?cursor=`, default limit 100, max 1000) →
  `{"items": [...], "next_cursor": "..."|null, "from", "to"}`.
* Time windows: `range` or `from`/`to` (precedence), half-open `[from, to)`.
* The full route table is in [../api/REST.md](../api/REST.md).

### Internal structure of `ilios-server`

```
src/
  main.rs  lib.rs  config.rs  state.rs  error.rs  crypto.rs  audit.rs  settings.rs  service.rs
  db/            pools (API / work), migrations, partitions, retention, search indexes, query limits
  supervisor.rs  restarts background tasks; ends the server when one keeps failing
  system_status.rs  state of the components, system_health notifications, heartbeat
  auth/          passwords, sessions, tokens, mfa, client IP, rate limit, permission extractors
  pki/           CA, server certs, CSR signing, update signing
  grpc/          Enrollment + AgentLink services, mTLS identity
  ingest/        validation, identity stamping, persistence, metric/inventory extraction
  agents/        registry (liveness), effective config layering
  bus.rs         DomainEvent + broadcast bus
  realtime.rs    WebSocket hub
  http/          router, security headers, body limits, UI hosting
  intake/        scheduled downloads (threat lists, OSV advisories), syslog messages of devices
  pipeline/      detection runner, rule store, incidents, timeline, vulnerabilities, remediation, hooks
  ai_service/    LLM routing, policy, automatic and on-demand analysis worker
  notify_service/ channels, policies, dispatcher, delivery log
  plugins/       module registry, plugin installation, sandbox host, health
  api/           one file per resource; api/mod.rs mounts them
```

**Domain event bus** (`bus.rs`, `tokio::sync::broadcast`): the only coupling
between ingestion, the incident pipeline, AI, notifications and the WebSocket
hub.

```rust
pub enum DomainEvent {
    EventsIngested { system_id: Uuid, agent_id: Uuid, count: u32, max_severity: Severity },
    AgentOnline { agent_id: Uuid },
    AgentOffline { agent_id: Uuid },
    AgentEnrolled { agent_id: Uuid },
    AgentUpdated { agent_id: Uuid },
    IncidentCreated { incident_id: Uuid },
    IncidentUpdated { incident_id: Uuid, change: IncidentChange },   // StatusChanged, Escalated, DetectionAdded, Assigned, Commented, Edited
    AiAnalysisCompleted { incident_id: Uuid, analysis_id: Uuid },
    RemediationProposed { remediation_id: Uuid, incident_id: Option<Uuid> },
    RemediationDecided { remediation_id: Uuid },
    NotificationDelivery { delivery_id: Uuid },
}
```

**WebSocket** `GET /api/v1/ws` (one-time ticket from `POST /auth/ws-ticket`,
valid 30 s, or the session cookie with a same-origin `Origin`): the server
pushes `{"type": "<snake_case DomainEvent name>", "ts": "...", "data": {...}}`
frames, filtered by the user's permissions, plus `hello`, `ping` (every 30 s)
and `lagged` (`data.missed`). The socket is closed with code 4401 when the
credential becomes invalid. Clients re-fetch the affected resource through
REST.

### Event-to-incident pipeline

1. An agent collector produces an event → privacy stage → buffer → `SendEvents`.
2. Ingest validates (size, batch size, timestamp sanity), stamps identity,
   stores (`events` / `metric_samples` / `software_inventory`) and hands
   newly inserted non-metric events to the pipeline channel. The same
   transaction adds a row for the batch to `detection_queue`; it is deleted
   when the detections of the batch are stored. An acknowledged event is
   therefore evaluated also after a crash, a restart or a database outage.
   Open windows of threshold and sequence rules are in memory only and start
   empty after a restart.
3. The pipeline queue in memory (bounded by `pipeline.max_queue_events` and
   `pipeline.max_queue_mb`; when full, batches wait in `detection_queue` and
   are evaluated later, in order, within `pipeline.backlog_max_hours` and
   `pipeline.backlog_max_events`; what exceeds those is given up and counted
   in `GET /pipeline/stats` and `GET /system/status`) feeds the detection engine: match rules, stateful
   threshold, sequence and absence rules, behavioural baselines,
   threat-intelligence indicators and detection plugins. The engine also
   ticks every `pipeline.tick_secs` for absence rules.
4. Each `Detection` is stored and checked against `suppressions`; suppressed
   hits are recorded but go no further.
5. Grouping: a detection attaches to the live incident with the same
   `group_key` (unique partial index) or opens a new one. Severity only
   escalates automatically; counts, time range, MITRE/tags and linked events
   (capped by `pipeline.incident_max_linked_events`) are updated; the
   timeline records everything. A resolved or closed incident is never
   reopened by a new hit; a new incident is opened. A hit on a live incident
   after `pipeline.recurrence_notify_hours` without one is notified again.
6. `IncidentCreated` / `IncidentUpdated(Escalated)` trigger **AI analysis**
   when the AI policy allows it (AI is off until configured; minimum severity,
   a route for the task, data policy, local-only mode, daily token budget):
   classification + investigation; above a configured severity a second
   model may **verify** the first verdict (`verified` / `disputed`). AI output
   adjusts `confidence` (bounded), `ai_summary`, `potential_impact`,
   `recommended_response` and may *propose* remediation for actions whose
   policy allows AI proposals; it never changes status, never closes
   incidents, never approves or executes anything.
7. Notification policies are evaluated (trigger, severity, system, category),
   then throttling (with digests) and deduplication, then delivery with
   status tracking. The need for a notification is stored in the transaction
   of its cause (`notification_outbox`) and sent from the database
   (`notification_deliveries`, status `queued`), with retries for
   `notifications.retry_hours`. Delivery is at least once: a crash between
   the answer of the provider and storing it repeats the message.
8. Everything is written to `incident_timeline` and `audit_log`.

### AI safety rules

* Deterministic detection is the authority; LLM output is advisory metadata.
* All telemetry is untrusted input: it is placed in delimited data blocks
  (random boundary, neutralized control/bidi/zero-width characters), never in
  the instruction part of a prompt; output must be a single JSON object
  validated against a strict schema — after one repair retry anything else is
  recorded as `invalid_output` and ignored. Suspected injection is flagged.
* LLMs have **no tools**: no shell, no SQL, no network, no function calling.
* A data policy decides per provider class (local / external) which fields may
  leave the server (command lines, user names, IPs, host names, raw records,
  file paths); pseudonymization is applied before sending, secrets are always
  redacted, and "local-only" mode refuses every non-local provider. "Local"
  is checked, not declared: `is_local` is accepted only for loopback, private,
  CGNAT or ULA addresses (re-checked before every request; the
  local-provider HTTP client connects only to such addresses), unless an
  administrator marks the endpoint `trusted_endpoint`
  (`ai_service/locality.rs`). Changing local-only mode or the data policies
  needs `ai:egress`.
* Remediation is a fixed catalog of 16 typed actions. Proposals (from AI,
  rules or users) go through `remediation_policies`; approval by a user with
  `remediation:approve` is **always** required — automatic remediation is not
  supported (`require_approval: false` is rejected). With
  `remediation.require_distinct_approver` (default `true`) a user cannot
  approve their own proposal (409 `self_approval_forbidden`). Actions marked manual are
  operator tasks. Three host actions (isolate, release, stop a process) can be
  ordered from the agent helper by a signed document; they are off by default on
  the server and on every computer (SECURITY.md section 13). There is no general
  command channel to agents.

## 7. Plugins

Third-party modules are packaged as a signed `.ilpkg` archive (manifest +
WebAssembly module + optional README). The server verifies the Ed25519
signature against `trusted_signers` before a plugin can be enabled; a newly
installed plugin is always disabled, and unsigned or untrusted packages are
never executed. Plugins run inside a wasmi sandbox with no ambient authority
(no WASI, filesystem, network, clock or environment; the only import is
`ilios.log`), bounded memory and bounded execution (fuel), talk to the host
only through a JSON ABI, and are auto-disabled after repeated failures. See
[../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md) and
[../modules/PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md).

## 8. Deployment

* Server: native on Windows (Windows service `ilios-server`) or Linux
  (systemd `ilios-server.service`, `Type=notify`), from release archives,
  `.deb`/`.rpm` packages or an MSI, or Docker Compose (server + PostgreSQL,
  `deploy/docker`). The UI is served by the server itself.
* Agents: always native — MSI or install script + Windows services,
  `.deb`/`.rpm` or install script + systemd units. Docker is never required on
  monitored hosts.
* Any combination of server OS and agent OS is supported by design; multiple
  servers are independent instances (an agent belongs to exactly one).
* Installation, upgrade, backup and removal: [../install/INSTALL.md](../install/INSTALL.md).
