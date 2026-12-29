# ILIOS agent ⇄ server protocol — as built

The agent talks to the server over gRPC (tonic, HTTP/2). The schema is
`crates/ilios-proto/proto/ilios/agent/v1/agent.proto`, package
`ilios.agent.v1`, contract version `CONTRACT_VERSION = 1`
(`crates/ilios-proto/src/lib.rs`). The server side is in
`crates/ilios-server/src/grpc/` (`mod.rs`, `enroll.rs`, `link.rs`) and
`crates/ilios-server/src/ingest/`; the agent side is in
`crates/ilios-agent/src/transport/`, `enroll.rs`, `buffer.rs` and `update.rs`.

Event payloads are documented in
[EVENT_VOCABULARY.md](../architecture/EVENT_VOCABULARY.md). The REST API is in
[REST.md](REST.md). Security background is in
[SECURITY.md](../security/SECURITY.md).

---

## 1. Transport

| Item | Value | Source |
|---|---|---|
| Listener | `grpc.bind`, default `0.0.0.0:8444` | `config.rs` |
| URL handed to agents | `server.public_grpc_url`, default `https://localhost:8444`; must be `https://` | `config.rs` |
| TLS | rustls (ring). TLS 1.3 and TLS 1.2 are both enabled | `ilios-pki/src/tls.rs` |
| ALPN | `h2` | `grpc/mod.rs` |
| Client certificate | **optional at the TLS layer** on the single listener; when presented it must chain to the agent CA. `Enrollment` works without one; every `AgentLink` call requires one (checked per call) | `grpc/mod.rs` |
| Handshake | 10 s timeout, at most 256 concurrent handshakes | `grpc/mod.rs` |
| Compression | Server accepts and sends gzip on both services | `grpc/mod.rs` |
| Max message | 16 MiB (`MAX_MESSAGE_BYTES`) both ways | `ilios-proto` |
| Request timeout | 120 s; HTTP/2 keepalive 60 s | `grpc/mod.rs` |
| Update chunk | 256 KiB (`UPDATE_CHUNK_BYTES`) | `ilios-proto` |

Server certificate: issued by the internal ILIOS CA for `server.hostnames`
and served as leaf + CA. It is reissued automatically when it nears expiry.

**Agent client** (`transport/link.rs`): mutual TLS with the stored `agent.key`
/ `agent.crt`, trusting only the stored `ca.crt`, ALPN `h2`. Requests are sent
gzip-compressed when `compression` is on (default; env
`ILIOS_AGENT_COMPRESSION`). Responses in gzip are always accepted. **Fallback:**
if the server answers a call with `Unimplemented` mentioning gzip, the agent
turns gzip off for sending and retries with identity encoding. Reconnects use
exponential backoff with jitter. On `UNAUTHENTICATED` / `PERMISSION_DENIED` the
agent keeps buffering and its status message suggests
`ilios-agent enroll --force`.

---

## 2. Services and messages

```proto
service Enrollment {               // callable without a client certificate
  rpc Enroll(EnrollRequest) returns (EnrollResponse);
}
service AgentLink {                // mutual TLS
  rpc Hello(HelloRequest) returns (HelloResponse);
  rpc Heartbeat(HeartbeatRequest) returns (HeartbeatResponse);
  rpc SendEvents(EventBatch) returns (BatchAck);
  rpc GetConfig(GetConfigRequest) returns (ConfigResponse);
  rpc RenewCertificate(RenewCertificateRequest) returns (RenewCertificateResponse);
  rpc CheckUpdate(UpdateCheckRequest) returns (UpdateCheckResponse);
  rpc DownloadUpdate(UpdateDownloadRequest) returns (stream UpdateChunk);
  rpc Retire(RetireRequest) returns (RetireResponse);
}
```

| Message | Fields |
|---|---|
| `EnrollRequest` | `token`, `csr_pem`, `host_info_json` (bytes, JSON `HostInfo`), `agent_version`, `agent_name` |
| `EnrollResponse` | `agent_id`, `system_id`, `certificate_pem`, `ca_chain_pem`, `not_after_unix`, `update_public_key` (base64 Ed25519) |
| `HelloRequest` | `hello_json` (JSON `AgentHello`: host info, module manifests, capability reports, privilege mode) |
| `HelloResponse` | `server_time_unix_ms`, `config_version`, `server_version`, `contract_version` |
| `HeartbeatRequest` | `health_json` (JSON `AgentHealth`), `agent_time_unix_ms` |
| `HeartbeatResponse` | `server_time_unix_ms`, `config_version`, `renew_certificate`, `update_available`, `resend_hello`, `orders` (`SignedOrder`: `document`, `signature`; since 0.2) |
| `EventBatch` | `seq`, `events: [EventEnvelope]` |
| `EventEnvelope` | `id` (event UUID), `event_json` (canonical JSON of the event) |
| `BatchAck` | `seq`, `accepted`, `duplicates`, `rejected: [RejectedEvent{id, reason}]` |
| `GetConfigRequest` | `current_version` |
| `ConfigResponse` | `version`, `config_json` (JSON `AgentRuntimeConfig`) |
| `RenewCertificateRequest` | `csr_pem` |
| `RenewCertificateResponse` | `certificate_pem`, `ca_chain_pem`, `not_after_unix` |
| `UpdateCheckRequest` | `current_version`, `os`, `arch`, `package` |
| `UpdateCheckResponse` | `available`, `version`, `artifact_id`, `size_bytes`, `sha256`, `signature`, `file_name`, `release_notes` |
| `RetireRequest` | `replaced_by` (UUID of the agent that takes over) |
| `RetireResponse` | (empty) |
| `UpdateDownloadRequest` | `artifact_id`, `offset` |
| `UpdateChunk` | `offset`, `data` |

The JSON payloads are the serde types in `crates/ilios-core`.

---

## 3. Enrollment

### Bundle

`POST /api/v1/enrollment-tokens` returns a single string:

```text
ILIOS1.<base64url without padding of {"u": "<grpc url>", "f": "<CA SHA-256, 64 hex>", "t": "<token>"}>
```

Parsing rules (`ilios-pki`): unknown JSON keys are rejected; at most 8 KiB;
`u` must be `https://` and carry no credentials; `f` 64 hex characters;
`t` 1–512 printable ASCII characters.

```sh
# Linux, installed services: enroll as the service account
sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin < bundle.txt
```

```powershell
# elevated PowerShell (then re-apply the state\ ACL, see docs/install/INSTALL.md §9)
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" enroll --bundle-file .\bundle.txt
```

`--bundle-file <PATH>`, `--bundle-stdin` (one line from standard input) and
`--bundle <value>` are mutually exclusive. The file and stdin forms ignore
surrounding whitespace, CR/LF and a byte-order mark and accept UTF-8 or UTF-16
with BOM (`crates/ilios-agent/src/enroll.rs`). `--bundle <value>` exposes the
secret in process listings and shell history.

Instead of a bundle: `--server <url> --token <t>` with `--ca-fingerprint <hex>`
or `--ca-file <pem>`. `--name` sets the agent name (default: host name);
`--force` replaces an existing identity (from `ilios-agent enroll --help`).

### CA pinning

The enrolling agent has no CA yet, so it pins the fingerprint
(`client_config_pinned`):

* the chain the server presents must contain a certificate whose SHA-256
  equals the pinned fingerprint;
* the server's leaf must verify against **that CA alone** (WebPKI path
  validation, `serverAuth`, host name from the URL);
* the pinned CA itself is not accepted as the end-entity certificate.

After `Enroll` the agent checks that `ca_chain_pem` contains the pinned CA (a
CA certificate) and that the issued certificate verifies against it and
matches its key. Only then it writes `agent.key` (owner-only), `agent.crt`,
`ca.crt` and `identity.json` to its state directory.

### Server-side checks (`grpc/enroll.rs`)

| Check | gRPC status |
|---|---|
| Per-IP auth rate limit (`security.auth_rate_limit_per_minute`) exceeded | `RESOURCE_EXHAUSTED` |
| Token empty or longer than 256 | `UNAUTHENTICATED` |
| `csr_pem` empty or > 16 KiB, `host_info_json` > 256 KiB, `os_family` missing | `INVALID_ARGUMENT` |
| Token unknown, expired, revoked or used up | `UNAUTHENTICATED` "invalid or expired enrollment token" |
| CSR rejected | `INVALID_ARGUMENT` (the token use is not consumed) |

Token uses are counted atomically. Every attempt is audited; success publishes
`agent_enrolled`.

### Agent certificate

Issued by the internal CA (`ilios-pki`):

* the CSR must be ECDSA P-256 / SHA-256; it serves as proof of possession,
  and only its public key is used (the subject is ignored);
* subject `CN=<agent uuid>, O=ILIOS Agent`;
* SAN URI `urn:ilios:agent:<agent uuid>`;
* EKU `clientAuth`, key usage `digitalSignature`;
* random 128-bit serial; `not_before` backdated 5 minutes;
* lifetime from the setting `agents.certificate_days` (default 90, clamped to
  1–825).

Serial and fingerprint are stored in `agent_certificates`.

---

## 4. Identity on AgentLink

Every `AgentLink` call runs `identify()` (`grpc/link.rs`). The agent id is
taken **only** from the verified client certificate: SAN URI first, `CN`
as fallback.

| Condition | Status |
|---|---|
| No client certificate, unreadable certificate, no agent id, unknown serial | `UNAUTHENTICATED` |
| Certificate serial belongs to another agent / fingerprint mismatch | `PERMISSION_DENIED` |
| Certificate revoked | `PERMISSION_DENIED` "client certificate has been revoked" |
| Agent status not `active` | `PERMISSION_DENIED` "agent is disabled" |

Revoking an agent (`POST /api/v1/agents/{id}/revoke`) revokes all its
certificates. Identities are cached per serial.

### Renewal

* Server: `HeartbeatResponse.renew_certificate` is true when less than 1/3 of
  the certificate's lifetime remains.
* Agent: renews on that flag or when its own check (`identity::renewal_due`,
  < 1/3 left) fires. It generates a new key, sends `RenewCertificate`,
  requires the returned `ca_chain_pem` to contain the pinned CA, swaps the
  files atomically and reconnects. After a failure it retries after 1 hour.
* Server: issues the certificate with the same rules as enrollment and audits
  `agent.certificate_renew`. The certificate that asked stays valid until it
  expires, in case the answer is lost; all older ones of the agent are revoked.

Status file `docs/status/agent-core.md`: renewal on the server flag is
verified; the agent-side 1/3 trigger is unit-tested only.

### Retire: a computer that enrolls anew

`ilios-agent enroll --force` (and the Windows Setup wizard with a pasted
bundle) gives a computer a new identity. Without more, the server would keep
the old agent as a second, silent entry for the same computer. So, once the
server has issued the new identity and before the old files are removed, the
agent connects once more with the **old** certificate and calls `Retire` with
the id of the new agent.

* Server (`grpc/link.rs`): the caller is identified from its client
  certificate as on every `AgentLink` call, so an agent can retire only
  itself and only while it is `active`. `replaced_by` must be another agent
  that is `active`, belongs to the **same system** and enrolled within the
  last 15 minutes; otherwise `FAILED_PRECONDITION` and nothing changes. On
  success the caller's status becomes `revoked`, its certificates are revoked
  with the reason `replaced by agent <id> (the computer enrolled anew)`, and
  `agent.replace` is audited with the agent as actor. The revoked entry is
  kept, with its history, until an administrator deletes it.
* Agent (`enroll.rs`): best effort, 10 seconds at most. It is skipped when the
  old identity was issued by a different CA than the new one (another
  server). When the call fails, for example because the old agent was already
  revoked or deleted in the console, the enrollment still succeeds and a
  warning is logged.

---

## 5. Session flow

1. Connect, then `Hello` after every (re)connect, after a configuration change,
   on helper state changes and when the server sets `resend_hello`.
   The server accepts at most 512 module manifests, ignores invalid ones,
   updates the agent row, and publishes `agent_online` (on transition) and
   `agent_updated`. `AgentHello.update` (since 0.2, optional) is what the
   configuration of the computer says about updates: `package`, `enabled`,
   `allow_package_updates`. `AgentHello.response` (since 0.2, optional) is what it says
   about host actions: `enabled`, `actions` and `unavailable` (action → reason).
2. `Heartbeat` every `heartbeat_interval_secs` (default 30). The server stores
   `AgentHealth` and the applied configuration version. `AgentHealth.update`
   (since 0.2, optional) is the update that the agent is busy with: `version`,
   `phase` (`downloading`, `installing`, `delayed`, `refused`, `manual`) and
   `detail`. `AgentHealth.response` (since 0.2, optional) holds the `isolation` in force
   (`order_id`, `since`, `until`, `confirmed`) and the latest `orders` (`id`, `state`:
   `running`, `executed`, `refused`, `failed`; `detail`, `at`). Response flags:

   | Flag | Meaning |
   |---|---|
   | `config_version` | current configuration version; differs from the applied one → agent calls `GetConfig` |
   | `renew_certificate` | < 1/3 of the certificate lifetime left |
   | `update_available` | an enabled update newer than `agent_version` exists for the agent's OS and architecture and is offered to it (a staged rollout begins with a few agents) |
   | `resend_hello` | the server has not seen a `Hello` from this agent since it started |
   | `orders` | approved host actions for this agent, repeated until their result is known (SECURITY.md section 13). The agent passes them to its helper unchanged; an agent before 0.2 ignores the field |

   The agent logs a clock-skew warning from `server_time_unix_ms`.
3. `SendEvents` whenever the buffer holds events (section 6).

An agent is "online" while it is `active` and its last contact is within the
setting `agents.offline_after_secs` (0 = 3 × its heartbeat interval).

### GetConfig

Returns the full effective `AgentRuntimeConfig`; `current_version` is not
used to send a diff. Layering (`crates/ilios-server/src/agents/config.rs`):

* scopes `global` → `system` → `agent`;
* agent policies are deep-merged over the defaults;
* per module, `enabled` comes from the most specific scope that sets the
  module; `settings` are deep-merged.

Defaults: `heartbeat_interval_secs` 30, `batch_max_events` 500,
`batch_max_delay_ms` 2000, `buffer_max_mb` 512, `privacy`
{`collect_cmdline`, `collect_raw`, `collect_usernames`, `redact_patterns`,
`max_field_len`}, `modules` {id → {`enabled`, `settings`}}. `version` is the
agent's `config_version`. It is bumped by any REST change to module configs
or policies that covers the agent, and when the agent moves to another
system.

---

## 6. Event delivery

### Agent side: at-least-once

* Events are stored in a local SQLite buffer (WAL, `buffer.db` in the state
  directory) as the canonical JSON that goes on the wire, in insertion order.
  The buffer survives restarts and outages; when not enrolled or rejected,
  the agent keeps buffering.
* Batches are sent when `batch_max_events` is reached or after
  `batch_max_delay_ms`; a batch is kept under 16 MiB − 256 KiB.
* After a `BatchAck`: if `accepted + duplicates + rejected.len()` covers the
  batch, the whole batch is deleted. Otherwise only the rejected ids are
  deleted and the rest is sent again. Rejected events are dropped, not
  retried. Any error deletes nothing.
* Bound: `buffer_max_mb`. When an insert would exceed it, the lowest-severity
  events are evicted first, oldest first within a severity. Evictions are
  counted (`dropped_events`) and a `buffer_overflow` agent event is recorded.
* A batch that the buffer refuses (disk full, locked) is kept and repeated with
  growing delays for about two minutes while the collectors wait. What is then
  given up is counted in `dropped_events` and reported as `events_lost`. For an
  hour it also holds back the read positions of the collectors concerned, so a
  restart of the agent in that time reads the records again.
* A buffer file that SQLite reports as damaged is renamed to
  `buffer.db.corrupt-<time>` (the newest two are kept), a new one is started and
  a `buffer_corrupt` event is recorded.

### Server side: `SendEvents` (`grpc/link.rs`, `ingest/mod.rs`)

* More than `ingest.max_batch_events` (default 5000) events → `INVALID_ARGUMENT`.
* A storage failure → `UNAVAILABLE` "events could not be stored, retry
  later (`<id>`)"; nothing is acknowledged, so the agent resends.
* Per-event validation. A failing event goes to `rejected` with a reason:
  * size above `ingest.max_event_bytes` (default 256 KiB);
  * envelope `id` not a UUID, or nil, or different from the event's `id`;
  * JSON that is not an ILIOS event;
  * invalid `module` id (lowercase letters, digits, `.`, `_`, `-`, ≤ 96);
  * invalid `action` (≤ 64);
  * metric events without samples, with more than 1000 samples, non-finite
    values or bad names;
  * `ts` older than `retention.events_days`.
* A `ts` more than `ingest.max_future_skew_secs` (default 300) in the future is
  set to the receive time, tagged `ilios:ts_clamped`, and the original kept in
  `fields.ilios_original_ts`.
* NUL characters are replaced. `agent_id`, `system_id`, `os` and `host` are
  stamped from the server's agent record, not taken from the agent.
* The batch is stored in one transaction with `ON CONFLICT DO NOTHING`, then
  acknowledged. `duplicates` counts events already stored (same id) plus
  in-batch repeats. Clamped events are deduplicated by id across the
  retention window.
* Metric events go to `metric_samples`; `inventory` / software inventory
  events update `software_inventory` and are stored as a summary event with
  `package_count`.
* After commit the server publishes `events_ingested` and hands the batch to
  the detection pipeline (5 s timeout, then a warning).

---

## 7. Updates

### CheckUpdate

The server uses the **OS from the agent record** (not the request), filters by
`arch` and by `package` when non-empty, and returns the newest enabled
artifact whose version is greater than `current_version`.

### DownloadUpdate

| Condition | Status |
|---|---|
| `artifact_id` not a UUID | `INVALID_ARGUMENT` |
| Unknown artifact or another OS | `NOT_FOUND` |
| `offset` > size | `OUT_OF_RANGE` |

The server streams `UpdateChunk`s of 256 KiB starting at `offset`.

### Agent handling (`crates/ilios-agent/src/update.rs`)

* The download goes to `<state>/updates/<artifact>.part` and **resumes** from
  the size of an existing `.part` file. Every chunk's `offset` must match; more
  data than `size_bytes` discards the partial file. The file is promoted only
  when complete.
* Before anything is applied the artifact's SHA-256 must equal `sha256`, **and**
  the Ed25519 signature must verify against the `update_public_key` pinned at
  enrollment. `signature_v2` (tag `ILIOS-UPDATE-V2`) covers the digest, version,
  OS, architecture and package type; an agent that knows it accepts nothing else
  and refuses versions older than its own. `signature`, for agents of earlier
  versions, signs

  ```text
  "ILIOS-UPDATE-V1" || 0x00 || sha256(artifact)   (48 bytes)
  ```

  Keys and signatures are standard base64 (`crates/ilios-pki/src/signing.rs`;
  plugins use the tag `ILIOS-PLUGIN-V1`). A failing artifact is deleted, an
  `update_rejected` agent event is recorded, and the same artifact is not
  downloaded again for a day. After other failures the delay per version and
  hash grows from 5 minutes to a day, across restarts of the agent.
* `binary`: the new file must start and print the announced version; then
  atomic replacement of the executable and exit code 75 so the
  service manager restarts the agent (Windows: the running exe is moved aside).
  The previous executable is kept until the server has answered a `Hello` of the
  new version, and restored when that does not work out
  (`crates/ilios-agent/src/rollback.rs`; event `update_rolled_back`).
* `deb` / `rpm` / `msi`: only with `allow_package_updates = true` in
  `agent.toml`; the privileged helper copies the package into its own folder,
  verifies the copy against its own pinned key and starts the installer outside its
  own service (`crates/ilios-agent/src/installer.rs`; events `update_installed`,
  `update_failed`). Without the flag, health reports that a manual installation is required.

Status (`docs/status/agent-core.md`): verification and rejection are
verified; binary apply is verified against a temporary target only; package
apply and the Windows exe swap are not verified end-to-end.

---

## 8. Helper IPC (local, not network)

With privilege separation the agent runs an unprivileged main process and a
privileged collector helper (`ilios-agent helper`), which has no network
access and no identity material. They talk over local IPC (`crates/ilios-agent/src/ipc/`):

* Framing: 4-byte big-endian length, then one UTF-8 JSON document
  (`ToHelper`: `Hello`, `Configure`, `Probe`, `InstallPackage`, `Ack`,
  `Contact`, `Stop`; `FromHelper`: `Hello`, `Capabilities`, `Events`, `Health`,
  `InstallResult`, `Error`, `Restart`). Frames over 16 MiB are refused and the
  connection is dropped. Both processes run the same executable; a different
  `IPC_VERSION` (now 3) ends the session.
* Each `Events` batch has a number. The main process sends `Ack` once the batch
  is in its buffer (`stored: true`) or was given up (`stored: false`, see
  section 6); only the first moves the saved read positions of the helper's
  collectors on. The helper keeps unconfirmed batches in memory and sends them
  again to the next session. After `Stop` the helper stops its modules, delivers
  what is left, waits up to 5 s for the acknowledgements and closes the session.
* Linux: Unix domain socket, mode `0600`, owned by the agent account when the
  helper runs as root. The peer uid of each connection (`SO_PEERCRED`) must be
  root, the helper's uid or the agent account's uid. The main process accepts
  a helper running as root or as its own uid.
* Windows: named pipe created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, remote
  clients rejected, a protected DACL (`D:P`) granting access only to
  LocalSystem, the agent account and the helper's own account. The client's
  token user SID is checked against the same set. The main process accepts only a
  pipe whose owner is LocalSystem, Administrators or its own account.

Running the helper as LocalSystem / a Windows service has not been verified
(it needs Administrator). See [SECURITY.md](../security/SECURITY.md).
