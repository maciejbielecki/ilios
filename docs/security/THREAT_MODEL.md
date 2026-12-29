# ILIOS threat model

This threat model covers ILIOS as it is built today: `ilios-server`, the
native `ilios-agent` (Windows and Linux), the React UI, the PostgreSQL
database, the LLM and notification integrations and the plugin sandbox. The
mechanisms it refers to are described, with file references, in
[SECURITY.md](SECURITY.md). Verification status comes from
[docs/status](../status/).

ILIOS is a monitoring system. It reports what happens on a host; it does not
prevent it. Several residual risks below follow from that.

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Master key | `ILIOS_MASTER_KEY` or `<data_dir>/master.key` | Decrypts every secret at rest, including the CA and update-signing keys. |
| Agent CA private key | `pki_authorities.private_enc` (sealed) | Issues agent client certificates and the server certificate. |
| Update-signing key (Ed25519) | `pki_authorities.private_enc` (sealed) | Agents install any newer binary signed with it. |
| Pinned update key of an agent | `<state_dir>-helper/update.pub`, writable by root / Administrators only | Decides whose updates the privileged helper installs. |
| Server TLS key | `<data_dir>/tls/server.key.enc` (sealed) | Impersonating the server towards agents and browsers. |
| Agent identities | `agent.key` / `agent.crt` in the agent state directory; `agent_certificates` | Authenticate telemetry to the server. |
| Telemetry and events | agent `buffer.db`; server `events`, `metric_samples`, `software_inventory` | Sensitive host data (command lines, users, IPs, paths); also the evidence base for detection. |
| Stored credentials and secrets | TOTP secrets, LLM API keys, notification channel configs (sealed); password, session, token, recovery-code hashes | Account takeover, abuse of third-party accounts. |
| Audit log | `audit_log` (HMAC chain keyed from the master key; `<data_dir>/audit-chain.keyed`) | Accountability for every administrative action. |
| Incident data | incidents, detections, timeline, AI analyses, reports | Reveals what was detected and how it is handled. |
| Admin sessions and API tokens | browser cookie, automation secrets | Full control of the platform. |
| Detection configuration | rules, suppressions, threat intel, module configs, privacy policy | Silencing detection or collection is an attacker goal. |

## 2. Actors

| Actor | Capabilities assumed |
|---|---|
| External network attacker | Reaches ports 8443/8444, can observe or tamper with traffic on the path, no credentials. |
| Malicious or compromised monitored host (incl. root / Administrator) | Full control of one host and its agent, its key and its state directory. |
| Malicious insider, per role | `viewer`, `analyst`, `operator` or `admin` account (see the permissions in `crates/ilios-core/src/rbac.rs`). |
| Compromised LLM provider or malicious model output | Sees what the data policy lets through; returns arbitrary text. |
| Attacker who controls telemetry content | Can make events contain chosen text (log lines, file names, command lines) without owning the host. |
| Malicious plugin author | Can produce `.ilpkg` packages, possibly with a stolen or trusted signing key. |
| Attacker who reads database backups | Read access to a PostgreSQL dump, not to the master key. |
| Attacker with database write access | Can modify rows, not the server host. |
| Attacker with server OS access | Reads `data_dir`, process memory and environment, or runs as the service account. |

## 3. Trust boundaries

```
 browser ──HTTPS 8443──► ilios-server ──► PostgreSQL
                         │   │   │
          agent main ◄─gRPC 8444 (TLS / mTLS)
             │                 │   └──► notification services (HTTP / SMTP)
          IPC (socket/pipe)    └──────► LLM providers (HTTP)
             │
          agent helper ──► OS sources (journal, event log, /proc, files …)

 plugin sandbox (wasmi) inside ilios-server
 admin ──► CLI / filesystem on the server host
```

## 4. STRIDE analysis per boundary

Legend: S spoofing, T tampering, R repudiation, I information disclosure,
D denial of service, E elevation of privilege.

### 4.1 Browser ⇄ server (HTTPS, REST, WebSocket)

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S | Credential guessing | Argon2id (`auth/password.rs`), lockout with 423 after `login_max_failures`, strict per-IP rate limit (`auth/ratelimit.rs`), constant-time handling of unknown users, the same lockout answer for them | Lockout can be used to lock out a known user (DoS by design). Rate limits are per IP, in memory, per process. |
| S | Session theft | Opaque token, only SHA-256 stored (`auth/session.rs`), `HttpOnly; SameSite=Strict; Secure`, idle + absolute expiry, revocation | With `http.tls = off` the cookie has no `Secure` flag and no HSTS is sent; the proxy must add them. |
| S | Second factor bypass | TOTP, passkeys and recovery codes, replay protection, `require_mfa_for_admins` (`api/auth.rs`) | MFA is optional by default. TOTP replay protection is per process and lost on restart. |
| S | Unclaimed fresh install | `POST /setup` works only while no user exists (advisory lock) | Until setup is done, the first client to reach 8443 becomes admin. |
| E | Leaked administrator API token | No token can change users, sessions, tokens, security or egress settings or approve remediation; 90 days default lifetime; ends with a password change (`auth/mod.rs`, `api/settings.rs`) | What the scopes allow otherwise, including agent updates with `updates:manage`, and with `ai:write` the choice among the AI providers that people have set up. |
| S | Forged or replayed login through the provider | PKCE, state and nonce bound to the browser, signature and claims of the ID token checked (`auth/oidc/`) | Whoever controls the provider controls every linked account and, with a mapped group, becomes administrator; that opens an incident. Disabling somebody there does not end open sessions |
| E | Session left open or stolen | Changing users and creating tokens needs the password (and second factor) from the last 10 minutes (`POST /auth/confirm`) | Within 10 minutes of a login no confirmation is asked. Everything else works with the session alone. |
| T | CSRF | `X-CSRF-Token` on cookie-authenticated mutations, `SameSite=Strict`, no CORS | — |
| T | Cross-site WebSocket hijacking | Ticket (30 s, single use) or cookie + same-origin `Origin` (`realtime.rs`) | Ticket travels in the query string and may appear in proxy logs for its 30 s lifetime. |
| T | XSS / clickjacking | CSP without inline scripts, `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`; AI report Markdown treated as untrusted, HTML reports in a `sandbox=""` iframe (frontend.md) | CSP allows `'unsafe-inline'` styles. UI pages were not verified against a live server by the frontend team. |
| R | Denying an action | Hash-chained audit log; generic `http.<method> <route>` entries for calls handlers do not audit (`audit.rs`, `http/mod.rs`) | See 4.5. |
| I | Eavesdropping | TLS 1.2/1.3 via rustls + ring; HSTS | Browsers must trust the internal CA; operators who click through warnings lose the protection. |
| I | Secrets in API responses | Write-only LLM keys (`has_api_key`), masked channel secrets (`********`) | — |
| D | Request floods | Per-IP token buckets, body limit, 30 s request timeout, 20 s for the headers, limits for connections and TLS handshakes in total and per client (`http/limits.rs`) | Without `trusted_proxies`, all clients behind a proxy share one bucket and one connection limit. An attacker with many addresses can still use up the total. In-memory buckets do not survive restarts. |
| E | Privilege escalation via API | Permission guard on every route (`permission_matrix_per_role`), scopes ∩ role for tokens, `session_required` for account-security operations | See the insider table in 4.10. |

### 4.2 Agent ⇄ server (gRPC, port 8444)

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S | Fake server during enrollment | CA pinned by SHA-256 fingerprint; leaf must verify against the pinned CA alone (`ilios-pki/src/tls.rs`) | An attacker who gets the bundle and the CA key can impersonate the server; the bundle is a secret until used. |
| S | Rogue agent enrollment | One-time token (hash at rest, atomic use, expiry, revocation), strict rate limit, audited (`grpc/enroll.rs`) | Anyone holding an unused token can enroll an agent into that system until it expires or is used up. |
| S | Agent impersonation | mTLS against the agent CA; identity only from the verified certificate; serial + fingerprint lookup (`grpc/link.rs`) | An attacker who copies `agent.key` from a host impersonates that agent until it is revoked or the certificate expires. |
| T | Spoofed ids in events | `agent_id`, `system_id`, `os`, `host` overwritten from the agent record (`ingest/mod.rs`) | An agent can still send arbitrary event *content* for its own system (any module, category, action). |
| T | Timestamp games | Future timestamps clamped and tagged; events older than retention rejected | Back-dated events inside the retention window are accepted and can confuse ordering. |
| T | Malicious update | SHA-256 + Ed25519 over digest, version, OS, architecture and package type, key pinned at enrollment, older versions refused, rejected artifacts deleted (`ilios-agent/src/update.rs`) | Uploading and deleting updates needs `updates:manage`, held only by `admin`, an upload in a session also needs a recent confirmation, and an API token the scope by name (`api/agent_updates.rs`, `ilios-core/src/rbac.rs`). Whoever holds the database and the master key can still sign updates; see 4.11. |
| R | Agent denies sending | Events stored with the authenticated agent id; enroll and renew audited | — |
| I | Traffic interception | TLS 1.2/1.3, mutual authentication | — |
| D | Flooding by an agent | Batch limit (`ingest.max_batch_events`), event size limit, bounded pipeline queue with shedding (server-pipeline.md) | A compromised agent can still fill storage within those limits; shed batches are stored but not evaluated by detection. |
| D | Revocation lag | Serial lookup on every call, 30 s identity cache, invalidated on revoke/disable. A renewal revokes every older certificate except the one that asked for it | No CRL/OCSP. The certificate used for the renewal stays valid until the next renewal or its expiry. |
| T | One agent poisons shared data | Module schemas and defaults come from the majority of the agents; settings are accepted when any reported schema accepts them (`api/module_config.rs`) | An attacker with more agents than there are honest ones reporting a module can still choose what the catalog shows. |
| E | CSR asks for CA or server rights | Subject and extensions ignored; only the public key used | — |

### 4.3 Agent main ⇄ helper (IPC)

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S | Another local user poses as main or helper | Linux: socket 0600 + `SO_PEERCRED` uid check both ways. Windows: protected DACL, `first_pipe_instance`, remote clients rejected, client SID check, and main refuses a pipe that is not owned by SYSTEM, Administrators or itself (`ipc/transport.rs`) | Whoever takes the pipe name first keeps the helper from serving it (denial of service, reported as `module_failed`). |
| T | Forged events from the helper | Only an authorised peer can connect | Events from the helper are trusted by main. |
| E | Compromised main escalates through the helper | Fixed command set. Packages are copied to a folder only the helper can write and verified there, against a key only root / Administrator can change; version, OS and package type are part of the signature; `allow_package_updates` is enforced in the helper; its state files are written without following links (`helper.rs`, `trust.rs`) | The key is adopted from the main account once, at the first start of the helper (Linux, upgrades); see section 5, item 10. |
| D | Oversized frames | 16 MiB frame cap, cancel-safe reader | Killing the helper stops privileged collectors; main reports `module_failed`. |

### 4.4 Collectors ⇄ monitored OS

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S/T | Root / Administrator forges or suppresses telemetry | None possible on the host itself. Absence and `agent-stopped-not-restarted` rules notice a silent agent; agent self-events `agent_stop`, `module_failed` | Full control of that host's telemetry. |
| T | Attacker-controlled text in logs/paths | Normalization; data treated as untrusted downstream (detection, AI) | Detection rules can be evaded by attackers who know them. |
| I | Collection of secrets | Files that hold credentials (shadow, private keys, `.pgpass`, cloud credentials, ILIOS' own keys …) are never tailed and their content never leaves the host, whatever the module settings say (`ilios-collectors/src/protected.rs`); built-in redaction always applies and a policy can only add to it; secret scanner emits fingerprints only; shadow hashes never stored | The list is by name, extension and content markers: a secret in a file with an ordinary name can be read by whoever holds `modules:write`. Redaction is regex-based. |
| D | Short-lived activity missed | Real-time sources where implemented (inotify, ReadDirectoryChangesW, netlink proc connector, event log) | Polling collectors (network, services, scheduled tasks, security config, …) miss changes that revert between polls. `windows.etw` is not implemented. |
| D | Collector crash | Per-module supervision with panic isolation (`runtime.rs`) | Isolation verified in dev/test builds only (see section 5). |

### 4.5 Server ⇄ PostgreSQL

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| T | SQL injection | Bound parameters everywhere; `sqlf!` only for structure | — |
| T | Tampering with rows | Keyed audit chain (HMAC-SHA256 with a key derived from the master key, never stored in the database) detects edits, deletions in the middle and a chain recomputed without the key (`audit.rs`); a sealed mark in the data directory detects deleted newest entries (`audit/tail.rs`) | Entries deleted within about a second, or together with the mark (then `audit.tail_created` appears). Whoever holds the master key can recompute the chain. Restoring a pre-upgrade database under a data directory that already holds `audit-chain.keyed` needs that file removed (see SECURITY.md §7). Role, status and settings columns are not integrity-protected. |
| I | Reading backups | Secrets sealed with the master key and bound to their row (AAD) | Telemetry, incidents, AI results, the audit log and masked channel configs are plaintext. Recovery codes are unsalted SHA-256 of about 50-bit values. |
| I | Eavesdropping on the DB link | sqlx built with rustls/ring | Setup connects to a database on another computer only encrypted and writes `sslmode=require`; the server warns at start about a remote database without it. `require` does not check the certificate (use `verify-full`). Not verified against a real remote server; the default URL uses `127.0.0.1`. |

### 4.6 Server ⇄ LLM provider

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| I | Telemetry leaves the network | Data policy per class, pseudonymization, secrets always redacted, local-only mode (`ilios-ai/src/privacy.rs`, `ai_service/policy.rs`). `is_local` is accepted only for loopback, RFC 1918, CGNAT and IPv6 ULA addresses (host names must resolve only to such addresses), never for a hosted kind on its default endpoint, and is re-checked before every request; a failed check is `blocked_by_policy` and nothing is sent. Local providers connect only to addresses that pass the same filter and use no proxy (`ai_service/locality.rs`, `ilios-ai/src/provider/http.rs`). `trusted_endpoint` and the egress-relevant policy fields need `ai:egress` (admin only). | The save-time / pre-request check and the connection resolve the name separately (each result is filtered). An administrator can mark any non-hosted endpoint trusted. Redaction is heuristic. |
| E/I | SSRF via provider URLs | Link-local and metadata addresses always refused, private ones need `ai:egress`; upstream error texts are not returned (`ilios-ai/src/provider/http.rs`, `api/ai.rs`) | Behind an outgoing proxy the proxy resolves names. Providers saved before this check may keep private addresses. |
| T | Prompt injection via telemetry | Fixed system part, random 128-bit boundary, neutralization and character stripping, injection heuristic, strict JSON validation | Heuristics reduce, not remove, the risk; a model can still be steered within the allowed output schema. |
| T | Malicious model output | Strict schema, one repair retry then `invalid_output`, confidence bounded ±0.15, never changes status, remediation proposals only within policy, approval always required | Wrong but well-formed advice is possible; it is labelled as AI and advisory. |
| E | Model gets capabilities | No tools / function calling / shell / SQL / network | — |
| I | API key leakage | Keys sealed, never in URLs/logs/errors, redirects not followed. A stored key stays with its server: changing scheme, host or port needs the key again, and `models_url` must be on the same server | Adapters were verified against mocks only. |

### 4.7 Server ⇄ notification services

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| I | Secrets in errors/logs | Redaction in every error and receipt | — |
| I | Stored channel secret sent to another server | Changing the server of a channel needs its secrets again (`ilios_notify::merge_secrets`) | — |
| E/I | SSRF via channel URLs | Only http/https, no credentials in URL, redirects not followed | Link-local and metadata addresses are refused, private ones only with `notifications.allow_private_addresses = false` (default true). Until then an `integrations:write` user can make the server send requests to internal addresses. DNS rebinding remains. |
| E/I | SSRF via threat lists and the advisory mirror (`rules:write`) | The same address filter as for channels, redirects not followed, sizes and times limited, checking a list and changing the mirror need a login session and are audited (`ilios-notify/src/download.rs`, `api/threat_lists.rs`, `api/osv_sync.rs`) | The same setting decides about private addresses, so by default an account with `rules:write` can make the server fetch from internal addresses. Checking a list shows up to 20 entries and 10 rejected lines (100 characters each) of the answer, and errors tell whether something answers there. |
| S/T | Forged webhooks at the receiver | HMAC-SHA256 `X-Ilios-Signature` + `X-Ilios-Timestamp` | Replay protection depends on the receiver. |
| I | SMTP downgrade | STARTTLS mandatory when configured; insecure AUTH needs `allow_insecure_auth` | — |
| D | Alert storms | Throttle with digest, slots of their own for critical alerts, dedup; their state is stored in the database and survives a restart | A message that was being sent when the server stopped can arrive twice. |

### 4.8 Plugin sandbox ⇄ host

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S/T | Unsigned or modified package | Ed25519 over manifest + wasm against `trusted_signers`; unsigned never enabled; signer revoke disables | README is not signed. A stolen signer key signs anything until the signer is revoked. |
| E | Escape from the sandbox | wasmi interpreter, no WASI, only `ilios.log` imported, no imported memory/table/global | Depends on the correctness of wasmi. |
| D | Resource exhaustion | Fuel 100 M per call, 64 MiB memory, I/O size caps, trap isolation, auto-disable after 5 failures | No wall-clock timeout in addition to fuel; an interpreter is slower than a JIT. Auto-disable not verified in the server. |
| T | Malicious archive | In-memory parsing with size/entry limits, traversal/symlink/zip-bomb rejection | — |
| T | Plugin output abuse | Strict ABI validation, detection vs enrichment separation | A trusted plugin can create or hide its own detections. |

### 4.9 Administrator ⇄ CLI / filesystem on the server host

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| E | Local access bypasses the API | `admin create-user` / `reset-password` / `reset-mfa` audit as `system`/`cli`; key files owner-only; systemd unit runs as `ilios` with hardening | Anyone who can read the config and the master key, or run as the service account, controls the platform. |
| E | A local user plants the configuration before the installation (Windows) | Installers and services refuse a configuration file or folder at the default location that other accounts own or can write (`secure_fs::check_privileged_config`, `Assert-AdminOwned`) | Installation as Administrator not run end to end. |
| I | Passwords on command lines | Database scripts pass them through standard input or `PGPASSWORD` | `--db-url` with a password is visible while the command runs; use `ILIOS_DATABASE__URL`. |
| I | Key files readable | `secure_fs` owner-only files (Unix 0600, Windows protected DACL) | Permissions of an existing `master.key` are not re-checked at load. |

### 4.10 Malicious insider by role

| Role | Can do (by permission) | Notable abuse potential |
|---|---|---|
| `viewer` | Read dashboards, systems, agents, events, incidents, rules, AI, integrations (masked), modules (secret settings masked), reports except `compliance_audit`, remediation | Reads all telemetry, including command lines if collected. |
| `analyst` | Viewer + edit incidents, request AI analysis, write reports, propose remediation | Close or mark incidents false positive; trigger AI analyses that send (policy-filtered) data to configured providers. |
| `operator` | Analyst + write systems, agents, enrollment, rules, AI providers and the non-egress AI policy, integrations, modules | Install and enable plugins signed by an already trusted signer. Add LLM providers and route tasks to them; mark a provider local only if its address is inside the network (no `trusted_endpoint`, no change of local-only mode or of the external/local data policies, which need `ai:egress`). Disable or edit detection rules and suppressions (not those about ILIOS itself). Point notification channels at internal addresses. Cannot upload agent updates (`updates:manage`) or approve remediation. |
| `admin` | Everything, including `users:manage`, `settings:write`, `pki:manage`, `remediation:approve`, `updates:manage`, `ai:egress`, `audit:read` | Everything an operator can, plus agent updates (code execution on agents with `update.enabled = true`), trusted signers, AI egress decisions, remediation policies and approvals, users and roles. Approving one's own remediation proposal is refused while `remediation.require_distinct_approver` is on (default), but an administrator can turn it off or create a second account; both are audited. Cannot rewrite the audit chain through the API. |

### 4.11 Agent update trust chain

1. An administrator (`updates:manage`) uploads a build with `version`, `os`,
   `arch` and `package` (`binary`, `msi`, `deb`, `rpm`).
2. The server computes its SHA-256 and signs `"ILIOS-UPDATE-V2"` over digest,
   version, OS, architecture and package type (and `"ILIOS-UPDATE-V1" || 0x00 ||
   digest` for agents of earlier versions) with the Ed25519 update-signing key (`ilios-pki/src/signing.rs`).
   The private key is stored in `pki_authorities` (purpose `update_signing`),
   sealed with the master key (`ILIOS_MASTER_KEY` or `<data_dir>/master.key`).
3. Agents receive the public key at enrollment and verify the digest and
   signature before installing (`ilios-agent/src/update.rs`). The privileged
   helper uses its own copy, `<state_dir>-helper/update.pub`, which the main
   process cannot change, and works on its own copy of the package. It refuses
   an older version. Only root / Administrator can replace the key
   (`ilios-agent pin-update-key`).
4. The update is offered at once to every enabled agent with the same `os`
   and `arch` (and package type) whose version is lower, or in stages when the
   upload says so (`grpc/link.rs`, `rollouts.rs`).
5. On the agent, `binary` packages are installed automatically while
   `[update] enabled = true` (default); `msi`/`deb`/`rpm` packages also need
   `allow_package_updates = true` (default `false`).

Residual risk: whoever controls the server database together with the master
key (or the running server process) can sign any build. The agent-local
switches `update.enabled` and `allow_package_updates` are the defence on
hosts where that is not acceptable.

### 4.12 Host actions (`isolate_host`, `release_host`, `stop_process`)

Off by default, in two places. How an order looks and where it is checked:
SECURITY.md section 13. On a computer without `[response] enabled = true` none
of the four attackers below gets anything done with an order.

| Stolen | Can | Cannot |
|---|---|---|
| **Session of an administrator** | Propose host actions. While the session counts as confirmed (up to 10 minutes after a login or `POST /auth/confirm`): approve those of somebody else, or switch the four-eyes rule off and approve its own; both are audited. Reject proposals. See which computers allow what | Approve its own proposals while the four-eyes rule is on. Without confirming again after these 10 minutes (password and second factor, passkey or login provider): approve, switch `remediation.host_actions` on, or switch the four-eyes rule off. Allow anything on a computer that does not allow it. Send anything but the three actions; isolate longer than 72 hours; stop a process that is in no event, or one of the system. |
| **Server** (its process, or database and master key) | Sign any of the three orders for every computer that allows them, without approval and unseen in the audit log. Isolate again and again. Send agent updates, which is worse: they run any program with full rights where `update.enabled = true` | Run a command or a script by an order. Change `[response]` on a computer. Isolate a computer for longer than 72 hours with one order, or against `ilios-agent response release`. Stop processes that the helper protects |
| **Main process of an agent** (the unprivileged account) | Hold orders back. Say that the server answers when it does not, so a legitimate isolation stays until its end although the server is unreachable; or not say it, so an isolation is lifted after 2 minutes. Report false results. Pass the same order again (refused: used id) | Make an order, change one, or use one made for another computer or one that has expired: signature, agent id, time window and used ids are checked by the helper with data this account cannot write. Name another address as the ILIOS server. Change `[response]` |
| **Signing key alone** (without a way to the agents) | Sign valid orders and updates | Deliver them: an agent takes orders only from the server it is connected to with mutual TLS. Together with a compromised main process on a computer: the three actions there |

Replay: an order names one agent, is valid for 15 minutes and its id is accepted once; ids are kept on
disk for 90 days, so a clock that was set back does not make an old order valid again soon.

Denial of service: isolation is itself one. It ends by itself (kernel timeout on
Linux, end of the helper process on Windows, the stored end time on both), is
undone when the server cannot be reached with it, and can be ended locally.

Residual risk: the signing key is shared with agent updates. A separate key for orders would not help
while both are kept by the same server.
*Operator:* allow host actions only on computers where they are wanted; keep
`remediation.require_distinct_approver` on; watch the audit entries `response.*`
and the event `response_refused` with `high` severity (an order with a wrong
signature reached a computer).

### 4.13 Devices without an agent ⇄ server (syslog)

Off by default: nothing listens until `[syslog]` in `server.toml` names an
address. Syslog has no authentication. A device is recognised by the address its
messages come from, and nothing else.

| | Threat | Implemented mitigation | Residual risk |
|---|---|---|---|
| S | Forged messages of a registered device | Messages of unregistered addresses are dropped. Incidents that consist only of device events get no automatic AI analysis, and no action can be directed at a device (`intake/syslog/mod.rs`) | Over UDP, whoever reaches the port can write any sender address, and so invent logins, attacks and incidents under the name of a device or bury real ones. Over TCP and TLS the address is harder to forge, but every program on or behind that address can still write: with TLS only the server shows a certificate. |
| T/I | Reading or changing messages on the way | TLS listener (`tls_bind`) | UDP and TCP are not protected. Many devices offer nothing else. |
| R | Hiding by silence | `silence_minutes` reports a device that sends nothing | Off by default; forged messages keep it quiet. UDP loses messages without a trace. |
| T | Hostile text in messages | Length limited, control characters removed, treated as untrusted text like all telemetry | See 4.6 for text that is meant for the AI. |
| D | Flooding | Limits per device (`max_per_minute`) and for all (`max_per_second`), a bounded queue, limits for connections per address and in total. Senders that are not registered have 16 connections of their own, two per address, and cannot take those of the devices | Forged datagrams use up the limit of the device they name, so its real messages are dropped (counted and shown in the system status). |

*Operator:* allow the port only from the network of the devices, best one of their
own; prefer TLS or TCP; treat device events as hints and confirm them on the
device before acting.

## 5. Residual risks and gaps

**Remediation four-eyes: mitigated, residual risk remains.** With
`remediation.require_distinct_approver = true` (default; changing it needs
`settings:write`, admin only, audited, and to switch it off a confirmed
session) a user cannot approve a remediation
they proposed (409 `self_approval_forbidden`, audited as denied;
`pipeline/remediation.rs`, test `remediation_self_approval_is_refused`).
Rejecting one's own proposal is allowed; AI and rule proposals are not
affected. Approval is the only path to `approved`/`executing`. Not closed: one
person with two accounts, or an administrator who creates a second account or
turns the setting off, can still act alone; each of those steps is in the
audit log. A site with a single administrator must create a second approver
or turn the setting off.


Each item states the risk plainly and what an operator can do about it.

1. **Root / Administrator on a monitored host owns that host's telemetry.**
   They can forge or suppress events, stop or kill the agent and read
   `agent.key` to impersonate the agent from elsewhere. Only absence and
   `agent-stopped-not-restarted` / agent self-event rules notice a silenced
   agent.
   *Operator:* alert on `agent_offline` and the agent-health rules; revoke the
   agent of a host you believe compromised and re-enroll after rebuilding;
   correlate with sources that host's root does not control.

2. **Compromise of the server host or of the master key exposes every
   secret.** With the master key and database an attacker decrypts the CA and
   update-signing keys, issues agent certificates, **signs agent updates that
   every agent installs**, and reads TOTP secrets, LLM keys and channel
   credentials.
   *Operator:* keep the server on a dedicated, patched host; restrict shell
   access; store `ILIOS_MASTER_KEY` outside the data directory backup;
   consider `update.enabled = false` on critical agents and update them
   manually.

3. **Database compromise without the master key.** Telemetry, incidents, AI
   results, audit log, users and roles are readable; with write access, roles,
   agent status, settings, rules and trusted signers can be changed, and the
   newest audit entries can be deleted unnoticed. Edited audit rows, and a
   chain recomputed without the master key, are detected by
   `GET /audit/verify`. Sealed secrets stay protected.
   *Operator:* keep PostgreSQL local or on a private network with its own
   authentication; encrypt and access-control backups; export the audit log
   to external storage.

4. **The audit log can be cut by whoever controls the server host.** Deleting the
   newest entries in the database is detected by a mark in the data directory;
   somebody who can also delete that file leaves only an `audit.tail_created`
   entry. Rebuilding the chain needs the master key.
   *Operator:* export `GET /api/v1/audit` regularly to write-once storage and
   compare the last exported hash with the live chain.

5. **No CRL/OCSP.** Revocation is a serial lookup on the ILIOS server only.
   Browsers and other TLS clients cannot learn that a certificate was
   revoked. After a renewal the certificate that asked for it stays valid until
   the next renewal or its expiry; all older ones are revoked.
   *Operator:* revoke agents promptly; shorten `agents.certificate_days` if
   needed.

6. **TOTP replay protection is per process.** Restarting the server allows a
   captured code to be reused within its time window. A second server on the
   same database does not start (`db/instance.rs`).
   *Operator:* use TLS so codes cannot be captured in transit; passkeys do
   not have this problem.

7. **Circuit-breaker, rate-limit, WebSocket-ticket and TOTP-replay state is in
   memory.** A restart resets rate limits and breaker state. Detection engine state (threshold
   windows, sequences) is also in memory; behaviour baselines are saved every
   5 minutes.
   *Operator:* avoid unnecessary restarts during incidents.

8. **Panic behaviour in release builds.** `docs/status/agent-core.md` recorded
   `panic = "abort"` in the release profile, which let one collector
   panic stop the whole agent. The root `Cargo.toml` `[profile.release]` no
   longer sets `panic` (default `unwind`, with a comment requiring it), so
   panic isolation holds in release builds: the agent's runtime tests,
   including a panicking collector, pass with `cargo test --release` on
   Windows (2026-12-18; not repeated on Linux).
   *Operator:* watch for `agent_stop` and `module_failed` events; the service
   manager restarts the agent (`Restart=always`).

9. **Helper placement relies on free-text manifest permissions.** A module can
   end up in the privileged helper (or not) based on word matching.
   *Operator:* check `ilios-agent modules` output for where each module runs;
   use `helper_modules` deliberately.

10. **Helper and main process: mitigated, residual risk remains.** The helper
    no longer trusts anything the main account can write: the update key, the
    staged package and the state of its modules live in `<state_dir>-helper`,
    and it enforces `update.enabled` and `allow_package_updates` itself. On
    Windows an enrollment run as Administrator pins the key. On Linux, and after
    an upgrade from an earlier version, the helper takes it over from
    `identity.json` once, at its first start. An agent account that is already
    compromised at that moment could supply its own key.
    *Operator:* on a host you do not trust, run `ilios-agent pin-update-key`
    after a fresh enrollment; it pins the key of that enrollment.

11. **Agent updates: mitigated, residual risk remains.** Upload and delete
    need `updates:manage` (admin only; a token of an administrator only with this
    scope), an upload in a session also a recent confirmation;
    test `agent_updates_need_admin_only_permission`. An upload is offered at
    once to every matching agent unless it is rolled out in stages, one failing
    computer stops the rollout of a small fleet, and anyone with the
    database and the master key can sign builds (4.11).
    *Operator:* keep the number of administrators small; monitor
    `agent_update.*` audit entries; set `update.enabled = false` where updates
    are rolled out manually; leave `allow_package_updates = false` unless
    package updates are wanted.

12. **SSRF by notifications, threat lists and the advisory mirror.** Private
    destinations are permitted by default. Even with `notifications.allow_private_addresses = false`, DNS rebinding between
    lookup and connection remains.
    *Operator:* set it to false if no channel, list or mirror is in your network; restrict `integrations:write` and `rules:write`; apply egress filtering on the
    server host.

13. **Secret redaction and injection detection are heuristic.** Unknown
    secret formats in free text can reach an LLM or a notification; injection
    markers can be missed.
    *Operator:* prefer local-only AI; keep `collect_cmdline` and `collect_raw`
    off where they are not needed; add `redact_patterns` for your own secret
    formats.

14. **LLM output may be wrong.** It is advisory only: it cannot change status,
    approve or execute anything, and confidence moves at most ±0.15.
    *Operator:* treat AI text as a hint; rely on deterministic detections and
    human decisions.

15. **Local LLM providers: mitigated, residual risk remains.** `is_local` is
    checked against the address when a provider is saved and before every
    request; the local-provider HTTP client filters the addresses it connects
    to and uses no proxy (tests `provider_locality_is_checked_and_egress_is_admin_only`,
    `local_provider_with_public_address_is_blocked_at_send_time`). Remaining:
    the check and the connection resolve the name separately (both results
    are filtered); an administrator (`ai:egress`) can mark an endpoint outside
    the private ranges `trusted_endpoint`, and then its locality is that
    administrator's assertion.
    *Operator:* review providers with `trusted_endpoint`; keep `ai:egress`
    with administrators only (the default).

16. **Plugins:** the sandbox is the wasmi interpreter (correctness of wasmi is
    part of the boundary), there is no wall-clock timeout in addition to fuel,
    and the package README is not signed.
    *Operator:* trust signers sparingly; render READMEs as untrusted text;
    watch plugin health and `module.auto_disable` audit entries.

17. **Windows Administrator-only paths are unverified:** the Windows services
    (server and agent), the Security event log mapping (verified only against
    documented samples), and the LocalSystem / `NT SERVICE\ilios-agent`
    two-account helper split. `windows.etw` is not implemented.
    *Operator:* test these on a staging host before relying on them; enable
    Sysmon or other sources the agent can read.

18. **Polling collectors miss short-lived changes** (network connections,
    services, scheduled tasks, security configuration, packages, systemd unit
    state). Process monitoring polls too: `windows.process` every 2 s by
    default, and `linux.process` every 2 s when the agent runs outside the
    initial PID namespace (containers, WSL2), where the netlink proc connector
    is unusable. Very short-lived processes can be missed there.
    *Operator:* do not rely on polling modules alone for short-lived
    activity; combine with real-time sources where they exist.

19. **Unverified server features:** `http.tls = "files"`, the retention job,
    JSON logging, the CLI `migrate` and `admin` commands, TLS to PostgreSQL.
    The systemd unit (`Type=notify`, hardening score 1.1) was verified by
    DEVOPS in WSL2 only. The CI workflows have never run on GitHub.
    *Operator:* verify them in your environment before production use.

20. **Linux agent → Windows server through the WSL NAT is unverified.**
    *Operator:* test connectivity and enrollment for that topology yourself.

21. **Real LLM providers and real chat/notification services are
    largely unverified.** Protocol-level mocks and an OpenAI-compatible
    stand-in server were used, plus one run against a real but very small
    local model (qwen2.5:1.5b on Ollama). That run exercised the pipeline,
    not an attack: prompt-injection resistance of a real model is untested.
    *Operator:* send test notifications and run `POST /ai/providers/{id}/test`
    (`ai:write`) before relying on them.

22. **No telemetry, so no vendor-side detection.** ILIOS sends nothing to its
    developers. Nobody outside your organization will notice that your ILIOS
    instance was compromised.
    *Operator:* monitor the ILIOS server host itself (for example with an
    agent enrolled into a separate ILIOS instance or another monitoring
    system), and verify the audit chain on a schedule.

23. **Fresh installs can be claimed.** Until the first administrator exists,
    `POST /api/v1/setup` is open to anyone who reaches port 8443.
    *Operator:* complete setup immediately, or create the first user with
    `ilios-server admin create-user` before opening the port.

24. **Reverse-proxy mode weakens browser protections.** With
    `http.tls = "off"` there is no HSTS and no `Secure` cookie flag.
    *Operator:* prefer `internal` or `files`; otherwise add both at the proxy.

25. **Only some attacks on ILIOS itself are alerted.** Locked accounts, many
    failed logins, reset second factors, new administrators, published agent
    updates and a damaged audit log open an incident (`auth/alerts.rs`); denied
    requests and other configuration changes are only in the audit log. Somebody
    who controls the server can suppress the alerts. The rules `agent-tamper-command` and
    `ilios-secret-access` notice commands against the agent and the key files
    on monitored hosts, and only what a command line shows.
    *Operator:* enroll the ILIOS server host as an agent; review the audit log.

26. **User names are not secret.** Unknown names are answered like accounts, but
    the count of failures for them is lost on a restart, the one for accounts is not.
    *Operator:* do not rely on user names being secret; use MFA.

27. **`agent.healthcheck` can be pointed at internal addresses** by whoever
    holds `modules:write`, and its result says whether a pattern matched.
    *Operator:* give the `operator` role only to people who may see the
    networks of the monitored hosts.

28. **Detection rules read command lines.** `kill -9 <pid>` of the agent and
    PowerShell with split strings are not recognised from the command line
    (`tests/attack_coverage.rs` lists the checked commands and these gaps).
    *Operator:* turn on script block logging; watch `agent_offline`.

29. **Accepted advisories in dependencies** are listed with reasons in
    `deny.toml`; the CI job `advisories` fails on every new one.
