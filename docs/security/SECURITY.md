# ILIOS security architecture (as built)

This document describes the security mechanisms that exist in the code today,
where they are implemented, and how they were verified. It does not describe
plans. Where a mechanism is implemented but was not exercised, it says so.

The threat model, including the residual risks that remain with these
mechanisms in place, is in [THREAT_MODEL.md](THREAT_MODEL.md). The design
contract is [ARCHITECTURE.md](../architecture/ARCHITECTURE.md); the
per-team evidence is in [docs/status](../status/).

Status words used below:

* **verified**: exercised by an automated test or a recorded manual run (the
  status file is cited).
* **implemented, not verified**: the code exists, but no test or run exercised it.

## Contents

1. [TLS and the HTTPS/gRPC listeners](#1-tls-and-the-httpsgrpc-listeners)
2. [Agent identity](#2-agent-identity)
3. [Users, sessions, tokens, MFA and RBAC](#3-users-sessions-tokens-mfa-and-rbac)
4. [Secrets at rest](#4-secrets-at-rest)
5. [Signed agent updates](#5-signed-agent-updates)
6. [Plugins](#6-plugins)
7. [Audit log](#7-audit-log)
8. [Agent privilege separation and service hardening](#8-agent-privilege-separation-and-service-hardening)
9. [Agent privacy stage](#9-agent-privacy-stage)
10. [Input validation](#10-input-validation)
11. [Notifications](#11-notifications)
12. [AI safety](#12-ai-safety)
13. [Remediation](#13-remediation)
14. [No telemetry to the developers](#14-no-telemetry-to-the-developers)
15. [Hardening checklist](#15-hardening-checklist)
16. [Reporting a vulnerability](#16-reporting-a-vulnerability)

---

## 1. TLS and the HTTPS/gRPC listeners

### TLS library policy

* All TLS uses **rustls with the `ring` crypto provider**. No OpenSSL,
  `aws-lc-rs` or `native-tls` is in the dependency tree. Every TLS config in
  `crates/ilios-pki/src/tls.rs` is built with `builder_with_provider(provider())`,
  so no process-wide default is needed for ILIOS' own listeners and clients.
  Libraries that build their own config (tonic, reqwest, sqlx) get ring through
  `ilios_pki::tls::install_default_provider()`.
* On Linux, `cargo tree` shows `openssl-probe`. It is a pure-Rust helper that
  locates CA bundle paths. It links no OpenSSL. It is pulled in through
  `reqwest → rustls-platform-verifier → rustls-native-certs`.
* Workspace features (root `Cargo.toml`): `tonic` with `tls-ring`, `reqwest`
  with `rustls-no-provider`, `sqlx` with `tls-rustls-ring-webpki`.
* Protocol versions: TLS 1.3 and TLS 1.2 (`VERSIONS` in `tls.rs`); rustls
  negotiates 1.3 when the peer supports it.
* rustls 0.23.48 deprecated the ring provider constructor because ring has no
  post-quantum key exchange. The project keeps ring and accepts the
  deprecation in one place (`tls::provider()`).
* Verified: `cargo tree … -e normal` for `ilios-pki`, `ilios-server`,
  `ilios-agent`, `ilios-ai`, `ilios-notify`, `ilios-collectors` lists none of
  the forbidden crates (status files `pki.md`, `server-foundation.md`,
  `agent-core.md`, `ai.md`, `notify.md`, `collectors.md`).

### HTTPS modes (`http.tls`)

Defined in `crates/ilios-server/src/config.rs` (`HttpTls`):

| Value | Behaviour | Status |
|---|---|---|
| `internal` (default) | Server certificate issued by the ILIOS internal CA for `server.hostnames`. Browsers must trust the CA (`GET /api/v1/pki/ca` returns its PEM and SHA-256 fingerprint; the fingerprint is also in the start-up log). | verified |
| `files` | PEM `http.cert_file` / `http.key_file` (the chain file may contain intermediates). Validation refuses missing files. The key file is read as-is; it is not encrypted by ILIOS. | implemented, not verified |
| `off` | Plain HTTP. Intended only behind a TLS-terminating reverse proxy or for development. | verified |

The gRPC listener (`grpc.bind`, default `0.0.0.0:8444`) always uses TLS with
the internal CA's server certificate. `server.public_grpc_url` must start with
`https://` (validated).

### Internal agent CA

`crates/ilios-pki/src/ca.rs`, loaded or created by
`crates/ilios-server/src/pki/mod.rs`:

* ECDSA P-256, `basicConstraints CA:TRUE, pathlen:0` (critical), key usage
  `keyCertSign` + `cRLSign`, random 128-bit serial, validity 20 years
  (`CA_VALIDITY_DAYS = 7300`), `notBefore` back-dated 5 minutes for clock skew.
* The private key is stored in `pki_authorities.private_enc`, sealed with the
  master key (see [section 4](#4-secrets-at-rest)). Bootstrap is serialized
  with a PostgreSQL advisory lock, so two server processes on one database
  cannot create two CAs.
* Verified: `ca::tests::ca_generate_properties` (pki.md).

### Server certificate

* Issued by the internal CA for every entry of `server.hostnames` (DNS or IP
  SANs; first name is also the CN; EKU `serverAuth`), valid 365 days
  (`SERVER_CERT_DAYS`). DNS names must be ASCII (use punycode).
* Stored in `<data_dir>/tls/`: `server.crt` (leaf + CA), `server.key.enc`
  (sealed with the master key, AAD bound to the certificate fingerprint),
  `server.json` (metadata). All written owner-only.
* Re-issued at start and by the daily housekeeping task (`db/mod.rs`) when the
  hostname set changes or less than 30 days remain (`SERVER_CERT_RENEW_DAYS`).
  New connections get the new certificate; open connections keep the old one.
* Verified: unit tests `pki::tests::*`; manual run (server-foundation.md).

### HTTP security controls

Implemented in `crates/ilios-server/src/http/mod.rs`; verified by
`https_internal_tls_and_security_headers` (server-foundation.md).

| Control | Value |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains`, sent only when the server itself terminates TLS (`internal` or `files`) |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` |
| Other headers | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()` |
| API caching | `Cache-Control: no-store` on `/api/v1` responses |
| CORS | None. There is deliberately no CORS layer; no `Access-Control-Allow-Origin` is ever sent. The UI is same-origin. |
| Body limit | `http.max_body_bytes` (default 2 MiB) → 413. Agent-update uploads: `http.max_upload_bytes` (default 512 MiB). Plugin uploads: 32 MiB. |
| Request timeout | `http.request_timeout_secs` (default 30 s) → 408. Uploads and the WebSocket are excluded. |
| TLS handshakes | At most 256 concurrent handshakes per listener, of which one client gets only a share; 10 s timeout (`http/limits.rs`, `grpc/mod.rs`). |
| Slow requests | Headers must arrive within 20 s (120 s from a trusted proxy); a silent gRPC connection is closed after 10 s. Verified: `half_sent_requests_are_closed` (HTTPS listener only). |
| Connections | `http.max_connections` (2048) and `http.max_connections_per_client` (256); `[grpc]` 8192 and 1024. A client is an IPv4 address or an IPv6 /64; trusted proxies have no per-client limit. Verified: `one_client_cannot_take_all_connections`. |
| Unknown `/api/*` routes | Bare 404 with an empty body. |

### Client IP and trusted proxies

`crates/ilios-server/src/auth/clientip.rs`. The TCP peer address is the client
address unless the peer is inside `http.trusted_proxies` (IPs or CIDRs). Only
then is `X-Forwarded-For` walked from the right, skipping trusted hops. An
unparsable entry makes the peer address win. With the default empty list,
`X-Forwarded-For` is ignored. The resolved IP feeds rate limiting and the audit
log. Verified by unit tests in `clientip`.

### Health probes

`GET /health` and `GET /health/ready` are public (no session, no audit) at the
server root and under `/api/v1`. The local command `ilios-server healthcheck
[--timeout-secs N]` (default 5; `crates/ilios-server/src/healthcheck.rs`) loads
the configuration like `run`, connects to `http.bind` (an unspecified address
becomes loopback) and, with TLS, accepts only the server's own configured
certificate (`<data_dir>/tls/server.crt` or `http.cert_file`), compared byte for
byte and checked for validity; there is no accept-any mode. It prints `ready`
and exits 0 only on HTTP 200 with `{"status":"ok"}`, otherwise one line on
stderr and exit 1. Verified: `healthcheck_subcommand`.

---

## 2. Agent identity

### Enrollment

Server side: `crates/ilios-server/src/grpc/enroll.rs`; token API:
`crates/ilios-server/src/api/enrollment.rs`; agent side:
`crates/ilios-agent/src/enroll.rs`.

* A user with `agents:enroll` creates a token for a system. The token is 32
  random bytes (`random_token(32)`); **only its SHA-256 is stored**
  (`enrollment_tokens.token_hash`). `max_uses` defaults to 1 (1–10 000);
  expiry defaults to the setting `enrollment.default_expiry_hours` (24 h,
  range 1–8760). Tokens can be revoked.
* The API returns an enrollment bundle
  `ILIOS1.<base64url(JSON {"u": grpc url, "f": CA SHA-256, "t": token})>`.
  The bundle's `Debug` output redacts the token (`crates/ilios-pki/src/bundle.rs`).
* The agent reads the bundle from a file (`enroll --bundle-file`) or standard
  input (`--bundle-stdin`), so it need not appear in process listings or shell
  history; the server-generated commands pipe it into `--bundle-stdin`.
  `--bundle <value>` still exists, and the install scripts still use it
  internally after reading the file.
* `Enroll` is rate limited per client IP in the strict class. The token is
  consumed with one atomic statement
  (`UPDATE … SET uses = uses + 1 WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses`).
  If the CSR is then rejected, the transaction is rolled back and the use is
  not consumed. Every attempt, successful or not, is audited (`agent.enroll`).
* Enrollment messages above 512 KiB are refused before they are decoded.
* The response carries the client certificate, the CA PEM and the Ed25519
  **update public key**, which the agent pins in `identity.json`.
* Verified: `full_agent_path` (single use), `enrollment_pinning_and_errors`
  (server-foundation.md, agent-core.md).

### CA pinning during enrollment

`crates/ilios-pki/src/tls.rs`, `PinnedCaVerifier`. The agent accepts the
server only if:

1. the presented chain contains a certificate whose SHA-256 equals the pinned
   fingerprint (compared in constant time),
2. that certificate is a CA (`basicConstraints CA:TRUE`), and
3. the leaf verifies against that CA **alone** as trust anchor, with normal
   WebPKI rules (signature, validity, EKU `serverAuth`, server name).

Rejected (verified over real TLS in `pki.md`): wrong pin; the leaf pinned
instead of the CA; the pinned CA presented as the end-entity; the pinned CA
merely appended to a chain issued by a different CA; a chain without the CA;
an expired leaf; a wrong server name; a clientAuth-only certificate. On a
failed pin nothing is stored on the agent (agent-core.md).

Alternatives: `--ca-file ca.pem` trusts the given CA file instead of a pin.

### CSR handling and the client certificate

`CertificateAuthority::issue_agent_cert` (`crates/ilios-pki/src/ca.rs`):

* The CSR must be `ecdsa-with-SHA256` from a P-256 key; its signature is
  verified (proof of possession). Other key types are refused.
* **Only the public key is used.** The requested subject, SANs and extensions
  are ignored. Verified by
  `agent_cert_from_csr_ignores_requested_subject_and_extensions` (the CSR asks
  for `CA:TRUE`, `serverAuth`, a DNS SAN and another CN; none appears).
* The certificate has `CN=<agent uuid>`, `O=ILIOS Agent`, SAN URI
  `urn:ilios:agent:<uuid>`, EKU `clientAuth`, a random serial, `notBefore`
  back-dated 5 minutes.
* **Lifetime:** the runtime setting `agents.certificate_days`, default **90
  days**, clamped to 1–825 (`settings.rs`, `grpc/enroll.rs`).
* Serial, fingerprint and validity are recorded in `agent_certificates`.

### AgentLink (mutual TLS)

* The gRPC server uses `tls::server_config(chain, key, agent CA, client_auth_optional = true)`.
  A client without a certificate may connect (needed for `Enroll` on the same
  port); a client that presents one must chain to the agent CA, otherwise the
  handshake fails.
* Every `AgentLink` call goes through `identify()` (`crates/ilios-server/src/grpc/link.rs`).
  The agent id comes **only** from the verified peer certificate. The serial
  is looked up in `agent_certificates`; the row must belong to the same agent
  and have the same fingerprint (constant-time compare).

| Condition | gRPC status |
|---|---|
| No client certificate, unreadable certificate, no agent id, unknown serial | `UNAUTHENTICATED` |
| Certificate/registered identity mismatch | `PERMISSION_DENIED` |
| Certificate revoked (`revoked_at` set) | `PERMISSION_DENIED` |
| Agent status not `active` (disabled, revoked) | `PERMISSION_DENIED` (`agent is <status>`) |
| Certificate from another CA | TLS handshake refused |

* Verified identities are cached per serial for 30 s (`IDENTITY_TTL`); the
  cache is invalidated when an agent is revoked, disabled, moved or deleted.
* **Revocation** is a database lookup by serial. There is **no CRL and no
  OCSP**. Revoking an agent sets `revoked_at` on all its certificates.
* The OS, host name, `agent_id` and `system_id` of ingested events are taken
  from the verified agent record, never from the wire (see [section 10](#10-input-validation)).
* Verified: `full_agent_path` (server-foundation.md); real run where an
  approved `disable_agent` remediation made the running agent fail with
  `PermissionDenied: agent is disabled` (server-pipeline.md).

### Certificate rotation

* The heartbeat response sets `renew_certificate` when less than a third of
  the lifetime remains (`should_renew` in `grpc/link.rs`). The agent also
  renews on its own by the same rule (`identity::renewal_due`).
* `RenewCertificate` issues a new certificate from a new CSR (same rules as
  enrollment), records it and audits `agent.certificate_renew`. The agent
  swaps the identity files atomically and reconnects.
* An agent gets at most six certificates in an hour.
* A renewal revokes every older certificate of the agent except the one that
  asked for it, which stays valid (until the next renewal or its expiry) so that
  the agent can store the new one.
* Verified: renewal on the server flag (agent-core.md lifecycle test). The
  1/3-lifetime trigger is unit-tested only.
* `Retire` lets an agent give up its own identity when its computer enrolls
  anew. It can only revoke the caller, never another agent, and only in
  favour of an active agent of the same system that enrolled in the last
  15 minutes; it is audited as `agent.replace`. What it does not prevent:
  somebody who holds both an agent's private key and an unused enrollment
  token for the same system can make that agent `revoked` instead of merely
  offline. The audit entry and the revoke reason on the certificate name the
  successor, and the successor is a visible new agent.

### Key files on the agent

`crates/ilios-pki/src/secure_fs.rs`, used by `crates/ilios-agent/src/identity.rs`
and by the server for `master.key` and `tls/`:

* Unix: files created `0600` at creation time, directories `0700`, atomic
  write via temp file + rename. Verified in WSL Ubuntu.
* Windows: protected DACL (`D:P`) granting full control only to the current
  user, `SYSTEM` and `Administrators`; directories inherit owner-only.
  Verified with `icacls` / SDDL in a non-elevated session. There is a short
  window in which the freshly created, still empty temp file has the inherited
  ACL.
* `ilios-agent service install` on Windows restricts the state directory to
  `SYSTEM`, `Administrators` and the agent account (implemented, not verified;
  needs Administrator). On Linux it creates `/var/lib/ilios-agent` mode 0700
  owned by the `ilios-agent` user (verified in WSL, agent-core.md).

* A configuration file at the default location is loaded by a privileged process
  only when nobody but root / SYSTEM / Administrators can change it
  (`check_privileged_config`). Otherwise a local user could prepare it before
  the installation and choose the account and the server that are trusted.

State directory contents: `agent.key`, `agent.crt`, `ca.crt`, `identity.json`, `buffer.db`, `config.json`, `privacy.salt`,
`status.json`, `modules/`, `updates/`.

---

## 3. Users, sessions, tokens, MFA and RBAC

### Passwords

`crates/ilios-server/src/auth/password.rs`:

* **Argon2id**, version 0x13, `m = 19 MiB (19456 KiB), t = 2, p = 1`, 16-byte
  random salt, PHC string at rest.
* Policy: at least 10 characters, at most 1024 bytes, must not contain the
  username (case-insensitive), must not be one repeated character.
* Unknown usernames are verified against a dummy hash so they take as long as
  real ones, get the same `401 invalid_credentials` and, after as many failures,
  the same `423` (counted in memory, `auth/unknown.rs`). At most a few hashes are
  computed at a time, so logins cannot exhaust memory.
* Lockout: after `security.login_max_failures` (default 5) failed checks the
  account is locked for `security.login_lockout_minutes` (default 15).
  A locked account gets **`423 account_locked`** with `Retry-After`. Failed
  second-factor checks count too, and a correct password does not reset the
  counter while the second factor is pending. Wrong passwords or codes in
  `/auth/password` and `/auth/mfa/disable` count as well; the lock then also
  ends the sessions of the account.
* The first administrator is created by `POST /api/v1/setup` (only while no
  user exists, serialized by an advisory lock; a second call returns 409) or by
  `ilios-server admin create-user` (password from stdin).
* Verified: `setup_login_csrf_and_lockout` (server-foundation.md).

### Sessions

`crates/ilios-server/src/auth/session.rs`:

* Opaque 32-byte random token in the `ilios_session` cookie; **only its
  SHA-256 is stored**.
* Cookie flags: `HttpOnly; SameSite=Strict; Path=/`, plus `Secure` when the
  server itself terminates TLS (`http.tls` = `internal` or `files`). With
  `http.tls = "off"` the cookie has no `Secure` flag, even behind an HTTPS proxy.
* Idle expiry `security.session_idle_minutes` (default 30, sliding) and
  absolute expiry `security.session_absolute_hours` (default 12). A session
  that still waits for MFA lives 5 minutes.
* Server-side revocation: logout, `DELETE /auth/sessions/{id}`; a password
  change or admin reset revokes the user's other sessions and API tokens (the
  user can exempt tokens when changing the own password). Disabled users' sessions stop working
  immediately and their tokens are revoked.
* **Confirmation.** Changing users, creating API tokens, approving host actions
  and switching off the four-eyes rule (section 13) needs the caller's own
  password, with MFA also a second factor, from the last 10 minutes
  (`sessions.confirmed_until`, set by the login and by `POST /auth/confirm`);
  otherwise `403 reauth_required`. A session taken over from an unlocked screen
  can therefore not reset accounts or leave a token behind. Verified:
  `user_management_needs_a_confirmed_session`,
  `confirmation_asks_for_the_second_factor`.
* Verified: `session_expiry_revocation_and_password_change`; manual run showed
  `HttpOnly; SameSite=Strict; Secure` (server-foundation.md).

### CSRF

Cookie-authenticated requests other than `GET`/`HEAD`/`OPTIONS` must carry
`X-CSRF-Token` equal to the session's CSRF token (constant-time compare,
`auth/mod.rs`), otherwise `403 csrf_failed`. The token is returned by login,
MFA verify and `/auth/me`. Bearer-token requests do not need it. Verified:
`setup_login_csrf_and_lockout`.

### API tokens

`crates/ilios-server/src/auth/tokens.rs`:

* Format `ilios_pat_<random>`; **only the SHA-256 is stored**, plus an
  8-character display prefix.
* Effective permissions = role permissions ∩ scopes (no scopes = the role's
  permissions). Expiry after 90 days unless chosen otherwise; revocable; disabled owners' tokens stop
  working.
* Operations that change who controls ILIOS or what leaves it require an
  interactive session: bearer callers get **`403 session_required`** on
  `/auth/password`, `/auth/confirm`, `/auth/mfa/*`, `/auth/passkeys`,
  `/auth/sessions`, `/auth/tokens` (except revoking itself), every change of `/users`, approving a
  remediation, remediation policies, AI egress (its policy, and where a provider
  is: adding one or changing its address, `is_local` or `trusted_endpoint`), and
  `PUT /settings/{key}` for
  `security.*`, `remediation.*`, `monitoring.*`, `notifications.*` and
  `retention.*`. A leaked token of an administrator can still do everything else
  its scopes allow. Publishing agent updates needs the scope `updates:manage` by
  name; a token without scopes cannot do it.
* A token stops working while its owner has to change the password, or is an
  administrator without the required MFA.
* Verified: `api_tokens_scopes_and_revocation`, `tests/security_review.rs`,
  `api_tokens_expire_and_end_with_the_password`,
  `tokens_cannot_change_egress_security_or_approve`.

### MFA

`crates/ilios-server/src/auth/mfa.rs`, `crates/ilios-server/src/api/auth.rs`:

* TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s step, ±1 step drift), 160-bit
  secrets. The secret is sealed with the master key (`users.mfa_secret_enc`,
  `users.mfa_pending_secret_enc` during enrolment).
* 10 one-time recovery codes; only their SHA-256 is stored and a used code is
  removed atomically.
* Replay protection: a TOTP time step cannot be used twice for a user. The
  last accepted step is kept **in process memory** (not shared between server
  processes, lost on restart).
* `require_mfa_for_admins`: the runtime setting
  `security.require_mfa_for_admins` (its default comes from
  `[security] require_mfa_for_admins`). When on, an admin without MFA gets a
  restricted session (`403 mfa_enrollment_required` except `/auth/me`,
  `/auth/logout`, `/auth/password`, `/auth/confirm` and the routes that set up an
  authenticator app or a passkey).
* **Passkeys** (`auth/webauthn/`, `auth/passkeys.rs`): WebAuthn with ES256, EdDSA
  and RS256, verified with `ring`; CBOR is read by a small decoder that accepts
  only the canonical form. Checked are purpose, challenge, exact origin, no
  embedding, the hash of the host name, user presence, signature and counter;
  attestation is not evaluated. Challenges carry a MAC with a key of the process,
  belong to one purpose and session, live 5 minutes and work once. A login
  without a password needs user verification. A counter that does not grow is
  refused and opens an incident. Adding and removing needs a confirmed session.
  A password reset does not remove passkeys; `reset-mfa` does. An authenticator app
  next to a passkey needs a confirmed session too, and existing recovery codes stay.
  Verified: unit tests with answers recorded from Microsoft Edge (virtual
  authenticator) and mutated ones, `passkey_as_second_factor_login_and_confirmation`,
  `copied_passkey_is_refused_and_reported`,
  `passkey_next_to_an_authenticator_app_and_recovery`.
* **Login provider** (`auth/oidc/`, `api/sso.rs`): OpenID Connect, authorization
  code with PKCE (S256). State, nonce and verifier travel sealed with the master
  key in an `HttpOnly; SameSite=Lax` cookie of the browser that started the login
  (`__Host-` prefix with TLS), for 10 minutes. The ID token must be signed with
  RS256 or ES256 by a published key and is checked for issuer, audience, `azp`,
  expiry, nonce and `iss` of the answer; `none` and HMAC are refused. Keys are
  cached for an hour and read again for an unknown key. Accounts are linked by
  issuer and `sub` only. The client secret is sealed together with the issuer.
  Requests to the provider need https (except on this computer), follow no
  redirects and never go to link-local or metadata addresses; private addresses
  are allowed. Failures record a reason, never a code or token. A login counts as
  confirmation only with a recent `auth_time`, also after a second factor of ILIOS.
  A password reset by an administrator or on the command line removes a link that
  somebody added to the account, but not that of an account the provider made; the
  answers of resets and password changes name the link that is left. Verified: unit tests of
  `auth/oidc` and `tests/integration/sso.rs` with a provider in the test process.
* The UI shows the TOTP secret and the `otpauth://` URI as text; no QR service
  is contacted (frontend.md).
* Verified: `mfa_enrollment_login_and_recovery`,
  `require_mfa_for_admins_restricts_session`.

### RBAC

* Roles and permissions are defined in `crates/ilios-core/src/rbac.rs`:
  `admin`, `operator`, `analyst`, `viewer`; 30 permissions such as
  `incidents:write`, `remediation:approve`, `pki:manage`.
* Only `admin` holds `users:manage`, `settings:read|write`, `audit:read`,
  `pki:manage`, `remediation:approve`, `updates:manage` (uploading and
  deleting agent updates, see [section 5](#5-signed-agent-updates)) and
  `ai:egress` (local-only mode, the external/local data policies and
  `trusted_endpoint` on LLM providers, see [section 12](#12-ai-safety)).
  API token scopes are intersected with the user's role, so a token of a
  non-admin can never gain these (unit test in `auth/tokens.rs`).
* `operator` holds, among others, `agents:write` (agent records, disable,
  revoke; not updates), `modules:write` (installing/enabling plugins),
  `ai:write` (LLM providers, routing and the non-egress AI settings) and
  `integrations:write`.
* Every protected route declares its permission through the
  `Authorized<perm::X>` extractor or `ctx.require(...)`. Verified:
  `permission_matrix_per_role` (4 roles × 20 routes) and
  `rbac_on_ai_notify_routes`.

### WebSocket

`crates/ilios-server/src/realtime.rs`. `GET /api/v1/ws` accepts either a
**single-use ticket** (`POST /auth/ws-ticket`, valid 30 s, only its hash kept,
in memory) or the session cookie **with a same-origin `Origin` header**
(cross-site WebSocket hijacking check). Frames are filtered by the
`required_permission()` of each domain event. The socket is closed with code
4401 when the credential becomes invalid. Verified:
`websocket_ticket_cookie_and_permission_filter`.

### Rate limiting

`crates/ilios-server/src/auth/ratelimit.rs`: per-client-IP token buckets (IPv6:
per /64), in memory.

* General class: every `/api/v1` request, `security.rate_limit_per_minute`
  (default 600).
* Strict class: `security.auth_rate_limit_per_minute` (default 20) for login,
  setup, MFA verify, confirmation, password change, MFA disable and gRPC
  `Enroll`.
* Rejections are `429` with `Retry-After`; gRPC `Enroll` returns
  `RESOURCE_EXHAUSTED`. Verified: `rate_limits`.

---

## 4. Secrets at rest

### Master key

`crates/ilios-server/src/crypto.rs`:

* 32 bytes, from `ILIOS_MASTER_KEY` (base64, standard or URL-safe) if set,
  otherwise `<data_dir>/master.key`. If the file does not exist it is generated
  and written owner-only (`secure_fs`). The key is zeroized on drop and never
  printed (`Debug` shows `<redacted>`).
* The file's permissions are not re-checked when an existing file is loaded.
* Default `data_dir`: Linux `/var/lib/ilios`, Windows
  `%ProgramData%\ILIOS\server\data`.
* The systemd unit `deploy/systemd/ilios-server.service` reads an optional
  `EnvironmentFile=-/etc/ilios/server.env` (comment: `root:ilios 0640`) where
  `ILIOS_MASTER_KEY` can be kept.

### SecretBox

* XChaCha20-Poly1305 with a sub-key derived from the master key
  (SHA-256 based, purpose `secret-box`).
* Format `0x01 || nonce(24) || ciphertext || tag(16)`; the first byte is a
  format version.
* Associated data `ilios:secretbox:v1:<table>.<column>:<row_id>`: a ciphertext
  copied to another row or column does not decrypt.
* Verified: unit tests (round trip, wrong AAD, tamper, version).

### What is encrypted (verified in code by the `seal_str` call sites)

| Secret | Location | AAD (table.column) |
|---|---|---|
| Agent CA private key, update-signing private key | `pki_authorities.private_enc` | `pki_authorities.private_enc` |
| Server TLS private key (`http.tls = internal`, gRPC) | `<data_dir>/tls/server.key.enc` | `file.tls/server.key`, row id = certificate fingerprint |
| TOTP secrets | `users.mfa_secret_enc`, `users.mfa_pending_secret_enc` | same |
| Client secret of the login provider | `oidc_provider.client_secret_enc` | same, row id = issuer |
| LLM provider API keys and extra headers | `llm_providers.api_key_enc`, `llm_providers.extra_headers_enc` | same |
| Notification channel configuration (full, including secrets) | `notification_channels.config_enc` | same |

Not encrypted with the master key (stored as hashes): passwords (Argon2id),
session tokens, API tokens, enrollment tokens, recovery codes (SHA-256).
Not encrypted at all: telemetry events, incidents, AI analyses, audit log,
and the masked public copy of notification channel configs. The `http.tls =
files` key file is read from disk as provided.

### Write-only secrets in the API

* LLM providers: responses carry `has_api_key`, `has_extra_headers`,
  `extra_header_names`, never the values. Omitting `api_key` keeps it,
  `api_key: ""` clears it. When scheme, host, port or `api_key_header` change,
  a stored key or header must be entered again (422): otherwise `ai:write` would
  be enough to send it to any server.
* Notification channels: secret fields come back as `"********"`. On `PATCH`,
  `"********"` keeps the stored value and `null` removes it
  (`ilios_notify::{mask_secrets, merge_secrets}`). A kept secret does not move
  to another server: a changed destination needs the secret again.
* Module settings that look like secrets (tokens in `agent.healthcheck` headers,
  passwords in URLs) are masked for callers without `modules:write` and in the
  audit log.
* Verified: `provider_crud_secrets_test_and_models`,
  `channel_crud_masks_and_preserves_secrets`; in the manual run the webhook
  secret did not appear in the server log, API responses or audit log
  (server-ai-notify.md).

### Secrets in logs and errors

* `ilios-ai`: `api_key` is a `SecretString` (zeroized, `***` in Debug, not
  serializable); transport errors drop the URL; header values are marked
  sensitive. Test `auth_error_never_contains_key` uses a provider that echoes
  the key (ai.md).
* `ilios-notify`: every error, receipt and log line passes through redaction
  (raw, form-encoded and percent-encoded forms, Telegram token, Slack webhook
  path, Discord webhook token). Test `no_provider_error_contains_its_secret`
  covers every HTTP provider (notify.md).
* Server internal errors are logged with a random error id; the client gets
  only the id.

### Losing the master key

Without the master key the server cannot decrypt the agent CA key, the
update-signing key, the server TLS key, TOTP secrets, LLM keys, the client
secret of the login provider or channel configurations. Start-up fails with
`agent CA private key (is the master key the one this database was created with?)`.
In practice that means: every agent must be re-enrolled against a new CA,
every agent must be re-enrolled to pin a new update key, MFA must be re-enrolled
by every user, and all provider and channel credentials must be entered again.
**Back up the master key separately from the database backup.**

---

## 5. Signed agent updates

Server: `crates/ilios-server/src/api/agent_updates.rs`, `pki/mod.rs`,
`grpc/link.rs`. Agent: `crates/ilios-agent/src/update.rs`, `helper.rs`.
Signature primitives: `crates/ilios-pki/src/signing.rs`.

* The server generates an **Ed25519 update-signing key** on first start and
  stores it sealed in `pki_authorities`. Its public key is returned at
  enrollment. An enrollment run as Administrator (Windows) or the first start of
  the helper (Linux, upgrades) pins it in `<state_dir>-helper/update.pub`,
  which the unprivileged account cannot change (`trust.rs`); after that only
  `ilios-agent pin-update-key`, run as root / Administrator, replaces it.
* `POST /api/v1/agent-updates` (permission **`updates:manage`**, admin only, in a
  session confirmed in the last minutes or with a token that names this scope;
  `DELETE` needs the same, listing needs `agents:read`) stores the
  upload in `<data_dir>/updates`, computes SHA-256 and signs
  the digest together with version, OS, architecture and package type
  (`ILIOS-UPDATE-V2`), so a signature cannot be reused for another build or
  announced with another version. `"ILIOS-UPDATE-V1" || 0x00 || sha256` is still
  sent for agents of earlier versions. The context tag
  prevents a plugin signature (`ILIOS-PLUGIN-V1`) from being accepted as an
  update signature and vice versa. A new update is enabled immediately and
  offered to every enabled agent with the same OS, architecture and package
  type whose version is lower, unless the upload is rolled out in stages
  (ADMIN_GUIDE, section 3.6). A build that is deleted on the server stays validly
  signed: a host that has a copy and an older agent would still accept it.
  Verified: `agent_updates_need_admin_only_permission`.
* Agents learn about updates from the heartbeat (`update_available`) and
  `CheckUpdate`; the OS is taken from the agent record, not from the request.
  `DownloadUpdate` is resumable.
* Before anything is applied, the agent checks the SHA-256 and verifies the
  Ed25519 signature against the **pinned** key. A failing artifact is deleted,
  not downloaded again for a day, and an `update_rejected` event is emitted. An older version
  than the installed one is refused. The helper copies the package into its own
  folder first and verifies the copy. Verified:
  lifecycle test with a tampered artifact and a wrong-key signature
  (agent-core.md).
* Agent policy (`agent.toml` `[update]`): `enabled = true` by default.
  `package = "binary"` updates replace the executable atomically and exit with
  code 75 so the service manager restarts the agent. The new file must first
  print the announced version. The previous executable and the marker of the
  pending update are in the helper's folder, which only administrators can
  change; the agent account cannot make the helper restore anything else
  (`rollback.rs`). `deb`/`rpm`/`msi` updates
  are installed only with `allow_package_updates = true` (default `false`),
  through the privileged helper, which enforces both switches and re-verifies
  hash and signature itself.
  Without the flag health reports that a manual installation is required.
* Status: binary apply verified against a temporary target only; live service
  restart and package installs are implemented, not verified.
* Residual risk: the private update key is sealed with the master key, so
  whoever controls the database together with the master key (or the running
  server) can sign any build. `update.enabled = false` and
  `allow_package_updates = false` on the agent are the defence on hosts where
  that is not acceptable.

---

## 6. Plugins

Library: `crates/ilios-plugin`; server integration:
`crates/ilios-server/src/plugins/`, `crates/ilios-server/src/api/modules.rs`.
Plugin authors: see [PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md)
and [MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md).

* **Signatures:** Ed25519 (`ed25519-dalek`, `verify_strict`) over
  `"ILIOS-PLUGIN-V1" || 0x00 || sha256(manifest.json) || sha256(wasm)`,
  checked against `trusted_signers`. Adding or revoking a signer requires
  `pki:manage`. Revoking a signer disables its plugins.
* **Install** (`POST /modules/install`, `modules:write`, max 32 MiB): the
  package is always stored **disabled**. Enabling requires a verified signature
  (`409 signature_not_verified` otherwise) and resolvable dependencies. The
  server loads plugins with `SignaturePolicy::RequireVerified`; unsigned,
  untrusted, revoked or invalid packages are never instantiated. The
  `--danger-allow-unsigned` switch exists only in the `ilios-plugin` CLI.
* **`.ilpkg` parsing** (`package.rs`): parsed in memory with limits (32 MiB
  package, 4 entries, 40 MiB uncompressed, 16 MiB wasm, 256 KiB README).
  Path traversal, absolute and backslash names, symlinks, hard links,
  directories, PAX entries, duplicates and unknown entries are rejected.
  Zip-bomb style inputs and 400 random garbage inputs are tested.
* **Sandbox** (`host.rs`, wasmi 2.0 interpreter): no WASI and no ambient
  authority (no filesystem, network, clock or environment). The only import
  allowed is `ilios.log`; imported memories, tables and globals are refused.
  Limits per plugin (`Limits::default()`, used by the server): fuel 100 million
  per call, linear memory 64 MiB, input 1 MiB, output 256 KiB, 10 000 table
  elements, call depth 1 000, 16 log messages of at most 1 KiB per call. A trap
  is isolated and the instance is re-created. After 5 consecutive failures the
  plugin is auto-disabled (`module.auto_disable` audited; implemented, not
  verified in the server).
* Only `detection` plugins run in the server; `enrichment` plugins are refused.
* The `README.md` inside a package is **not** covered by the signature. It is
  never executed; display it as untrusted text.
* Verified: `tests/sandbox.rs` (14 tests), signature matrix, e2e
  (plugin.md); server install/verify/enable/detect/revoke and
  `unsigned_plugin_is_never_enabled` (server-ai-notify.md).

---

## 7. Audit log

`crates/ilios-server/src/audit.rs`:

* `hash = HMAC-SHA256(audit_key, prev_hash || canonical_json(row))`, where
  the canonical JSON covers `ts, actor_type, actor_id, actor_name, action,
  target_type, target_id, outcome, ip, details` with sorted keys. The audit
  key is derived from the master key (`MasterKey::derive`, purpose
  `ILIOS-AUDIT-V1`); it exists only in server memory and is never written to
  the database. The admin CLI (`ilios-server admin ...`) loads the same master
  key from the data directory or `ILIOS_MASTER_KEY` and refuses to run
  without it (it never generates one).
* Upgrade from the unkeyed format (`sha256(prev_hash || canonical_json)`): at
  the first start (or first admin CLI run) the server verifies the legacy
  chain, rewrites `prev_hash`/`hash` of every row with the keyed function and
  appends `audit.chain_rekeyed` (`details: {resealed_rows,
  legacy_chain_verified, legacy_first_broken_id}`; outcome `failure` when the
  legacy chain did not verify), all in one transaction under the append lock.
  Afterwards `<data_dir>/audit-chain.keyed` is written. The re-seal runs only
  when that file is missing **and** no row in the table carries a valid keyed
  hash; such a row cannot be produced without the key, so after the re-seal
  nothing done in the database alone makes a server re-seal again, and
  verification never accepts unkeyed rows (verified:
  `legacy_audit_chain_is_resealed_once`,
  `tampered_legacy_audit_chain_is_reported_by_the_reseal`). The legacy
  verification result is recorded, not hidden: the re-seal makes a chain
  that was already tampered with verify again, so read the
  `audit.chain_rekeyed` entry once after the upgrade.
* Appends are serialized by a transaction-scoped PostgreSQL advisory lock, so
  the chain cannot fork, even with several server processes. Most handlers
  append inside the same transaction as the change.
* State-changing calls that a handler did not audit itself (validation
  failures, permission denials) are recorded by middleware as
  `http.<method> <route>` with `details.status` (`http/mod.rs`).
* `GET /api/v1/audit/verify` (`audit:read`) walks the chain and recomputes
  every keyed hash. Editing or deleting a row in the middle is detected
  (verified: `audit_chain_verifies_and_detects_tampering`), and so is a chain
  that a database writer recomputed with plain SHA-256 (verified:
  `audit_chain_is_keyed`).
* Deleting the newest entries is detected by a mark outside the database:
  `<data_dir>/audit-chain.tail` holds id, number and hash of a recent last entry,
  sealed with an HMAC of the audit key (`audit/tail.rs`). It is written about a
  second after the chain grew, always from committed rows, so a crash leaves it
  behind the database, never ahead. A mark the database does not meet is kept as
  evidence until `ilios-server admin accept-audit-tail`, which is recorded in the
  chain. The server compares both at the start, every hour and in
  `GET /audit/verify` (verified: `deleted_newest_audit_entries_are_noticed`).
* **Not detected:** entries deleted within about a second of being written, and
  entries deleted by somebody who also removes the mark: the server then creates
  a new one, visible as `audit.tail_created`. Anyone who
  holds the master key (server host, `ILIOS_MASTER_KEY`, a backup of the data
  directory) can still recompute the chain. There is no master-key rotation:
  a replaced master key makes the whole chain fail verification (as well as
  every sealed secret).
* **Restore caveat:** the re-seal is skipped while
  `<data_dir>/audit-chain.keyed` exists. Restoring a database backup taken
  *before* the keyed upgrade under a data directory that already has the file
  leaves an unkeyed chain that verifies as broken from its first row; delete
  the file before starting the server on such a restore so it re-seals. An
  attacker who can both delete that file and rewrite the database can have a
  forged legacy chain re-sealed (it appears as a new `audit.chain_rekeyed`
  entry, but the attacker chose the rows before it); only an external export
  of the log reveals that. Keep the data directory as protected as the master
  key.

---

## 8. Agent privilege separation and service hardening

### Two processes

`crates/ilios-agent/src/helper.rs`, `helper_link.rs`, `ipc/`. In
`privilege_mode = "separated"` (the default in `agent.toml` is `single`; the
shipped service definitions start the main process with
`--privilege-mode separated`):

* **Main process**: unprivileged (`ilios-agent` user on Linux,
  `NT SERVICE\ilios-agent` on Windows). Owns identity, buffer and the network
  connection. On Windows the service asks for `SeChangeNotifyPrivilege` only, so
  the account does not have `SeImpersonatePrivilege`; the helper sets this for
  installations of earlier versions, from the next start of the service on.
* **Helper**: root / LocalSystem. Runs only the collectors that need elevation
  and streams their events to main. It opens no network connection and holds
  no identity material. On Linux the unit enforces
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK` (an internet socket cannot be
  created) and `IPAddressDeny=any`; it stays in the host's network namespace,
  because the network and process collectors read that namespace. On Windows there is no OS-level network restriction for
  the helper service.
* Which modules run in the helper is derived from the free-text `permissions`
  of the module manifests (word matching on `root`, `Administrator`, `CAP_*`,
  …); operators can add modules with `helper_modules`.

### IPC

`crates/ilios-agent/src/ipc/transport.rs`:

* Linux: Unix socket (default `/run/ilios-agent/helper.sock`), mode 0600,
  owned by the agent account. Every accepted peer's uid (`SO_PEERCRED`) must
  be root, the helper's own uid or the agent account. Main checks that the
  helper is root or itself.
* Windows: named pipe (default `\\.\pipe\ilios-agent-helper`) created with
  `first_pipe_instance`, remote clients rejected, a protected DACL that grants
  access only to `SYSTEM`, the helper's own account and the agent account, and
  a check of the connecting client's token SID against the same set. Main
  reads the owner of the pipe and refuses it unless that is `SYSTEM`,
  `Administrators` or its own account. An ordinary user who takes the name
  while the helper is down can only be the owner under their own SID.
* Framing: length-delimited JSON, frames above 16 MiB refused, cancel-safe
  reader.
* Commands main can send: `Hello`, `Configure`, `Probe`, `InstallPackage`
  (the helper re-verifies SHA-256 and signature; on Windows it opens packages on
  local drives only), `Ack`, `Contact`, `Order` (a signed order for a host
  action, passed on unchanged and verified by the helper, section 13), `Answered`
  (the server answered after an isolation; it only confirms the one in
  force), `Stop`. With false `Contact` reports, or none, main can make the
  helper undo an update that is not confirmed yet, which brings back the version that
  ran before. `Unanswered` counts at most once per 30 seconds, so that
  takes half an hour.
* The helper logs into its own folder (`<helper_state_dir>\logs` on Windows). In
  the folder of the main process the agent account could plant links that
  LocalSystem would follow.
* On Windows the files in the helper's folder are for `SYSTEM` and
  `Administrators` only, also when an administrator's command wrote them
  (`pin-update-key`, `response check`): programs of the same user that are not
  elevated cannot change the pinned key or server. The helper corrects files of
  earlier versions when it starts.
* `service install` (Windows) refuses an executable that others than
  administrators can change, or in a folder where they can.

### What was verified

* Linux: a real run with the helper as root and main as a temporary
  unprivileged user. `nobody` was refused by the socket mode, and with the
  socket deliberately set to 0666 it was refused by the `SO_PEERCRED` check.
  Killing the helper leaves main running (agent-core.md).
* Windows: two console processes **as the same user** only. The
  LocalSystem helper with `NT SERVICE\ilios-agent` main is **not verified**
  (needs Administrator).

### systemd units

* `crates/ilios-agent/dist/ilios-agent.service` (main): `User=ilios-agent`,
  `NoNewPrivileges`, `ProtectSystem=strict` with `ReadWritePaths=/var/lib/ilios-agent`,
  `ProtectHome`, `PrivateTmp`, `PrivateDevices`, kernel/cgroup/clock protection,
  `ProtectProc=invisible`, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`
  minus privileged groups, empty `CapabilityBoundingSet`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `UMask=0077`,
  `WatchdogSec=90`.
* `crates/ilios-agent/dist/ilios-agent-helper.service`: `User=root`,
  `IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK`,
  `ProtectHome=read-only`, no `CAP_SYS_TIME` / `CAP_WAKE_ALARM`,
  `MemoryMax=1G`, `TasksMax=256`. No `ProtectSystem`, because it must read
  system telemetry and install verified packages. No `PrivateNetwork`,
  `PrivateTmp` or `ProtectClock`: they hid the host's sockets, its `/tmp` and,
  with older systemd versions, `/dev/kmsg` from the collectors.
* `systemd-analyze security` in WSL: main **1.4 OK**, helper **7.8 EXPOSED**
  (7.0 before `PrivateNetwork` was removed).
* `deploy/systemd/ilios-server.service`: `User=ilios`, `Type=notify`,
  `StateDirectory=ilios` mode 0700, `UMask=0077`, `NoNewPrivileges`,
  `ProtectSystem=strict`, `PrivateUsers`, `MemoryDenyWriteExecute`,
  `SystemCallFilter=@system-service` minus privileged groups, empty capability
  set, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`. Running the server
  under systemd was **not verified** (server-foundation.md).

---

## 9. Agent privacy stage

`crates/ilios-agent/src/privacy.rs`, policy type `ilios_core::PrivacyPolicy`
(`crates/ilios-core/src/agent.rs`). Applied to every event between the
collectors and the on-disk buffer, whether or not the collector honoured the
policy:

* `collect_cmdline` (default true): when false, `process.cmdline`,
  `process.parent_cmdline` and `auth.command` are removed.
* `collect_raw` (default **false**): when false, `raw` is removed.
* `redact_patterns`: case-insensitive regexes; matches become `[REDACTED]` in
  the message, command lines (also `service.exe`), `auth.reason`, registry data,
  metric labels, the raw record and every string inside `fields`. A value whose
  name says that it is a secret (`fields.password`, a registry value
  `DefaultPassword`) is replaced as a whole, also a number or an object.
  Secrets in common forms are replaced in any case
  (`crates/ilios-core/src/redact.rs`; the list is in
  [EVENT_VOCABULARY.md](../architecture/EVENT_VOCABULARY.md)). They are part of the program, not of the
  policy: a policy can only add patterns, and an upgrade of the agent is
  enough to get new ones. The built-in patterns of 0.1.3 and earlier are ignored when
  a stored policy names them, because the new ones cover them. Paths and names
  (files, processes, services, registry keys, hosts,
  tags) get only the unmistakable forms, so that
  a path like `…\1Password 7\…` stays readable. Identifiers with a fixed form
  (hashes, SIDs, addresses, states) are not redacted; `KEPT` in `privacy.rs`
  lists them, and a new event field does not compile without a decision.
  A secret without quotes ends where a word ends for a shell (`| ; & < >`, a
  backtick, `$(`), and any secret in front of such a character and the name of a
  common program (`;curl `, `|sh`), so that nobody can hide such a command from
  the rules behind `token=1`. The other side of it: the rest of an unquoted
  password that contains such a character stays readable. A program with an
  unusual name can still be hidden in quotes.
  This is recognition by form, not a guarantee: a password in a sentence that
  consists of letters only ("password correcthorse") or in a format of its own
  is not found. The server applies the same to messages of syslog devices. Texts for
  the AI go through further patterns of their own (`crates/ilios-ai/src/privacy.rs`).
* `max_field_len` (default 8192) truncates free text, not paths and names.
* `collect_usernames` (default true): when false, user fields become
  `anon:<16 hex>`, a SHA-256 over a random per-agent salt (`privacy.salt`,
  0600) and the lower-cased name. Stable on one agent, not joinable across
  agents.
* `agent.secrets` reports the secret type, line and a salted fingerprint, never
  the secret (the test asserts this). The database collector always redacts
  password clauses and masks literals by default. `linux.security_config`
  never stores or emits shadow password hashes (unit-tested).
* **Protected files** (`crates/ilios-collectors/src/protected.rs`): files known
  to hold credentials are not opened by `agent.logfile` and the database log
  reader, and `agent.config_drift` reports that they changed, without content
  (`config.content_withheld`). Module settings cannot switch this off. Verified:
  `crates/ilios-collectors/tests/protected.rs`.
* Verified: unit tests `privacy::*` and the lifecycle test (agent-core.md).

---

## 10. Input validation

* **Ingestion** (`crates/ilios-server/src/ingest/mod.rs`, `grpc/link.rs`):
  batches above `ingest.max_batch_events` (default 5000) → `INVALID_ARGUMENT`;
  events above `ingest.max_event_bytes` (default 256 KiB), invalid JSON,
  envelope/event id mismatch, nil ids, invalid module/action ids, non-finite
  metrics are rejected per event. Timestamps more than
  `ingest.max_future_skew_secs` (default 300) in the future are clamped to the
  server time and tagged `ilios:ts_clamped` with `fields.ilios_original_ts`.
  Events older than the retention window are rejected. `agent_id`,
  `system_id`, `os` and `host` are overwritten from the verified agent record
  (spoofed ids verified overwritten in `full_agent_path`).
* **Enrollment input**: token ≤ 256 bytes, CSR ≤ 16 KiB, host info ≤ 256 KiB;
  stored strings are clipped and stripped of control characters.
* **Module settings**: validated against the module's JSON Schema with the
  pure-Rust validator `boon`; external `$ref` is never loaded
  (server-foundation.md, plugin.md).
* **Detection rules** (`crates/ilios-detect`): strict YAML parser with limits
  of 1 MiB input, depth 64, 200 000 nodes; anchors/aliases, tags, multiple
  documents and duplicate keys rejected; regex size limit 2 MiB, DFA 4 MiB,
  nesting 64. A rule may hold at most 64 regexes and its tests may expand to at
  most 50 000 events and 32 MiB, checked before anything is expanded; the server
  validates at most two rules at a time. Fuzzed with random and mutated input
  (detect.md).
* **Database statements** of the server are cancelled after 120 s (503
  `query_timeout`); migrations are exempt.
* **SQL**: sqlx with runtime-checked queries and bound parameters. Dynamic SQL
  (`sqlf!`) is used only for structure; values are always bound.
* **Rule dry-run** is bounded by `rules.test_max_range_days` (7),
  `rules.test_max_events` (50 000) and a 60 s timeout (server-pipeline.md).

---

## 11. Notifications

`crates/ilios-notify`, `crates/ilios-server/src/notify_service/`:

* Secrets are redacted from every error, receipt and log (see section 4).
* URL rules: `http`/`https` only, no embedded credentials, no fragment.
* **Redirects are never followed** (a 3xx is a `Rejected` error).
* **SSRF:** link-local addresses and cloud metadata services (incl.
  `169.254.169.254`) are always refused after DNS resolution (`AddressPolicy`).
  Loopback, RFC 1918, CGNAT, ULA etc. are allowed, for self-hosted LANs, until an
  administrator sets `notifications.allow_private_addresses` to false.
  Residual risk: DNS rebinding between ILIOS' lookup
  and the HTTP client's own lookup.
* **Webhook signing:** HMAC-SHA256 over the body in
  `X-Ilios-Signature: sha256=<hex>`, plus `X-Ilios-Timestamp`.
  `ilios_notify::verify_signature()` (constant time) is exported for
  receivers. Replay protection is the receiver's job (timestamp and the body's
  `id`/`ts`). The webhook `url` is not a secret field.
* **SMTP**: own client; STARTTLS is mandatory when configured (no downgrade,
  data received before the handshake is rejected); AUTH over
  `security = none` requires `allow_insecure_auth`. With `tls_ca_pem` only that
  CA is trusted.
* Many small alerts cannot hold back a serious one: critical alerts, offline
  computers and `system_health` have slots of their own (`throttle.rs`).
* Throttle and dedup state is stored in the database and survives a restart. A
  message that was being sent when the server stopped can arrive twice.
* All providers were verified against in-process mocks only (notify.md).

---

## 12. AI safety

`crates/ilios-ai/src/{prompt,output,privacy,router,secret}.rs`,
`crates/ilios-ai/src/provider/`, `crates/ilios-server/src/ai_service/{mod,policy,worker}.rs`.

* AI is **off by default** (setting `ai.enabled = false`).
* **Telemetry is untrusted input.** Prompts have a fixed system part. Event
  data goes into a block delimited by a random 128-bit boundary
  (`ILIOS-DATA-<hex>`) announced in the system part. Boundary-like strings in
  the data are neutralized; control, bidi-override and zero-width characters
  are stripped; a reminder follows the data block.
* An injection heuristic records `meta.injection.suspected` and marker names.
  It does not alter the data and does not block the analysis.
* **Strict output:** a single JSON object with required fields, enums, ranges,
  MITRE id format and a remediation allow-list. Ambiguous answers are
  rejected. One repair retry, then `invalid_output`; an invalid result leaves
  the incident untouched (`invalid_output_leaves_incident_untouched`).
* **No tools:** `ChatRequest` has no tools / function-calling field; models
  get no shell, SQL or network access (every provider shape test asserts the
  absence of `tools`/`tool_choice`/`functions`).
* **Data policy** per provider class: settings `ai.local.allow_*` and
  `ai.external.allow_*` for `cmdline`, `usernames`, `ips`, `hostnames`,
  `file_paths`, `raw`. Defaults: local = everything except raw records,
  external = nothing (values are pseudonymized as `user_1`, `host_2`,
  `ip_3 (private)`, `path_4`, … or withheld). Secrets are **always** redacted,
  even when everything is allowed. The pseudonym map stays on the server.
* **Local-only mode** (`ai.local_only`): non-local providers are never
  contacted (the external mock received 0 requests); runs are stored as
  `blocked_by_policy`.
* **What "local" means** (`ai_service/locality.rs`): `is_local = true` is
  accepted only when the provider's base URL points to a loopback, RFC 1918,
  CGNAT (100.64.0.0/10) or IPv6 ULA address, or to a
  host name that resolves **only** to such addresses. A hosted kind (OpenAI,
  Anthropic, OpenRouter, Gemini) on its default endpoint is never local. The
  check runs when the provider is saved and again before every request; if it
  fails the request is not sent and the run is `blocked_by_policy`. The HTTP
  client of a local provider resolves through a filter that admits only such
  addresses and uses no proxy (`ilios-ai/src/provider/http.rs`).
* **Provider addresses.** Link-local addresses and cloud metadata services are
  refused for every provider, on saving and on every connection. Without
  `ai:egress` a provider that is not local may only have public addresses; this
  is stored with the provider and enforced by its resolver. (With a proxy in the
  environment the proxy resolves names, so only the check on saving applies.)
  Providers saved by earlier versions keep working with private addresses. The
  text of upstream errors is neither returned nor stored. Verified:
  `ai_providers_cannot_reach_internal_addresses`, `provider_answers_are_not_shown`.
* **`trusted_endpoint`**: an administrator (`ai:egress`) can assert that an
  endpoint outside those ranges is local (not possible for a hosted default
  endpoint). The flag is reset when a user without `ai:egress` changes the
  provider's `base_url`; every change is audited. API tokens cannot add a provider
  or change its address, `is_local` or this flag. A token with `ai:write` can still
  choose among the providers that exist (models and routes).
* **Egress-relevant policy** (`local_only`, `external.*`, `local.*`) can be
  changed only with `ai:egress`, through `PUT /ai/policy` or
  `PATCH /modules/ai.analysis`; other AI settings stay on `ai:write`.
* What local-only mode guarantees: no request is sent to a provider that is
  not local by the rule above or explicitly trusted by an administrator. What
  it does not guarantee: the check and the connection resolve the host name
  separately (both results are filtered); a trusted endpoint is only as local
  as the administrator asserted.
  Verified: `provider_locality_is_checked_and_egress_is_admin_only`,
  `local_provider_with_public_address_is_blocked_at_send_time`.
* **Advisory only:** AI never changes incident status, never closes, approves
  or executes anything. Confidence moves at most ±0.15 around the
  deterministic value (`MAX_CONFIDENCE_DELTA`, `worker.rs`). Impact and
  response text are filled only when empty or still the previous AI text.
* **Remediation proposals** are accepted only for actions whose policy has
  `enabled AND allow_ai_proposal`. Approval by a user with
  `remediation:approve` is always required.
* **Provider credentials:** never in URLs (Gemini uses the `x-goog-api-key`
  header), logs or errors; redirects are not followed.
* Status: all adapters verified **against mocks only**; no real hosted or
  local LLM was tested (ai.md).

---

## 13. Remediation

`crates/ilios-server/src/pipeline/remediation.rs`, `api/remediation.rs`:

* A fixed, typed catalog of 16 actions. `executor = "server"` actions
  (`disable_agent`, `revoke_agent`, `create_suppression`,
  `add_threat_indicator`, `mark_false_positive`) are carried out by the server
  itself after approval. `executor = "manual"` actions act on a monitored host
  and become operator tasks with per-OS instructions. The three
  `executor = "agent"` actions are the host actions described below; they are
  off by default.
* **There is no general command channel to agents.** No script, command line,
  file name or free text can be sent to a host. Without the host actions, no
  proposal, approval or AI output executes anything on a monitored host.
* One policy per action (`remediation_policies`). Seeded with
  `require_approval = true` for every action and `allow_ai_proposal = true` for
  all but the host actions;
  server actions start disabled, manual actions enabled. Changing a policy
  requires `settings:write`. `require_approval: false` is refused with 422:
  automatic remediation is not supported.
* Instructions contain commands an administrator copies into a privileged shell,
  with values that come from the monitored host or an AI model. Each value is
  quoted for its shell (including the typographic quotes PowerShell accepts), and
  values with control or invisible characters, wildcards, a leading `-` or a
  relative path are refused with 422. For such a value stored by an earlier
  version no command is shown. Verified:
  `commands_cannot_be_smuggled_into_instructions`.
* Proposals need `remediation:propose`; approve/reject needs
  `remediation:approve` (admin only). Approval is the only path to
  `approved`/`executing`; policies cannot disable it.
* **Four-eyes rule:** while `remediation.require_distinct_approver` is `true`
  (default; changed with `PUT /settings/{key}`, `settings:write`, admin only,
  audited; switching it off needs a confirmed session) a user cannot approve a remediation they proposed: 409
  `self_approval_forbidden`, recorded in the audit log with outcome denied.
  Rejecting one's own proposal is allowed; AI and rule proposals are not
  affected. `GET /remediation/settings` (`remediation:read`) shows the value.
  A site with one administrator must create a second account with
  `remediation:approve` or turn the setting off. Not prevented: one person
  with two accounts, or an administrator who creates a second account or
  disables the setting; each step is audited. Verified:
  `remediation_self_approval_is_refused`.
* Verified: `remediation_policy_approval_execution_and_manual_tasks`, real run
  (server-pipeline.md); `remediation_proposals_follow_policy`
  (server-ai-notify.md).

### Host actions (signed orders)

Three actions can be carried out by an agent: `isolate_host` (1 to 72 hours,
default 4), `release_host` and `stop_process`. There is no fourth one, and
none takes free text. Three locks have to be open at the same time:

1. the server setting `remediation.host_actions` (default `false`; changing it
   needs `settings:write` and a confirmed session);
2. on the computer itself, `[response] enabled = true` and the action in
   `actions` of `agent.toml` (default: absent, off). The server cannot change
   it, and there is no environment variable for it. The agent reports only
   whether and what is allowed;
3. for every single action, the approval of a user with `remediation:approve`
   in a confirmed session. The four-eyes rule applies. API
   tokens can neither propose nor approve host actions; proposals of the AI and
   of rules are refused for them whatever the policy says.

**The order.** An approval makes the server sign one JSON document:

```json
{"v":1,"id":"0197…","agent_id":"0197…",
 "action":{"type":"isolate_host","hours":4},
 "issued_at":"2026-12-23T10:00:00Z","expires_at":"2026-12-23T10:15:00Z"}
```

`action` is `{"type":"isolate_host","hours":1..72}`, `{"type":"release_host"}`
or `{"type":"stop_process","pid":…,"start_time":"…","exe":"…"}`; the values of
the last one are copied by the server from a stored event of that computer.
Unknown fields make an order invalid. The signature is Ed25519 with the
update-signing key over `"ILIOS-RESPONSE-V1" || 0x00 || document`, that is over
the exact bytes sent, so nothing has to be put into a canonical form. The prefix keeps
signatures of updates, plugins and orders apart. Orders are valid for 15 minutes.

**Where it is checked.**

| Where | Check |
|---|---|
| Server, when proposed and again when approved | the setting; the target is an active computer with an agent, not a device; its agent reported the action as allowed and possible; no other open order of the same kind; for isolating and stopping, no update of the agent in progress. For `stop_process`, the event belongs to that computer and names pid, start time and executable |
| Server, when approved | session, confirmation, permission, four-eyes rule; audit entry in the same transaction as the order |
| Server, when delivered (answer to a heartbeat) | the setting is still on, the order is waiting and has not expired, and belongs to the agent of the client certificate |
| Agent main process | nothing. It passes document and signature on and cannot change them |
| Privileged helper, in this order | `[response]` of its own `agent.toml`; size; a pinned key exists; the signature with the **pinned** key; the strict format; agent id equal to the pinned one; id not used before; action allowed on this computer; time window (issued at most 5 minutes in the future, not expired, valid for at most an hour). The id is stored on disk **before** anything is done |
| Privileged helper, per action | below |

The helper takes the key, the agent id and the address of the server from its
own folder, which only administrators can change. They are pinned together (see
section 5); `ilios-agent pin-update-key` replaces all of them after a new enrollment.

When the address of the server is a name, the helper needs its IP addresses. It
takes the first of these that gives any: `server_addresses` in `agent.toml`, its own
lookup, the addresses stored in `server.json`. The last ones are needed on Linux,
where the sandbox of the helper has no internet sockets, so a lookup over plain DNS
fails. They are found and stored only by `ilios-agent response check` and
`pin-update-key`, which an administrator runs outside of the sandbox. The main
process is never asked: an address it names would stay open in an isolation.
`response check` shows what the running helper has found (`response/status.json`
in its folder), not what the command itself could do.

**`isolate_host`.** It is refused, and reported as unavailable, when one of
the server's addresses is loopback or an address of this computer: the agent there
would reach the server and confirm the isolation while the console and all other agents
are cut off. The name of the server is looked at too when `server_addresses` is
set. When the helper cannot find out the addresses of the computer, it refuses as
well: an isolation that does not happen is visible and can be done by hand, a server
that is cut off cannot be used to undo it. On Linux it is refused as well when the helper is not in
the network namespace of the host: the service unit up to 0.1.3 had `PrivateNetwork=yes`, an
update of the executable alone leaves that unit, and rules set up there change nothing.

Allowed remain: loopback, TCP to the addresses (above) and port of
the ILIOS server, DNS (port 53), DHCP and the neighbour discovery of IPv6.
Everything else is dropped in both directions, including forwarded traffic of
containers on Linux. Existing rules and profiles of the firewall are not touched:

* Linux: an own nftables table `inet ilios_isolation`, loaded in one
  transaction. The drop rules apply only while a set element with a kernel
  timeout exists, so the kernel ends the isolation by itself, also when the
  agent has crashed or was removed.
* Windows: filters in an own sublayer of the Windows Filtering Platform, added in one
  transaction in a dynamic session: Windows removes them when the helper
  process ends, however it ends.

It ends by itself at the end of the time, without the server. The helper keeps
the end on disk and puts the isolation back in force after a restart or reboot
only for the time that is left. If the main process does not report an answer of the
server to a heartbeat sent after isolating within 2 minutes, the isolation is lifted and the
order has failed. On Linux the first timeout is only a little longer than these
2 minutes and is extended after the answer. A failure half-way is undone. When a newer
isolation fails, a confirmed one that it was to replace goes on until its own end. Rules that
something else removed (`nft flush ruleset`, a restart of the Base Filtering Engine), or that are missing after
a restart of the computer, are set up again
within seconds; when that fails for 2 minutes, the isolation ends and is reported. When rules cannot be
removed, the computer counts as isolated until they are, or until the kernel has ended them at the time set.

A local administrator ends it at any time with `ilios-agent response release`. Ending
does not depend on the disk or on collectors: the rules are removed first, `release_host` is
carried out also when its id cannot be stored (a second use could only end another isolation,
within the 15 minutes of the order), and host actions have a thread of their own. On Windows only the
helper can remove the filters; when it does not, the command fails and says to restart
the service, which removes them.

**`stop_process`.** The process is opened first and then compared: pid, start
time and executable path have to be those of the event. Then exactly that process is
ended (pidfd on Linux, the opened handle on Windows), so a pid that was reused
in between is not hit. Refused are pid 0, 1 and 4, kernel threads, the
processes of ILIOS, init, session manager, logon and session processes of the
system, and on Windows every process that the system marks as critical.

**Results** come back as `response_*` events and in the heartbeat. Every step
is in the audit log (`response.order`, `response.result`), on the timeline
of the incident, and sent as a `system_health` notification.

Verified: `response::tests::*`, `response::process::tests::*` (Windows and
Linux, with a child process of the test), `tests/host_actions.rs`; the nftables rules in a
network namespace (`a_throw_away_network_namespace_is_isolated`, needs
`ILIOS_TEST_NETNS=1` and `unshare -n`); lookups and reports of the helper in a
transient unit with the sandbox of its service (Ubuntu, `hosts: files dns`, 2026-12-23). Implemented, not verified: the filters on Windows (never
run), an isolation through the installed services.

**What is not closed:**

* **Whoever holds the signing key can sign orders** for every computer that
  allows them, without an approval and without an entry in the audit log. It is
  the same key that signs agent updates; where `update.enabled = true` that
  attacker can install any program with full rights anyway. Host actions
  add a risk of their own only on computers that do not take updates.
* DNS stays open during an isolation and can be used as a slow tunnel.
* The computer of the ILIOS server is recognised only by its addresses. It is not
  when agents reach the server through a reverse proxy, a load balancer or a
  port forwarding on another machine: the isolation cuts the proxy off too, so it should be lifted
  after the 2 minutes. Nor is it when the server runs in a container or a virtual
  machine of that computer and the agent uses that one's address: the isolation
  is then confirmed and stays. Do not allow `isolate_host` on such a computer.
* Whoever can falsify DNS answers when an administrator runs `response check`, or
  when the helper looks the name up, chooses an address that stays open on
  the port of the server. The agent does not accept another server there (mutual TLS), so
  the isolation is lifted after 2 minutes unless the real address is among them.
* On Windows, traffic that the computer only forwards (virtual machines, shared
  connections) is not covered.
* The result is what the computer says. A compromised agent account cannot
  give orders, but it can hold them back and report false results.
* A program that already runs with administrator rights can lift the isolation.

See THREAT_MODEL.md 4.12 for the four cases of a theft.

---

## 14. No telemetry to the developers

A search of all non-test Rust sources for hard-coded outbound URLs finds only:

* default base URLs of LLM provider kinds (`crates/ilios-ai/src/config.rs`),
  used only when an administrator creates such a provider;
* default API endpoints of notification kinds (Telegram, Slack, ntfy) in
  `crates/ilios-notify/src/providers/`, used only when an administrator
  creates such a channel;
* the default address of the OSV advisories (`https://storage.googleapis.com/osv-vulnerabilities`),
  used only while the synchronisation is switched on;
* the suggested threat lists (`intake/threat_lists.rs`), shown in the UI and
  contacted only when somebody checks or adds one;
* documentation links and XML/JSON-Schema namespace identifiers, which are
  never fetched.

The outbound connections ILIOS makes are therefore:

| From | To | When |
|---|---|---|
| Server | LLM providers | only if configured and AI is enabled |
| Server | notification services | only if a channel is configured |
| Server | the login provider (OpenID Connect) | only if one is configured: when somebody logs in, confirms or links an account through it, and when its settings are saved or tested |
| Server | the addresses of threat lists | only for lists that somebody switched on or checks before adding; the request contains nothing but the address, with the list's key if it needs one |
| Server | OSV advisories, or a mirror (`base_url`) | only while the synchronisation is on; names the chosen ecosystems, never the inventory |
| Server | `monitoring.heartbeat_url` | every minute while the server is healthy, only if set; a request without data |
| Server | PostgreSQL | always (`database.url`) |
| Agent | its own server (`server_url`) | always, after enrollment |
| Agent (`agent.healthcheck`) | the HTTP/TCP targets an administrator configured | only if that module is configured |

`telemetry.otlp_endpoint` must stay empty; a non-empty value is rejected at
start. The built web UI contains no third-party request URLs and loads its
fonts from the bundle (frontend.md).

---

## 15. Hardening checklist

Each item uses settings that exist in the code.

**Network**

* [ ] Expose only `8443/tcp` (HTTPS) to administrators and `8444/tcp` (gRPC) to
  monitored hosts; keep PostgreSQL unreachable from other hosts.
  ```bash
  sudo ufw allow from 192.0.2.0/24 to any port 8444 proto tcp
  sudo ufw allow from 192.0.2.10 to any port 8443 proto tcp
  ```
  ```powershell
  New-NetFirewallRule -DisplayName "ILIOS agents" -Direction Inbound -Protocol TCP -LocalPort 8444 -RemoteAddress 192.0.2.0/24 -Action Allow
  New-NetFirewallRule -DisplayName "ILIOS UI" -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress 192.0.2.10 -Action Allow
  ```
* [ ] Set `server.hostnames` to exactly the names and IPs agents and browsers
  use.
* [ ] Keep `http.tls = "internal"` (or `files`). If you must use `off` behind a
  reverse proxy: bind `http.bind` to `127.0.0.1`, set `http.trusted_proxies`
  to the proxy address only, and add HSTS and a `Secure` cookie attribute at
  the proxy, because ILIOS does not set them in that mode.
* [ ] Leave `http.trusted_proxies` empty unless a proxy really sits in front.
* [ ] Keep PostgreSQL on the same host or a private network. For another host
  use `?sslmode=require`, or better `verify-full` with `sslrootcert`, in
  `database.url` (setup writes `require`; the server warns without it). TLS to
  PostgreSQL was not verified against a real remote server.

**Accounts**

* [ ] Run `POST /api/v1/setup` (or `ilios-server admin create-user`)
  immediately after the first start; until then anyone who reaches 8443 can
  create the first administrator.
* [ ] Turn on `security.require_mfa_for_admins` (config `[security]` or
  `PUT /api/v1/settings/security.require_mfa_for_admins`).
* [ ] Keep the number of `admin` users small: only admins hold `pki:manage`,
  `remediation:approve`, `updates:manage` (agent updates, i.e. code execution
  on agents), `ai:egress`, `users:manage`, `settings:write`, `audit:read`.
* [ ] Keep `remediation.require_distinct_approver = true` and have at least
  two administrators who can approve remediation.
* [ ] Treat `operator` as a powerful role: it can install plugins signed by a
  trusted signer (`modules:write`), add LLM providers (`ai:write`) and edit
  rules and suppressions.
* [ ] Use scoped API tokens with an expiry for automation.

**Secrets**

* [ ] Back up the master key (`<data_dir>/master.key` or `ILIOS_MASTER_KEY`)
  separately from database backups, and protect both. On Linux the systemd
  unit can take `ILIOS_MASTER_KEY` from `/etc/ilios/server.env`
  (`root:ilios`, 0640).
* [ ] Check that `master.key` and `<data_dir>/tls` are owner-only
  (`ls -l /var/lib/ilios` / `icacls "$env:ProgramData\ILIOS\server\data"`);
  ILIOS does not re-check them when loading.

**Agents**

* [ ] Run agents as services in `separated` mode (the shipped units and
  `ilios-agent service install` do this).
* [ ] Keep `update.allow_package_updates = false` unless you need automatic
  package installs.
* [ ] Shorten `agents.certificate_days` if you want faster natural expiry of
  certificates (there is no CRL/OCSP).
* [ ] After an agent moves to another server, run `ilios-agent pin-update-key` as
  root / Administrator; until then the helper refuses that server's updates.
* [ ] Revoke agents of decommissioned hosts (`POST /api/v1/agents/{id}/revoke`
  via the UI), and enrollment tokens you no longer need.
* [ ] Review the privacy policy (`collect_cmdline`, `collect_usernames`,
  `redact_patterns`) per system.

**AI and notifications**

* [ ] Use local-only AI (`ai.local_only = true`) if telemetry must not leave
  the network, and review every provider with `trusted_endpoint = true`.
* [ ] Keep the external data policy (`ai.external.allow_*`) at its strict
  defaults.
* [ ] Point notification channels only at destinations you control; the
  server blocks private addresses only with
  `notifications.allow_private_addresses = false` (see section 11).
* [ ] Set a webhook `secret` and verify `X-Ilios-Signature` and
  `X-Ilios-Timestamp` in the receiver.

**Plugins and remediation**

* [ ] Add trusted signers only for keys whose owners you know; revoke signers
  you no longer trust.
* [ ] Review `allow_ai_proposal` per remediation action; after seeding it is
  `true` for every action except the three host actions, where it is `false` and
  cannot be changed.

**Audit**

* [ ] Run `GET /api/v1/audit/verify` regularly and export the audit log
  (`GET /api/v1/audit`) to storage outside the ILIOS database. Compare the
  newest exported hash with the live chain to detect a chain recomputed by
  somebody who has the master key.

---

## 16. Reporting a vulnerability

Please report suspected vulnerabilities **privately** to the maintainers:

* Use the private vulnerability-reporting / security-advisory feature of the
  project's source repository (<https://github.com/maciejbielecki/ilios/security>), or another
  private channel the maintainers name there.
* **Do not** open a public issue, pull request or discussion for a security
  problem before a fix is available.

Include:

* the affected component (server, agent, UI, plugin host, a library crate) and
  version (`ilios-server version`, `ilios-agent version`);
* operating system and deployment mode (native, Docker, `http.tls` mode,
  `privilege_mode`);
* a description of the impact and the attacker position you assume (network,
  authenticated role, monitored host, database access …);
* steps or a proof of concept to reproduce it, with secrets removed;
* whether you want to be credited.
