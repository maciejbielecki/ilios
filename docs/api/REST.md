# ILIOS REST API (v1) — as built

This is the reference for the HTTP API served by `ilios-server`. It was
written from the route definitions in `crates/ilios-server/src/api/*.rs`
(mounted by `api/mod.rs` and `http/mod.rs`). Where this file and the code
disagree, the code wins.

* Base path: `/api/v1` on the HTTPS listener (`http.bind`, default
  `0.0.0.0:8443`). The web UI is served from the same origin.
* JSON field names are `snake_case`, timestamps RFC 3339 UTC, ids UUID strings.
* Severities are the strings `info | low | medium | high | critical`. Severity
  filters (`severity_min`, `min_severity`, ...) also accept `0..4`.
* The agent side (gRPC) is described in [AGENT_PROTOCOL.md](AGENT_PROTOCOL.md).
  Roles are explained in the [Administrator guide](../admin/ADMIN_GUIDE.md).

Contents: [Conventions](#conventions) · [Permissions](#permissions) ·
[Examples](#examples) · [Routes](#routes) · [WebSocket](#websocket)

---

## Conventions

### Authentication

Two mechanisms, checked by the `AuthContext` extractor
(`crates/ilios-server/src/auth/mod.rs`):

| | Session (browser) | API token |
|---|---|---|
| How | Cookie `ilios_session` (`HttpOnly; SameSite=Strict; Path=/`, `Secure` when the HTTPS listener uses TLS) | Header `Authorization: Bearer ilios_pat_<43 chars>` |
| Obtained from | `POST /auth/login` (+ `POST /auth/mfa/verify` when MFA is on) | `POST /auth/tokens` (shown once) |
| CSRF | Every request other than `GET`/`HEAD`/`OPTIONS` must send `X-CSRF-Token: <csrf_token>`; otherwise 403 `csrf_failed` | Not needed |
| Effective permissions | The role's permissions | The role's permissions ∩ the token's `scopes` (no scopes = all role permissions) |
| Lifetime | Idle `security.session_idle_minutes` (default 30, sliding) and absolute `security.session_absolute_hours` (default 12) | 90 days unless `expires_at` or `never_expires: true` says otherwise; revocable; ends when the owner's password is changed or reset |

The CSRF token is returned by `POST /auth/login`, `POST /auth/mfa/verify` and
`GET /auth/me` (field `csrf_token`; `null` for API-token callers).

Account-security operations need an interactive session. API-token callers get
**403 `session_required`** on

* `POST /auth/password`, `POST /auth/confirm`, `POST /auth/mfa/*`,
  `/auth/passkeys` (except the login), `GET`/`DELETE /auth/sessions…`,
  `GET`/`POST /auth/tokens` and
  `DELETE /auth/tokens/{id}` (a token may delete itself, nothing else);
* `POST /users`, `PATCH`/`DELETE /users/{id}`, `POST /users/{id}/reset-password`
  and `POST /users/{id}/reset-mfa`;
* `POST /remediations/{id}/approve` and `PUT /remediation/policies/{action_type}`;
* `PUT /settings/{key}` for `security.*`, `remediation.*`, `monitoring.*`,
  `notifications.*`, `retention.*`, `ai.local_only`, `ai.external.*` and
  `ai.local.*`, and every other route that changes AI egress: the egress fields
  of the AI policy, adding a provider and changing the `base_url`, `is_local` or
  `trusted_endpoint` of one (see the AI section).

A token is refused while its owner must change the password
(`password_change_required`) or enable MFA (`mfa_enrollment_required`).

**Confirmation (`reauth_required`).** Routes that could hand the account or the
server to somebody else also need the caller's own password again, not older
than **10 minutes**: the five user routes above, `POST /auth/tokens`, adding and
removing passkeys, adding an authenticator app next to a passkey (or to an account
without a password), linking with a login provider and configuring one, approving a host action, changing `remediation.host_actions` and
switching `remediation.require_distinct_approver` off. A login (with its second factor) counts as such a confirmation, from its first
step on: the second factor does not make an old login at a login provider a recent
one. Later the route answers

```json
HTTP 403
{"error": {"code": "reauth_required", "message": "...", "details": {"code_required": false}}}
```

and changes nothing. The client then asks for the password (and, when
`details.code_required` is true, for a TOTP or recovery code), sends

```json
POST /api/v1/auth/confirm      (session cookie + X-CSRF-Token)
{"password": "<own password>", "code": "123456"}
```

and repeats the original request after

```json
HTTP 200
{"ok": true, "confirmed_until": "2026-01-31T12:10:00Z"}
```

`code` is optional without MFA (and ignored); with MFA a missing code is 422
`validation_failed` with `details.fields.code`. A wrong password or code is 401
`invalid_credentials`, is counted like a failed login and at the limit locks the
account and ends all its sessions (the next request gets 401
`unauthenticated`). A TOTP code that was already used, for example for the
login, is refused: wait for the next one. The route counts against the auth rate
limit. A user with a passkey can confirm with it instead, see Passkeys below; an
account linked with a login provider can log in there again, see Login provider.
An account without a password that sends none gets 409 `sso_confirm_required`. The
confirmation belongs to this session only and is not prolonged by
use; `GET /auth/me` returns `confirmed_until` (null without one), so a client
can ask before it sends a form.

MFA: after a password login with MFA enabled the cookie holds a *pending*
session (5 minutes). Any route that needs authentication answers
**401 `mfa_required`** until `POST /auth/mfa/verify` succeeds; the verified
session gets a new token.

**Restricted sessions.** With a cookie session:

* if the user has `must_change_password`, every route except `/auth/me`,
  `/auth/logout`, `/auth/password`, `/auth/confirm`,
  `/auth/confirm/passkey/options` and `/auth/oidc/confirm/start` answers
  **403 `password_change_required`**;
* if the setting `security.require_mfa_for_admins` is on and an administrator
  has no second factor (authenticator app or passkey), every route except those
  plus `/auth/mfa/setup`, `/auth/mfa/enable`, `/auth/passkeys` and
  `/auth/passkeys/register/options` answers **403 `mfa_enrollment_required`**.

Permission checks: a route guarded by `Authorized<perm::X>` answers
**403 `forbidden`** with `details.required = "<permission>"` when the caller
lacks the permission. In the route tables below, **—** means "any
authenticated caller" and **public** means no authentication.

### Errors

Every handler error is a JSON envelope (`crates/ilios-server/src/error.rs`):

```json
{"error": {"code": "snake_case_code", "message": "human readable", "details": {}}}
```

`details` is optional. Generic codes:

| Status | Code | When |
|---|---|---|
| 400 | `bad_request` | malformed multipart upload, invalid optional JSON body on `/incidents/{id}/analyze` |
| 400 | `invalid_json` | body is not valid JSON |
| 401 | `unauthenticated` | no or invalid credentials |
| 401 | `mfa_required` | pending MFA session |
| 403 | `forbidden` | permission missing (`details.required`) |
| 403 | `csrf_failed` | cookie request without a valid `X-CSRF-Token` |
| 403 | `session_required`, `reauth_required`, `password_change_required`, `mfa_enrollment_required` | see above |
| 404 | `not_found` | a known route whose resource does not exist (`message`: "`<thing>` not found") |
| 409 | `already_exists` | unique-key violation (also mapped from the database) |
| 409 | `referenced` | foreign-key conflict |
| 409 | route-specific codes | listed per route |
| 413 | `payload_too_large` | body over the limit |
| 415 | `unsupported_media_type` | JSON route called without `Content-Type: application/json` |
| 422 | `validation_failed` | invalid field, query or path value |
| 423 | `account_locked` | login lockout |
| 429 | `rate_limited` | per-IP rate limit (with `Retry-After`) |
| 500 | `internal_error` | logged server-side; `details.error_id` correlates with the log |
| 501 | `not_implemented` | defined in `error.rs`; no current route returns it |
| 503 | route-specific (`unavailable`, `ai_unavailable`, `queue_full`) | a background service is not running or is full |
| 503 | `database_unavailable` | the server cannot reach its database, or no connection became free in time; `Retry-After: 5` |
| 503 | `query_timeout` | a database query ran longer than 120 s; choose a shorter period or add filters |

**Validation errors** are 422 `validation_failed` with
`details.fields = {"<field>": "<message>"}`. This also covers query-string and
path deserialization errors (field `path` for malformed path ids) and JSON
bodies that parse but do not match the expected shape (field name taken from
the serde message, else `body`). Bodies of most write routes are strict:
unknown fields are rejected (`deny_unknown_fields`).

**Rule diagnostics** (`/rules`, `/rules/{id}`, `/rules/test`) add
`details.errors = [{"line": n|null, "column": n|null, "message": "..."}]`
next to `details.fields.yaml`. The OSV import uses `details.errors` for its
per-advisory errors.

**Unknown routes.** A path under `/api/*` that matches no route answers a
**bare 404 with an empty body** (no envelope). A matched route whose resource
is missing answers 404 *with* the envelope. Clients use this to tell "not
available on this server" from "not found". The same bare 404 applies to any
path starting with `/api` or `/health` outside the routes (e.g. `/apix`,
`/healthz`, `/health/readyz`): such paths never fall back to the web UI's
`index.html`.

### Pagination

Offset pagination (`crates/ilios-server/src/api/common.rs`):
`?limit=&offset=`, default `limit` 50, clamped to `1..=500`; negative offsets
become 0. Response:

```json
{"items": [...], "total": 123, "limit": 50, "offset": 0}
```

Some lists are computed in memory and paginated afterwards (`/agents`,
`/module-configs`, `/agent-policies`); some full lists use the same envelope
with `limit = total` (`/auth/sessions`, `/auth/tokens`, `/module-catalog`,
`/remediation/policies`). A few routes return a **bare JSON array** (noted per
route): `/events/top`, `/ai/providers`, `/ai/models`, `/ai/routes`,
`/ai/provider-kinds`, `/incidents/{id}/analyses`, `/notifications/channels`,
`/notifications/policies`, `/notifications/channel-kinds`, `/modules`,
`/modules/signers`, `/remediation/catalog`, `/users/assignable`.

`GET /events` uses **keyset pagination**: `?limit=` (default **100**, range
`1..=1000`, out of range → 422) and `?cursor=` (opaque; from the previous
`next_cursor`). Response `{"items": [...], "next_cursor": "..."|null, "from", "to"}`,
newest first.

### Time windows and buckets

* `range` takes a duration: `15m`, `1h`, `6h`, `24h`, `7d`, `30d` are the
  documented values; any `<n>s|m|h|d|w` or a bare number of seconds is
  accepted.
* `from` / `to` (RFC 3339) are accepted wherever `range` is and take
  precedence. The window is half-open **`[from, to)`**. `to` defaults to now,
  `from` to `to - range` or `to - <route default>`.
* `from` must be before `to`; the window may not exceed 400 days (422).
* `bucket` (dashboard time series, event histogram, agent metrics) takes the
  same duration syntax or bare seconds. Without `bucket` the server picks
  about 48 buckets (steps 1 m … 7 d). At most 2000 buckets (422). Buckets are
  aligned to the Unix epoch; responses carry `bucket_secs`.

Route defaults: `/events*` → setting `events.default_range_hours` (24);
`/dashboard/*` → 24 h; `/agents/{id}/metrics` → 1 h; `/incidents` and
`/incidents/stats` → 30 d (the list applies a window only when one of
`range`/`from`/`to` is given); `/detections` → 24 h when a window is given;
`/rules/test` → 24 h; reports → 7 d (`compliance_audit`: 30 d).

### Limits, rate limiting and lockout

* Request body: `http.max_body_bytes` (default 2 MiB) → 413
  `payload_too_large`. Uploads: `/agent-updates` up to
  `http.max_upload_bytes` (default 512 MiB); `/modules/install` up to 33 MiB
  (32 MiB package + 1 MiB; 413 code `too_large`).
* Request timeout: `http.request_timeout_secs` (default 30 s) → 408. The
  timeout layer's 408 carries no JSON envelope. `/ws` and `/agent-updates`
  are not subject to it.
* Rate limiting (`crates/ilios-server/src/auth/ratelimit.rs`): token bucket per
  client IP. Every `/api/v1` request counts against
  `security.rate_limit_per_minute` (default 600). Login, `/setup`,
  `/auth/mfa/verify`, `/auth/confirm`, `/auth/password`, `/auth/mfa/disable`, the
  options for a login or second factor with a passkey, the passkey login,
  `/auth/oidc/login/start`, `/auth/oidc/callback`, `/auth/oidc/provider/test` and gRPC
  enrollment also count against `security.auth_rate_limit_per_minute`
  (default 20). Excess → **429 `rate_limited`** with a `Retry-After` header
  (seconds). The client IP comes from `X-Forwarded-For` only when the peer is
  in `http.trusted_proxies`. IPv6 clients are counted per /64 network.
* Connections (`crates/ilios-server/src/http/limits.rs`): at most
  `http.max_connections` (default 2048) at a time and
  `http.max_connections_per_client` (default 256) per client IP or IPv6 /64,
  and for agents `grpc.max_connections` (8192) and
  `grpc.max_connections_per_client` (1024); further connections are closed
  without an answer. The addresses in `http.trusted_proxies` have no per-client
  limit. Request headers must arrive within 20 s (120 s from a trusted proxy),
  which also ends idle kept-alive HTTP/1 connections.
* Login lockout: after `security.login_max_failures` (default 5) failed
  password or second-factor checks the account is locked for
  `security.login_lockout_minutes` (default 15). Login then answers
  **423 `account_locked`** with `Retry-After` and
  `details.retry_after_secs`. `/auth/mfa/verify` answers 423 `account_locked`
  (without `Retry-After`) when the account is locked or disabled. A name without
  an account is counted and answered the same way (in memory, until a restart).

### Response headers

On every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, `Content-Security-Policy` (same-origin SPA:
`default-src 'self'; ... frame-ancestors 'none'`),
`Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, and
`Strict-Transport-Security: max-age=31536000; includeSubDomains` when the
listener uses TLS. API responses get `Cache-Control: no-store` unless the
handler sets one. There is no CORS layer (same-origin only).

### Audit

Handlers audit their own state changes. Any other non-GET call that reaches a
matched route (validation failure, permission denial, ...) is recorded by a
middleware as `http.<method> <route>` with `details.status` and `details.path`.
Unauthenticated 401/429 answers are not recorded. Calls that change nothing
and are made in bulk leave no record at all: `POST /rules/validate` (the rule
editor validates as the user types; saving a rule is audited as `rule.create`
/ `rule.update`) and `POST /auth/ws-ticket`.

Entries form a chain keyed with a secret derived from the server master key:
`hash` = HMAC-SHA256 over the previous `hash` and the row's canonical JSON.
`GET /audit/verify` accepts keyed rows only. A chain from a build before the
keyed format is re-sealed once at the first start and recorded as one
`audit.chain_rekeyed` entry (actor `system`; `details: {resealed_rows,
legacy_chain_verified, legacy_first_broken_id, key_context}`; outcome
`failure` when the old chain did not verify).

The end of the chain is sealed outside the database, in `audit-chain.tail` in
the data directory, about a second after an entry was written. `GET
/audit/verify` compares both (`tail`), so deleting the newest entries is noticed
too. After a database restore the mark has to be accepted, see
[BACKUP_RESTORE.md](../install/BACKUP_RESTORE.md).

---

## Permissions

Permission strings (`crates/ilios-core/src/rbac.rs`) and the built-in roles
holding them. Admin holds every permission.

| Permission | admin | operator | analyst | viewer |
|---|:-:|:-:|:-:|:-:|
| `dashboard:read` | x | x | x | x |
| `systems:read` | x | x | x | x |
| `systems:write` | x | x | | |
| `agents:read` | x | x | x | x |
| `agents:write` | x | x | | |
| `agents:enroll` | x | x | | |
| `updates:manage` | x | | | |
| `events:read` | x | x | x | x |
| `incidents:read` | x | x | x | x |
| `incidents:write` | x | x | x | |
| `rules:read` | x | x | x | x |
| `rules:write` | x | x | | |
| `ai:read` | x | x | x | x |
| `ai:write` | x | x | | |
| `ai:analyze` | x | x | x | |
| `ai:egress` | x | | | |
| `integrations:read` | x | x | x | x |
| `integrations:write` | x | x | | |
| `modules:read` | x | x | x | x |
| `modules:write` | x | x | | |
| `reports:read` | x | x | x | x |
| `reports:write` | x | x | x | |
| `remediation:read` | x | x | x | x |
| `remediation:propose` | x | x | x | |
| `remediation:approve` | x | | | |
| `audit:read` | x | | | |
| `users:manage` | x | | | |
| `settings:read` | x | | | |
| `settings:write` | x | | | |
| `pki:manage` | x | | | |

`updates:manage` covers publishing and removing agent updates (an enabled
update is offered to every matching agent at its next heartbeat). An API token
has it only when its scopes name it.
`ai:egress` covers what may leave the server towards an AI provider: the
provider `trusted_endpoint` override and the egress fields of the AI policy
(see the AI section). Both are admin-only; a scoped API token carries a
permission only if its owner's role holds it (role ∩ scopes), so no operator,
analyst or viewer token can obtain them.

---

## Examples

`GET /api/v1/pki/ca` returns the internal CA (`ca_pem`,
`fingerprint_sha256`). With `http.tls = "internal"` the HTTPS certificate is
issued by this CA, so it can be used as the trust anchor. Compare the
fingerprint with the one shown in the console before trusting it.

Linux shell (needs `jq`):

```sh
BASE=https://ilios.example.org:8443/api/v1
# 1. trust anchor (first fetch unverified; check fingerprint_sha256 out of band)
curl -sk "$BASE/pki/ca" | jq -r .ca_pem > ilios-ca.pem

# 2. log in (stores the session cookie) and keep the CSRF token
CSRF=$(curl -sS --cacert ilios-ca.pem -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"<password>"}' "$BASE/auth/login" | jq -r .csrf_token)

# 3. read, then write (writes need X-CSRF-Token)
curl -sS --cacert ilios-ca.pem -b cookies.txt "$BASE/incidents?status=live&limit=20"
curl -sS --cacert ilios-ca.pem -b cookies.txt -H "X-CSRF-Token: $CSRF" \
  -H 'Content-Type: application/json' -d '{"text":"checked with the host owner"}' \
  "$BASE/incidents/INC-000042/comments"

# API token instead of a session
curl -sS --cacert ilios-ca.pem -H "Authorization: Bearer ilios_pat_..." "$BASE/agents"
```

Windows PowerShell (`curl.exe`, not the `curl` alias):

```powershell
$Base = "https://ilios.example.org:8443/api/v1"
(curl.exe -sk "$Base/pki/ca" | ConvertFrom-Json).ca_pem | Set-Content -Encoding ascii ilios-ca.pem

'{"username":"alice","password":"<password>"}' | Set-Content -Encoding ascii login.json
$login = curl.exe -sS --cacert ilios-ca.pem -c cookies.txt -H "Content-Type: application/json" `
  --data "@login.json" "$Base/auth/login" | ConvertFrom-Json
Remove-Item login.json
$csrf = $login.csrf_token

curl.exe -sS --cacert ilios-ca.pem -b cookies.txt "$Base/agents?online=true"
curl.exe -sS --cacert ilios-ca.pem -b cookies.txt -X POST -H "X-CSRF-Token: $csrf" "$Base/auth/logout"
```

Note: `curl.exe` on Windows uses Schannel by default; if `--cacert` is not
honoured by your build, import `ilios-ca.pem` into the Windows certificate
store instead (not verified here).

---

## Routes

All paths are relative to `/api/v1`. "Perm" is the permission checked.
Errors listed are the route-specific ones in addition to the generic ones
(401/403/422/404 for a missing path resource).

### Health, setup, PKI (`api/health.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/health` | public | — | `{status:"ok", version}` |
| GET | `/health/ready` | public | — | 200 `{status:"ok", database, migrated}`; 503 `{status:"unavailable", ...}` when the DB is unreachable or not migrated. The database is asked at most every 2 s |
| GET | `/system/status` | `dashboard:read` | — | `{state, collected_at, version, started_at, components:[{id, name, state, detail, data}], heartbeat:{enabled, last_at, last_error}}`; `state` = `ok\|warning\|failed` (`unknown` in the first seconds after the start, with no components); component ids `database, detection, notifications, retention, disk, certificate, tasks`, and `downloads` once a scheduled download is switched on and `syslog` when a syslog listener is configured; `detail` is a sentence for a person, `data` holds the numbers (`notifications`: also `failing_channels:[{id, name, since, last_failure_at, error}]`, the enabled channels whose latest attempt, tests included, failed, and `refusing_channels:[{id, name, refused}]`, the enabled channels with the number of recipients that the mail server refuses). Collected every 15 s |
| GET | `/setup/status` | public | — | `{needs_setup}` (true while no user exists) |
| POST | `/setup` | public (auth rate limit) | `{username, password, email?, display_name?}` | 201 `{user}` (role admin); 409 `setup_completed` once any user exists |
| GET | `/pki/ca` | public | — | `{ca_pem, fingerprint_sha256, grpc_url}` (`grpc_url` = `server.public_grpc_url`) |

**Root probes.** `GET /health` and `GET /health/ready` are also served at the
server root (outside `/api/v1`) with the same handlers and answers, including
503 + JSON from `/health/ready` when the database is unreachable or not
migrated. These are the paths the container `HEALTHCHECK` and the install and
upgrade scripts probe (`https://127.0.0.1:<port>/health/ready`). The root probes
need no session, are not rate limited, write no audit entries and carry
`Cache-Control: no-store`; other methods answer 405.

**`ilios-server healthcheck [--timeout-secs N]`** (default 5) probes
`/health/ready` of the local server for health checks without curl. It reads
the same configuration as `run` (`--config` / `ILIOS_CONFIG`), connects to
`http.bind` (an unspecified `0.0.0.0` / `::` becomes `127.0.0.1` / `::1`) and,
with TLS, trusts exactly the configured server certificate
(`<data_dir>/tls/server.crt` for `http.tls = "internal"`, `http.cert_file` for
`"files"`; leaf compared byte for byte, validity period checked); it never
accepts an arbitrary certificate. Exit 0 and `ready` on stdout only for HTTP
200 with `status: "ok"`; otherwise one line on stderr and exit 1.

Passwords: at least 10 characters, at most 1024 bytes, must not contain the
username, not a single repeated character. Usernames: 3–64 characters of
`A–Z a–z 0–9 . _ - @`.

### Authentication (`api/auth.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| POST | `/auth/login` | public (auth rate limit) | `{username, password}` | Sets the cookie. `{mfa_required:true, methods:["totp"\|"passkey"\|"recovery_code"]}` or `{mfa_required:false, user, permissions[], csrf_token, mfa_enrollment_required}`. 401 `invalid_credentials` (also for unknown users), 423 `account_locked`, 403 `account_disabled`, 403 `sso_required` (right password, but linked accounts must use the login provider), 403 `sso_access_lost` (the groups at the login provider no longer give this account access) |
| POST | `/auth/mfa/verify` | pending session cookie (auth rate limit) | `{code}` (TOTP or recovery code) or `{passkey}` (see Passkeys) | New cookie; `{mfa_required:false, user, permissions, csrf_token, mfa_enrollment_required}`. 401 `unauthenticated` (no/expired pending login), 401 `invalid_code`, 401 `passkey_rejected`, 422 when both are missing, 423 `account_locked` |
| POST | `/auth/logout` | session cookie | — | 204, clears the cookie. CSRF is checked for a verified session (403 `csrf_failed`); 401 without a cookie |
| GET | `/auth/me` | — | — | `{user, permissions[], csrf_token (null for tokens), mfa_enabled, second_factors:["totp"\|"passkey"\|"recovery_code"], mfa_enrollment_required, has_password, sso:{linked, account}, confirmed_until (null for tokens), auth_method:"session"\|"api_token"}` |
| POST | `/auth/confirm` | — (session only, auth rate limit) | `{password, code?}` or `{passkey, password?}` | `{ok, confirmed_until}`; 401 `invalid_credentials`, 401 `passkey_rejected`; 422 `code` when the account has MFA and neither code nor passkey is given, 422 `password` when it is needed. See Confirmation above and Passkeys |
| POST | `/auth/password` | — (session only, auth rate limit) | `{current_password, new_password, keep_api_tokens?: [token id]}`; `current_password` is left out when `has_password` is false, which needs a confirmed session | `{ok, other_sessions_revoked, api_tokens_revoked, api_tokens_kept, passkeys, sso}` (`passkeys`: how many of the caller's still open the account; show the list when somebody else may have added one. `sso`: the link with the login provider, which stays, as `{account, linked_at, removed: false}`, or null; show it, because an unknown one lets its maker in, and offer `DELETE /auth/oidc/link`). All API tokens of the caller are revoked except those listed in `keep_api_tokens`; 401 `invalid_credentials` (wrong current password); 422 on policy or for an id that is not an active token of the caller |
| POST | `/auth/mfa/setup` | — (session only; confirmed session when there is a passkey or no password) | — | `{secret, otpauth_url}` (pending until enabled); 409 `mfa_already_enabled` (there is an authenticator app) |
| POST | `/auth/mfa/enable` | — (as for setup) | `{code}` | `{recovery_codes[]}`: 10 with the first second factor, an empty list when there are codes already (those stay valid); 409 `mfa_already_enabled`, 409 `mfa_setup_required`, 401 `invalid_code` |
| POST | `/auth/mfa/disable` | — (session only, auth rate limit) | `{password, code}` (`password` only when `has_password`; otherwise a confirmed session) | Removes the authenticator app. `{ok, mfa_enabled}` (still true while there is a passkey); 401 `invalid_credentials`, 409 `no_authenticator_app` (only passkeys: remove them one by one) |
| GET | `/auth/methods` | public | — | For the login page: `{password:true, passkey:bool, sso:{name}\|null, pending_second_factors:[...]}`. `passkey` is true when somebody has one for the present address; `pending_second_factors` lists what a login waiting for its second factor accepts (as `methods` of `/auth/login`), else empty |
| GET | `/auth/passkeys` | — (session only) | — | own passkeys `{items:[{id, name, created_at, last_used_at, address, usable}], total, limit, offset, unavailable}` |
| POST | `/auth/passkeys/register/options` | — (confirmed session) | — | `{publicKey}` for `navigator.credentials.create()`; 409 `passkeys_unavailable` |
| POST | `/auth/passkeys` | — (confirmed session) | `{name, credential}` | 201 `{passkey, recovery_codes[]}`; 409 `passkey_exists`, 409 `too_many_passkeys` (20), 422 `credential` |
| PATCH | `/auth/passkeys/{id}` | — (session only) | `{name}` (1–64 characters) | the passkey |
| DELETE | `/auth/passkeys/{id}` | — (confirmed session) | — | `{ok, mfa_enabled}`; with the last second factor MFA is off and the recovery codes are gone |
| POST | `/auth/passkeys/login/options` | public (auth rate limit) | — | `{publicKey}` for `navigator.credentials.get()`; 409 `passkeys_unavailable` |
| POST | `/auth/passkeys/login` | public (auth rate limit) | `{credential}` | Like a complete `/auth/login`. 401 `passkey_rejected`, 403 `account_disabled`, 403 `sso_required`, 403 `sso_access_lost` (see `/auth/login`) |
| POST | `/auth/mfa/passkey/options` | pending session cookie (auth rate limit) | — | `{publicKey}`; 409 `no_passkey`, 401 `unauthenticated` |
| POST | `/auth/confirm/passkey/options` | — (session only) | — | `{publicKey}`; 409 `no_passkey` |
| GET | `/auth/sessions` | — (session only) | — | own MFA-complete sessions `{items:[{id, ip, user_agent, created_at, last_seen_at, expires_at, current}], total, limit, offset}` |
| DELETE | `/auth/sessions/{id}` | — (session only) | — | 204; 404 if not the caller's active session |
| GET | `/auth/tokens` | — (session only) | — | own tokens `{items:[{id, name, token_prefix, scopes, created_at, expires_at, last_used_at, revoked_at}], ...}` |
| POST | `/auth/tokens` | — (confirmed session) | `{name, scopes?: [perm], expires_at?, never_expires?}` | 201 `{token, record}` — `token` is shown only here. Without `expires_at` the token ends after 90 days; `never_expires: true` creates one without an end. 422 for unknown scopes, scopes the role lacks, a past `expires_at`, or both expiry fields |
| DELETE | `/auth/tokens/{id}` | — (session, or the token itself) | — | 204 |
| POST | `/auth/ws-ticket` | — | — | `{ticket, expires_in_secs:30}` (single use) |

`user` object: `{id, username, email, display_name, role, mfa_enabled, disabled, must_change_password, last_login_at, created_at}`.
TOTP replay protection is per server process (in memory).

#### Passkeys (`api/passkeys.rs`, `auth/webauthn/`)

A passkey (WebAuthn credential) is a second factor after the password, a login
by itself, and a confirmation. It counts as MFA everywhere: `mfa_enabled` is true
while the account has an authenticator app or a passkey.

Passkeys are bound to the host name in the setting
`notifications.public_base_url`, which must be the address people open ILIOS
under: `https://` and a name, not an IP address (`http://localhost` works for
trying it out). Otherwise the routes answer 409 `passkeys_unavailable` with a
sentence that says what is wrong, and `GET /auth/passkeys` has the same sentence
in `unavailable` (null when all is well). A passkey made under an earlier address
has `usable: false`.

All binary values are base64url without padding, the JSON form of WebAuthn
Level 3, so a browser needs no conversion code:

```js
// add one (confirmed session)
const {publicKey} = await post('/auth/passkeys/register/options')
const c = await navigator.credentials.create(
  {publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey)})
const {passkey, recovery_codes} = await post('/auth/passkeys', {name, credential: c.toJSON()})

// use one: login, second factor or confirmation
const {publicKey} = await post('/auth/passkeys/login/options')
const c = await navigator.credentials.get(
  {publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey)})
await post('/auth/passkeys/login', {credential: c.toJSON()})
```

| Use | Options from | Answer goes to |
|---|---|---|
| Login without a password | `POST /auth/passkeys/login/options` | `POST /auth/passkeys/login` `{credential}` |
| Second factor after `mfa_required` | `POST /auth/mfa/passkey/options` | `POST /auth/mfa/verify` `{passkey}` |
| Confirmation (`reauth_required`) | `POST /auth/confirm/passkey/options` | `POST /auth/confirm` `{passkey}` |
| Adding | `POST /auth/passkeys/register/options` | `POST /auth/passkeys` `{name, credential}` |

Options for adding one:

```json
{"publicKey": {
  "rp": {"id": "ilios.example.org", "name": "ILIOS"},
  "user": {"id": "AZ...", "name": "alice", "displayName": "Alice"},
  "challenge": "...", "timeout": 300000, "attestation": "none",
  "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}],
  "excludeCredentials": [{"type": "public-key", "id": "...", "transports": ["internal"]}],
  "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"}}}
```

Options for using one:

```json
{"publicKey": {"challenge": "...", "rpId": "ilios.example.org", "timeout": 300000,
  "allowCredentials": [], "userVerification": "required"}}
```

`allowCredentials` is empty for the login (the browser offers what it has) and
lists the user's passkeys otherwise; `userVerification` is then `preferred`. The
members of `credential` that are read: `rawId`, `type`,
`response.clientDataJSON`, and `response.attestationObject`,
`response.transports` or `response.authenticatorData`, `response.signature`,
`response.userHandle`. Others are ignored.

* An answer is valid once, for 5 minutes, for the purpose and session its options
  were made for, and not after a restart of the server.
* The first second factor of an account returns 10 `recovery_codes`; they are
  shown only then. Later passkeys, and an authenticator app added later, return an
  empty list.
* The login without a password needs a PIN, fingerprint or face check. It is not
  affected by a lockout after wrong passwords, and failures do not count towards
  one.
* For a confirmation a passkey with such a check is enough. Without one (a simple
  security key) the answer is 422 with `details.fields.password`: ask for the
  password, get new options and send `{password, passkey}`.
* 401 `passkey_rejected` carries the reason in `message`. A passkey whose counter
  did not grow may have been copied: it is refused and an incident is opened.
* Errors of the browser itself (`NotAllowedError`: cancelled or timed out,
  `InvalidStateError`: already registered here, `SecurityError`: the page was
  opened under another address) never reach the server.

#### Login provider (`api/sso.rs`, `auth/oidc/`)

Login through one OpenID Connect provider (authorization code flow with PKCE).
Off until an administrator configures it.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/auth/oidc/provider` | `users:manage` | — | `{configured:false, ...}` or the object below, always with `redirect_uri` (to enter at the provider; null with a sentence in `redirect_uri_problem`) and `linked_users` |
| PUT | `/auth/oidc/provider` | `users:manage`, confirmed session | the object below | The stored provider. With `enabled: true` the provider is contacted first; 422 `issuer` says in words what does not fit |
| DELETE | `/auth/oidc/provider` | `users:manage`, confirmed session | — | 204. Links of users stay stored |
| POST | `/auth/oidc/provider/test` | `users:manage`, session | `{issuer, ca_pem?}` | `{ok:true, keys}` or `{ok:false, problem}` |
| POST | `/auth/oidc/login/start` | public | `{return_to?}` | `{redirect_url}`; 409 `sso_off`, 503 `sso_unavailable` |
| POST | `/auth/oidc/link/start` | confirmed session | `{return_to?}` | same |
| POST | `/auth/oidc/confirm/start` | session | `{return_to?}` | same; 409 `sso_not_linked` |
| DELETE | `/auth/oidc/link` | confirmed session | — | 204; 409 `managed_by_provider` (the provider made the account, withdrew its access, or `password_for_linked` is off and the caller is no administrator), 409 `password_required` (the account has no password: set one first) |
| GET | `/auth/oidc/callback` | the provider sends the browser here | `code`, `state`, `iss`, `error` | always 303 into the web interface |

```json
{"enabled": true, "name": "Company login", "issuer": "https://id.example.org/realms/staff",
 "client_id": "ilios", "client_secret": "...", "ca_pem": null,
 "scopes": "openid profile email", "groups_claim": "groups",
 "role_mapping": [{"group": "soc", "role": "analyst"}, {"group": "it-admins", "role": "admin"}],
 "auto_create": "off", "trusted_mfa": [], "password_for_linked": true}
```

`PUT` replaces everything. Left out, `client_secret` keeps the stored one (422
when the issuer changed) and `""` removes it; answers contain
`has_client_secret` instead. Defaults of the other optional fields are those of
the example, with an empty `role_mapping`. `auto_create` is `off`, `mapped` (members of a group in
`role_mapping`) or `all` (without a matching group: viewer).

**In the browser.** `POST …/start` with `{}` or `{"return_to": "/users"}` (a path
of the web interface; default `/` for a login, `/profile` otherwise), then
`location.assign(redirect_url)`. The answer also sets a cookie for this trip (10
minutes), so the same browser must come back. The provider sends it to the
callback, which redirects to

| Address | Meaning |
|---|---|
| `<return_to>?sso=ok` | logged in: load `/auth/me` (it has the CSRF token) |
| `/login?sso=second_factor` | the account has MFA in ILIOS: ask for it (`pending_second_factors` of `/auth/methods`), then `/auth/mfa/verify` |
| `<return_to>?sso=linked` | the account is linked |
| `<return_to>?sso=confirmed` | the session is confirmed: repeat the action |
| `<return_to>?sso=second_factor` | the provider replaced the password; send `POST /auth/confirm` with only `{code}` or `{passkey}` within 10 minutes |
| `/login?sso_error=<code>`, `<return_to>?sso_error=<code>` | failed, see below |

(`&` instead of `?` when `return_to` has a query.)

| `sso_error` | Text for the user |
|---|---|
| `sso_denied` | You cancelled, or the provider refused the login. |
| `sso_expired` | The login took too long or was started in another browser. Try again. |
| `sso_failed` | The answer of the provider could not be accepted. Try again; the reason is in the audit log. |
| `sso_unavailable` | The login provider does not answer. Try again later or use your password. |
| `sso_off` | Login through a provider is not set up. |
| `sso_not_allowed` | There is no ILIOS account for you. Ask an administrator, or log in with the password and link the account on the profile page. |
| `account_disabled` | This account is disabled. |
| `sso_already_linked` | Your account or the account at the provider is already linked. |
| `sso_wrong_account` | You logged in at the provider as somebody else. |
| `sso_not_fresh` | The provider did not ask for your password again. Confirm with the ILIOS password or a passkey. |
| `rate_limited` | Too many attempts. Wait a minute. |

A login through the provider counts as a confirmation only if the provider says
(`auth_time`) that the person logged in there within the last 10 minutes.

### Users (`api/users.rs`) — all `users:manage`, except `/users/assignable`

The five routes that change something need a confirmed session (403
`session_required` / `reauth_required`, see Authentication).

| Method | Path | Request | Response / errors |
|---|---|---|---|
| GET | `/users/assignable` | — (perm `incidents:write`, the permission that allows changing an incident's assignee) | **bare array** `[{id, username, display_name}]` of the enabled users whose role may be assigned incidents (roles with `incidents:write`: admin, operator, analyst), ordered by username. No e-mail, role or MFA state. `PATCH /incidents/{id} {assignee_id}` accepts exactly these users |
| GET | `/users?q=&role=` | `q` matches username/email/display name | paginated `user` objects |
| POST | `/users` | `{username, password, role, email?, display_name?, must_change_password?}` | 201 `user`; 409 `username_taken` |
| GET | `/users/{id}` | — | `user` |
| PATCH | `/users/{id}` | `{role?, email?, display_name?, disabled?, must_change_password?, restore_access?}` | `user`; disabling revokes the user's sessions and API tokens; a changed role no longer follows the login provider. `restore_access: true` lets somebody in again whose access the login provider withdrew (`access_lost` in `user`); another role alone does not. 409 `last_admin` (last active admin demoted or disabled); 422 `must_change_password` when it is set to true for an account without a password |
| DELETE | `/users/{id}` | — | 204; 409 `last_admin` |
| POST | `/users/{id}/reset-password` | `{new_password}` | `{ok, sessions_revoked, api_tokens_revoked, passkeys, sso}`; clears lockout; sets `must_change_password`. `passkeys` is the number of passkeys that still open the account: remove them with `reset-mfa` after a theft. `sso` is null, or the link with the login provider `{account, linked_at, removed}`: a link that somebody added is removed; that of an account the provider made stays (`removed: false`) and still opens the account. 409 `own_account` for oneself: use `/auth/password` |
| POST | `/users/{id}/reset-mfa` | — | `{ok, sessions_revoked, sso}`; removes the authenticator app, all passkeys and the recovery codes, and revokes the user's sessions together with their confirmations. API tokens stay. `sso` as above, always with `removed: false`: the link still opens the account; `reset-password` removes it. 409 `own_account` for oneself: use `/auth/mfa/disable` |

### Dashboard (`api/dashboard.rs`) — `dashboard:read`

| Method | Path | Response |
|---|---|---|
| GET | `/dashboard/overview?system_id=&range=\|from=&to=` | `{from, to, systems, agents:{total, online, offline, by_os:{windows:{total,online,offline}, linux:{...}}}, incidents:{open, by_severity, by_status}, events:{total, by_category}, detections:{total}, top_rules:[{rule_id, rule_name, count}], top_hosts:[{agent_id, host, os_family, events, incidents}], recent_incidents:[...10]}`. `detections.total` excludes suppressed detections; revoked agents are not counted |
| GET | `/dashboard/timeseries?metric=events\|incidents\|detections&group_by=none\|category\|severity\|system\|os&range=&from=&to=&bucket=&system_id=` | `{buckets:[ts], series:[{key, values:[n]}], bucket_secs, from, to}`. Defaults `metric=events`, `group_by=none`. Keys: system name for `system`, agent OS or `unknown` for `os` |

### Systems (`api/systems.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/systems?q=&environment=` | `systems:read` | | paginated `{id, name, description, environment, criticality (0..4), owner, tags, created_at, updated_at, agent_count, online_count, device_count, open_incidents}` |
| POST | `/systems` | `systems:write` | `{name, description?, environment?, criticality?, owner?, tags?}` | 201 system; 409 `name_taken` |
| GET | `/systems/{id}` | `systems:read` | | system |
| PATCH | `/systems/{id}` | `systems:write` | same fields, all optional | system; 409 `name_taken` |
| DELETE | `/systems/{id}` | `systems:write` | | 204; 409 `system_in_use` (`details.agents`, `details.incidents`); devices count as agents here |

### Agents (`api/agents.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/agents?system_id=&os=&status=&online=&q=` | `agents:read` | `q` matches name, hostname, IPs | paginated agent summaries (`online` is filtered after the query, so `total` counts filtered items) |
| GET | `/agents/{id}` | `agents:read` | | summary + `host_info`, `modules` (reports), `health`, `certificates:[{serial, fingerprint, not_before, not_after, issued_at, revoked_at, revoke_reason}]` |
| PATCH | `/agents/{id}` | `agents:write` | `{name?, system_id?, often_off?}` | summary; `often_off: true` (a computer that is often switched off) stops notifications about it going offline or coming back; moving to another system bumps the agent's `config_version` |
| POST | `/agents/{id}/disable` | `agents:write` | | summary; 409 `agent_revoked` |
| POST | `/agents/{id}/enable` | `agents:write` | | summary; 409 `agent_revoked` |
| POST | `/agents/{id}/revoke` | `agents:write` | | summary; revokes all its certificates (permanent); 409 `agent_revoked` if already revoked |
| DELETE | `/agents/{id}` | `agents:write` | | 204; 409 `agent_not_revoked` |
| GET | `/agents/{id}/config` | `agents:read` | | `{config (AgentRuntimeConfig), source_scope:{module_id:"global"\|"system"\|"agent"\|"profile"}, profile:{id, version, scope_type}, policy_scopes[], applied_version}`; `source_scope` holds the configured modules, `profile` means that only the collection profile sets it; `profile` is `{id:"custom"}` when none covers the agent |
| GET | `/agents/{id}/software?q=` | `agents:read` | | paginated `{name, version, vendor, source, arch, first_seen, last_seen}` |
| GET | `/agents/{id}/metrics?names=a,b&range=&from=&to=&bucket=` | `agents:read` | at most 50 names | `{from, to, bucket_secs, series:[{name, labels, points:[[ts, avg]]}], truncated}` (at most 200 series) |

Agent summary: `{id, system_id, system_name, name, hostname, os_family, os_name, os_version, kernel, arch, machine_id, ip_addresses, agent_version, status (active|disabled|revoked), online, privilege_level, privilege_separated, config_version, applied_config_version, remote_addr, enrolled_at, last_seen_at, last_hello_at, last_event_at, created_at, updated_at, often_off, update_package, updates_itself}`. `privilege_level` is the highest level of the agent's processes: with `privilege_separated` it is that of the helper, while the main service runs without administrator rights. `updates_itself` is false when the configuration on the computer does not let the agent install updates, null when the agent does not report it (0.1.x).
`online` = status `active` and last contact within setting
`agents.offline_after_secs` (0 = 3 × the agent's heartbeat interval).

### Devices without an agent (`api/devices.rs`)

Routers, firewalls, NAS and the like that send syslog messages. Messages are
accepted only from registered devices, by sender address. The listeners are
configured in `server.toml` (`[syslog]`, off by default).

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/devices` | `agents:read` | | `{items: [device], listeners}`; `listeners` has a key `udp`, `tcp`, `tls` for each one that is configured: `{configured (address), listening, error}`. `{}` = syslog intake is off |
| GET | `/devices/unknown` | `agents:write` | | `{items: [{address, transport, messages, first_seen, last_seen, hostname, app, sample}], dropped}`: up to 200 senders that are not registered, kept in memory since the start; `hostname`, `app` and `sample` come from the sender and can be empty |
| POST | `/devices` | `agents:write`, session | `{name, address, system_id, description?, silence_minutes? (5..10080, default null), max_per_minute? (1..60000, default 6000)}` | 201 device; 409 `address_in_use`, 409 `too_many_devices` (1000) |
| GET | `/devices/{id}` | `agents:read` | | device |
| PATCH | `/devices/{id}` | `agents:write`, session | the fields of POST, all optional; `silence_minutes: null` = do not report | device; 409 `address_in_use` |
| DELETE | `/devices/{id}` | `agents:write` | | 204; its events and incidents stay |

Device: `{id, name, address, description, system_id, system_name, enabled,
silence_minutes, max_per_minute, last_message_at, silent, received, dropped,
last_dropped_at, created_at, updated_at}`. `address` is one address or a network
of at most /16 (IPv4) or /48 (IPv6); the narrowest entry wins. `silent` is null
when silence is not watched or nothing has arrived yet. `received`, `dropped`
(over the limit) and `last_dropped_at` count since the start of the server.

A device `id` is used like an agent id in events, detections, incidents and
suppressions (`agent_id`). Events, incidents and detections carry
`agent_kind`: `agent` or `device`. `/agents`, the dashboard counters and agent
updates know nothing of devices, and remediation actions that an agent would
carry out answer 422 for them. To register an unknown sender, take `address`
from `/devices/unknown`:

```json
{"name": "Router", "address": "192.168.1.1", "system_id": "018f...", "silence_minutes": 60}
```

### Enrollment tokens (`api/enrollment.rs`) — `agents:enroll`

| Method | Path | Request | Response / errors |
|---|---|---|---|
| GET | `/enrollment-tokens?system_id=` | | paginated `{id, name, token_prefix, system_id, system_name, max_uses, uses, expires_at, created_by, created_at, revoked_at, status: active\|used\|expired\|revoked}` (never the secret) |
| POST | `/enrollment-tokens` | `{system_id, name?, max_uses? (1..10000, default 1), expires_in_hours? (1..8760, default setting enrollment.default_expiry_hours = 24)}` | 201 `{record, bundle, install:{windows, linux}}`. `bundle` (`ILIOS1.…`) is shown only here (never in the audit log or server log); `install.*` are newline-separated commands embedding it for an agent installed from the packages: the bundle is piped into `enroll --bundle-stdin` so it does not appear in process listings. Windows (elevated PowerShell): `'…' \| & "$env:ProgramFiles\ILIOS\ilios-agent.exe" enroll --bundle-stdin`, then the ACL of the state folder itself, `icacls "$env:ProgramData\ILIOS\agent\state" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "NT SERVICE\ilios-agent:(OI)(CI)M"` (SYSTEM and Administrators full, the service account modify, no inheritance; [INSTALL.md §9.2](../install/INSTALL.md)), then `icacls "$env:ProgramData\ILIOS\agent\state\*" /reset /T /C /Q`, then `& "$env:ProgramFiles\ILIOS\ilios-agent.exe" service start`; Linux: `printf '%s\n' '…' \| sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin`, then `sudo systemctl enable --now ilios-agent-helper ilios-agent` |
| DELETE | `/enrollment-tokens/{id}` | | 204 |

### Agent updates (`api/agent_updates.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/agent-updates` | `agents:read` | | paginated `{id, version, os, arch, package, file_name, size_bytes, sha256, signature, release_notes, enabled, published_by, published_at, rollout}`; `rollout` is null (offered to everybody) or a rollout as below, without `agents` |
| POST | `/agent-updates` | `updates:manage`; confirmed session or a token with this scope | multipart: `version`, `os` (`windows` \| `linux`), `arch`, `package` (`msi` \| `deb` \| `rpm` \| `binary`), `release_notes?`, `rollout?`, `file` | 201 record + `version_confirmed_by` (`file` \| `file_name` \| null) and, when it is null, `warning` (text); the server computes SHA-256 and signs it (Ed25519). 422 when the file contradicts `version`, `os`, `arch` or `package`. 409 `already_exists` (same version/os/arch/package), 413 `payload_too_large`, 400 `bad_request` (multipart) |
| DELETE | `/agent-updates/{id}` | `updates:manage` | | 204 (with its rollout) |
| GET | `/agent-updates/{id}/rollout` | `agents:read` | | rollout + `agents`; 404 when the build has none |
| POST | `/agent-updates/{id}/rollout` | `updates:manage` | plan (below); `{}` = the defaults | 201 rollout + `agents`; 409 `rollout_active` while one is `running` or `paused`. A finished, stopped or aborted one is replaced |
| POST | `/agent-updates/{id}/rollout/pause` | `updates:manage` | | rollout; 409 `rollout_state` unless `running` |
| POST | `/agent-updates/{id}/rollout/continue` | `updates:manage` | | rollout; 409 `rollout_state` unless `paused` or `stopped`. Failed and silent computers are offered the build again and count anew |
| POST | `/agent-updates/{id}/rollout/abort` | `updates:manage` | | rollout; 409 `rollout_state` unless `running`, `paused` or `stopped` |

The file is read, never run, to check its labels: the version of Windows
programs and RPM packages, and the system and architecture also of Linux
programs. For DEB, MSI and Linux programs the version in the file name is
compared; if there is none, `warning` says that the version could not be
checked.

An uploaded update is enabled at once and offered to every agent of that
OS/architecture whose version is older (heartbeat `update_available`), unless it
has a rollout. Agents verify the Ed25519 signature over the
artifact's SHA-256 together with version, OS, architecture and package type (context `ILIOS-UPDATE-V2`) with the server's update-signing
public key received at enrollment; the private key is stored in the database
sealed with the server master key. Whether an agent installs it is decided by
the agent's own configuration (`binary` packages by default, OS packages only
with `allow_package_updates`).

**Staged rollout.** The upload field `rollout` is `all_at_once`, `staged` (the
default plan) or a plan as JSON; without it the setting `agents.update_rollout`
decides (default `all_at_once`). The plan, every field optional:

| Field | Default | Meaning |
|---|---|---|
| `test_agents` | `[]` | first stage: these agents (≤ 500) … |
| `test_system_id` | null | … and those of this system. At least one of them must be able to install the build |
| `percents` | `[10, 50]` | following stages, share of all computers that can install the build: up to 5 growing numbers 1..100; 100 is added at the end |
| `soak_minutes` | 60 | 5..20160; how long an updated computer has to work before it counts as healthy |
| `max_failed_percent` | 10 | 0..50; the rollout stops when more of the computers it reached failed or went silent |

Violations give 422 with the field in `details.fields` (`rollout` when it is
not valid JSON). The next stage begins when every computer of the current one is
healthy. Not waited for, as long as another one of the stage is healthy:
computers that are switched off (one that began to update, from 45 minutes on)
and those that do not take the build within 24 hours. When none of the stage is
healthy, switched off computers are waited for 24 hours; after that the next
stage begins if the build works on a computer of an earlier one and somebody of
the next stage is online. If it works nowhere yet, the rollout goes on waiting
and sends the `system_health` notification once. The same goes for a stage whose
computers failed and were offered the build again by `continue`: they hold it
until one computer of that stage is healthy, whatever worked in earlier stages.

`GET /agent-updates/{id}/rollout`:

```json
{
  "state": "stopped",
  "reason": "1 of 3 computers failed. db-2: update 9.0.0 was undone",
  "stage": 1,
  "stages": [{"test_group": true, "percent": null}, {"test_group": false, "percent": 50}, {"test_group": false, "percent": 100}],
  "stage_started_at": "2026-05-04T10:00:00Z",
  "counts": {"waiting": 1, "installing": 0, "updated": 0, "healthy": 1, "failed": 1, "silent": 0, "manual": 0, "total": 3},
  "waiting_for": [],
  "test_agents": ["0197…"], "test_system_id": null, "soak_minutes": 60, "max_failed_percent": 10,
  "created_by": "0197…", "created_at": "2026-05-04T08:00:00Z", "updated_at": "2026-05-04T10:20:00Z",
  "agents": [{"agent_id": "0197…", "name": "db-2", "agent_version": "0.1.0", "stage": 1, "state": "failed",
              "detail": "update 9.0.0 was undone", "offered_at": "…", "started_at": "…", "updated_at": null}]
}
```

`state`: `running`, `paused`, `stopped` (by failures, see `reason`), `aborted`,
`done`. `stage` counts from 0 into `stages`; null before the first one. Only a
`running` rollout offers the build, and only to its members; a `done` one offers
it to everybody. `agents` lists at most 1000 members, problems first. Member
`state`: `waiting` (offered), `installing` (downloaded), `updated` (runs the
version, not long enough yet), `healthy`, `failed` (undone, refused, installer
error, old version 24 hours after the download, or more failed modules than before), `silent` (not heard of for 45
minutes since the download or update; time in which the server was not running
does not count; a computer marked as often switched off stays `installing` or
`updated`, with a `detail` that says so, and is `silent` after three days, or at
once when a second computer of the stage vanished in the update), `manual` (the configuration on the
computer does not let the agent install the build; it counts neither as failed
nor for the percentage of failures and holds nothing up). For `waiting` and
`installing`, `detail` is what the agent says about the update, for example why
the last attempt did not succeed; it counts as failed after five attempts to
download it or three to start it. `waiting_for` lists up to 50 computers of the
current stage that have neither finished nor failed, as `{agent_id, name,
online}`; empty unless the rollout is `running`. A stop sends the `system_health`
notification. Later versions are not affected by a stopped or aborted rollout.

### Agent module configuration and policies (`api/module_config.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/module-catalog?os=` | `modules:read` | | `{items:[{manifest, agents_reporting, capability_summary:{os:{capability:{status:n}}}, health_summary:{os:{agents, off, working, limited, needs_attention, not_available}}}], total, limit, offset}` — built from the latest report of every non-revoked agent (with `os`, of that OS only). `health_summary` counts agents, not capabilities: every agent that reports the module is in exactly one class (see below) |
| GET | `/module-configs?scope_type=&scope_id=&module_id=` | `modules:read` | | secret-looking settings are `"********"` without `modules:write`; paginated `{id, scope_type, scope_id, module_id, enabled, settings, updated_by, updated_at}` |
| PUT | `/module-configs` | `modules:write` | `{scope_type: global\|system\|agent, scope_id (null for global), module_id, enabled, settings?}` | upserted row + `validated`, `agents_affected`. Settings are merged over the module's `default_settings` and checked against its `config_schema` (422 `details.fields.settings`; when agents report different schemas, one that accepts them is enough); a module unknown to the server is stored with `validated:false` |
| DELETE | `/module-configs/{id}` | `modules:write` | | 204 |
| GET | `/agent-policies?scope_type=&scope_id=` | `modules:read` | | paginated `{id, scope_type, scope_id, policy, updated_by, updated_at}` |
| PUT | `/agent-policies` | `modules:write` | `{scope_type, scope_id, policy}`; `policy` keys: `heartbeat_interval_secs` (5..3600), `batch_max_events` (1..10000, not above the setting `ingest.max_batch_events`; agents get the smaller of both), `batch_max_delay_ms` (100..600000), `buffer_max_mb` (16..65536), `privacy` | upserted row + `agents_affected` |
| DELETE | `/agent-policies/{id}` | `modules:write` | | 204 |

Every change bumps `config_version` of the affected agents; they fetch the new
configuration on their next heartbeat (see AGENT_PROTOCOL.md).

**Collection profiles** (`api/collection_profiles.rs`): built-in presets below
all individual settings.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/collection-profiles` | `modules:read` | | `{items:[{id, name, description, version, policy:{key: value}, modules:{module_id:{enabled, settings}}}]}`; ids `workstation`, `server`, `minimal` |
| GET | `/collection-profiles/assignments` | `modules:read` | | `{items:[{scope_type, scope_id, scope_name, profile, version, newer_version, applied_by, applied_at}]}`; `newer_version` is null or the version of the profile that this server has now |
| POST | `/collection-profiles/diff` | `modules:read` | `{scope_type: global\|system\|agent, scope_id? (none for global), profile}`; `profile` is an id or `custom` (none) | what `PUT` would change; changes nothing. Values that look secret are masked without `modules:write` |
| PUT | `/collection-profiles/assignments` | `modules:write` | same as diff | applies it, answers with the same diff |

422 on `scope_type`, `scope_id` or `profile`. Answer of diff and `PUT`:

```json
{
  "scope_type": "system", "scope_id": "0197…", "profile": "minimal", "version": 1,
  "agents_affected": 4, "agents_changed": 3, "agents_with_own_profile": 1,
  "changes": [{"module_id": "linux.process", "field": "enabled", "from": true, "to": false, "os": ["linux"], "agents": 3},
              {"module_id": null, "field": "buffer_max_mb", "from": 1024, "to": 512, "os": ["linux"], "agents": 3}],
  "kept": [{"module_id": "agent.metrics", "field": "interval_secs", "value": 30, "profile_value": 300, "agents": 3}]
}
```

`changes` counts active agents and only modules they have reported; `field` is
`enabled`, a setting of the module or, with `module_id` null, a policy key.
`kept` lists values of the profile that an individual setting overrides.
`agents_with_own_profile`: agents below the scope with a more specific profile,
which do not change.

**`health_summary` classes** (`agents/module_health.rs`; the web UI applies the
same rule to single reports). Checked in this order for each agent's report of
the module:

| Class | The report |
|---|---|
| `off` | the module is switched off on the agent |
| `needs_attention` | the module's health is `failed`, or `degraded` for a reason other than partial coverage; or a capability is `unavailable` for a reason an administrator can fix: `requires_privilege` is set, or the detail names a denial, or a disabled, missing or stopped prerequisite |
| `not_available` | no capability is `supported` or `limited`, and nothing above applies (the platform lacks the feature) |
| `limited` | it works, and a capability is `limited`, or `unavailable` by design (the platform lacks it, switched off in the settings, nothing configured, optional component absent), or the module is `degraded` only by partial coverage (some paths unreadable) |
| `working` | none of the above |

One denied directory of several watched ones (`file.watch:*` while
`file.changes` still works) is `limited`, not `needs_attention`.
`not_implemented` capabilities are documented gaps and count for nothing. The
counts carry no reasons; those are in the agent's own report
(`GET /agents/{id}` → `modules`).

### Events (`api/events.rs`) — `events:read`

Shared filters for `/events`, `/events/top`, `/events/histogram`:
`system_id, agent_id, os (windows|linux), category, action, module, outcome`
(comma lists, at most 50 values), `severity_min`, `host`, `user`, `process`
(case-insensitive exact match), `ip` (source or destination), `path`
(substring of the file path), `q` (case-insensitive substring of the message,
the process name, the file path or the process command line), `range|from|to`.

`q` reads projected columns only (`message`, `process_name`, `file_path`,
`process_cmdline`). Days that have ended get indexes for `q`, `host`, `user`
and `process` in the background (setting `events.search_indexes`; the one for
`q` needs the PostgreSQL extension `pg_trgm` and terms of at least three
characters). The current day, and any day without the index, is read row by
row. A user can run three of the searches, charts and dashboard queries at a
time; more wait up to 8 s, then get 429 `rate_limited`. A query that takes
longer than the request timeout less 5 s is ended with `query_timeout`. The
command line column holds the first 8192 characters. Events stored before the column existed (migration 0012) are
matched through the `data` document instead, which is slower, until retention
removes them.

| Method | Path | Extra query | Response |
|---|---|---|---|
| GET | `/events` | `limit` (1..1000, default 100), `cursor` | `{items, next_cursor, from, to}`, newest first. Row: `{id, ts, received_at, agent_id, agent_name, agent_kind, system_id, system_name, os, host, module, category, action, outcome, severity, message, actor_user, process_name, process_pid, file_path, src_ip, dst_ip, dst_port, data}` (`data` = full event) |
| GET | `/events/{id}?ts=` | `ts` optional (speeds up the lookup) | one row; 404 |
| GET | `/events/top` | `field` = `process_name\|dst_ip\|src_ip\|file_path\|actor_user\|action\|module\|host\|category\|outcome\|os`, `limit` 1..100 (default 10) | bare array `[{value, count}]` |
| GET | `/events/histogram` | `bucket`, `group_by` = `category` (default) `\|severity\|os\|module\|outcome\|system\|agent\|none` | `{buckets, series:[{key, values}], bucket_secs, from, to}` |

Event schema: [EVENT_VOCABULARY.md](../architecture/EVENT_VOCABULARY.md).
Metric samples are not event rows; read them with `/agents/{id}/metrics`.

### Incidents and detections (`api/incidents.rs`, `api/ai.rs`)

`{id}` accepts the UUID, `INC-000042` or `42` on every `/incidents/{id}...`
route, including `/incidents/{id}/analyses` and `/incidents/{id}/analyze`
(unknown → 404 `not_found`, malformed → 422). Statuses: `open, investigating,
contained, resolved, closed, false_positive` (`live` = the first three).

**Merged incidents are final.** After `POST /incidents/{id}/merge` the source
is `closed` with resolution `Merged into INC-…` and stays so: changing its
`status` or `resolution`, merging it again and merging another incident into it
are refused with 409. Comments, decisions and other fields (severity, tags,
assignee, …) stay allowed. Codes: `already_merged` (second merge of the same
source) and `incident_merged` (status/resolution change, or merge into a merged
target); both carry `details: {into_id, into_ref}` naming the incident it was
merged into, and the message names it too.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/incidents` | `incidents:read` | `status` (comma list, `live`), `severity_min`, `system_id`, `agent_id`, `assignee_id`, `unassigned` (`true`: only incidents without an assignee; `false`: only assigned ones; 422 for `unassigned=true` together with `assignee_id`), `category` (comma list), `source`, `rule_id`, `q` (title/description/host/rule/number), `range\|from\|to` (activity overlap), `sort` = `number\|severity\|title\|status\|confidence\|event_count\|last_event_at\|created_at` (default `last_event_at`), `order` = `asc\|desc` (default `desc`) | paginated summaries `{id, number, ref, title, status, severity, confidence, category, system_id, system_name, agent_id, agent_name, agent_kind, host, os_family, source, rule_id, event_count, detection_count, first_event_at, last_event_at, created_at, updated_at, assignee_id, assignee_name, ai_status, mitre, tags, resolved_at, closed_at}` |
| POST | `/incidents` | `incidents:write` | `{title, severity, system_id, description?, agent_id?, category?, event_ids? (≤1000), tags?}` | 201 detail; 422 for unknown system/agent/events or an agent of another system |
| GET | `/incidents/stats?range=&from=&to=&system_id=` | `incidents:read` | | `{from, to, total, open_now, by_status, by_severity, by_category, by_system:[{system_id, system_name, count}], mtta_secs:{avg, median, samples}, mttr_secs:{...}}` |
| GET | `/incidents/{id}` | `incidents:read` | | summary + `description, group_key, potential_impact, recommended_response, ai_summary, resolution, rule{...}\|null, latest_analysis\|null, counters{events_linked, detections, comments, analyses, remediations, remediations_open}` |
| PATCH | `/incidents/{id}` | `incidents:write` | `{status?, severity?, assignee_id? (null clears), title?, description?, tags?, resolution?, category?}` | detail; each change is a timeline entry. 409 `live_incident_exists` (`details.incident_id`) when reopening while another live incident has the same group key; 409 `incident_merged` (`details.into_id`, `details.into_ref`) for a status or resolution change of a merged incident; 422 `assignee_id` when the user is unknown, disabled or has a role that cannot be assigned incidents (see `/users/assignable`) |
| GET | `/incidents/{id}/events` | `incidents:read` | | paginated linked-event snapshots, oldest first |
| GET | `/incidents/{id}/detections` | `incidents:read` | | paginated detections |
| GET | `/incidents/{id}/timeline?kind=a,b&limit=&offset=` | `incidents:read` | | `{items:[{id, ts, kind, actor_type, actor_id, actor_name, summary, data}], total, limit, offset}`, oldest first, default limit 1000, max 5000. Comments in `data.text`, decisions in `data.decision` / `data.note` |
| POST | `/incidents/{id}/comments` | `incidents:write` | `{text}` | 201 timeline entry |
| POST | `/incidents/{id}/decisions` | `incidents:write` | `{decision: true_positive\|false_positive\|benign\|accepted_risk\|escalate, note?}` | 201 timeline entry |
| POST | `/incidents/{id}/merge` | `incidents:write` | `{into_id}` (UUID or ref) | detail of the target; the source is closed. 409 `already_merged` (source already merged), 409 `incident_merged` (target was merged), both with `details.into_id`/`into_ref`; 422 merging into itself or unknown target |
| GET | `/incidents/{id}/remediations` | `remediation:read` | | paginated remediation rows |
| POST | `/incidents/{id}/remediations` | `remediation:propose` | `{action_type, agent_id?, params?, rationale?}` | 201 remediation row (`status` `proposed` or `blocked_by_policy`); 422 for unknown action, bad params, missing agent |
| GET | `/incidents/{id}/analyses` | `incidents:read` | | **bare array** of analyses (newest 200) |
| POST | `/incidents/{id}/analyze` | `ai:analyze` | optional `{task?, model_id?}`; `task` = `investigation\|classification\|verification\|explanation\|recommendation` | 202 `{analysis_id, task, status:"queued"}`. 409 `ai_disabled`, 409 `no_route`, 503 `queue_full`, 503 `ai_unavailable`, 400 `bad_request` (invalid JSON) |
| GET | `/detections` | `incidents:read` | `rule_id, system_id, agent_id, incident_id, suppressed, source, severity_min, range\|from\|to` | paginated `{id, ts, rule_id, rule_name, source, severity, confidence, system_id, system_name, agent_id, agent_name, agent_kind, host, group_key, title, summary, event_ids, context, incident_id, incident_ref, suppressed, suppression_id}` |

### Detection rules (`api/rules.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/rules?enabled=&source=&os=&category=&severity_min=&q=` | `rules:read` | | paginated `{id, name, description, severity, category, enabled, source, os, mitre, tags, kind, version, hit_count, last_hit_at, overridden, created_by, created_at, updated_at, load_errors}` |
| POST | `/rules` | `rules:write` | `{yaml}` (≤ 1 MiB) | 201 rule; 422 with `details.errors` (syntax, semantics, failing embedded `tests:`); 409 `already_exists` |
| GET | `/rules/{id}` | `rules:read` | | rule + `yaml`, `definition`, `builtin_yaml` (built-in rules) |
| PUT | `/rules/{id}` | `rules:write` | `{yaml}`; the YAML id must equal `{id}` | rule; editing a built-in rule marks it `overridden`; the stored `enabled` flag is kept |
| DELETE | `/rules/{id}` | `rules:write` | | 204; 409 `builtin_rule` |
| POST | `/rules/{id}/enable` · `/rules/{id}/disable` | `rules:write` | | rule |
| POST | `/rules/{id}/reset` | `rules:write` | | rule restored from the built-in pack; 409 `not_builtin` |
| POST | `/rules/validate` | `rules:read` | `{yaml}` | `{valid, rule\|null, errors:[{line, column, message}]}` (always 200). Stores nothing and writes no audit record |
| POST | `/rules/test` | `rules:read` | `{yaml \| rule_id, range\|from\|to, system_id?, agent_id?, limit?}` | dry run over stored events, writes nothing: `{events_scanned, events_unreadable, truncated, limit, from, to, duration_ms, detection_count, detections[≤1000]}`. Window ≤ setting `rules.test_max_range_days`, events ≤ `rules.test_max_events`; 408 `timeout` after 60 s. One dry run per user and two on the server at a time, else 429 `dry_run_busy` with `Retry-After` |
| GET | `/pipeline/stats` | `rules:read` | | pipeline counters (queue, events deferred to the database, events given up, lag, engine timings); 503 `unavailable` when the pipeline is not running |

#### Sigma import (`api/sigma.rs`)

Converts [Sigma](https://sigmahq.io) rules and stores them as custom rules that
are switched off. A rule is converted only when all of it can be translated.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| POST | `/rules/sigma/preview` | `rules:read` | `{files: [{name?, content}]}` | `{items, counts}`; stores nothing |
| POST | `/rules/sigma/import` | `rules:write` | the same, and `rule_ids?` (import only these; all when absent) | `{items, counts}`; audited as `rule.import` |

`content` is the text of a YAML file with one or more documents (`---`). At most
500 files and 1000 rules at once (422), and `http.max_body_bytes` for the whole
request (413); send more in several requests. 422 also when the rules together
are too complex to convert, for example with several hundred regular expressions
or selections used over and over. One request is converted at a time on the
server; another one gets 429 `rate_limited` with `Retry-After` at once. Broken
files do not fail the call; they are items with the status `refused`.

A rule is refused when it would need more than 5000 tests or become too large, has
more than 50 conditions or 500 search identifiers, a name longer than 200
characters or a value longer than 2000 characters with `windash`. Of one rule at
most 100 problems are listed.

Item: `{file, line, title, sigma_id, status, rule_id, severity, problems:
[{line, column, message}], notes: [text], yaml}`. `line` is where the document
starts, lines in `problems` count from the start of the file. `yaml` (the
converted rule, preview only), `rule_id` and `severity` are null for refused
rules. `notes` tell what a rule needs, for example Sysmon. `rule_id` is
`sigma-<id of the Sigma rule>`. `counts` has the number of items per status:

| Status | Preview | Import |
|---|---|---|
| `ready` | can be imported | |
| `imported` | | stored, disabled |
| `refused` | cannot be translated, see `problems` | the same |
| `exists` | a rule with this id is stored already | left as it is |
| `duplicate` | the same id occurs earlier in the request | not imported again |
| `skipped` | | not in `rule_ids` |

```json
{"items": [{"file": "a.yml", "line": 1, "title": "Too many failures", "sigma_id": null, "status": "refused",
  "rule_id": null, "severity": null, "yaml": null, "notes": [],
  "problems": [{"line": 9, "column": 16, "message": "condition: counting and other aggregations over several events ('|') cannot be translated"}]}],
 "counts": {"refused": 1}}
```

Note: with the default `http.request_timeout_secs = 30`, a dry run longer than
30 s is cut by the generic 408 before the 60 s handler timeout (inferred from
the layering, not tested).

### Suppressions and threat indicators (`api/suppressions.rs`, `api/threat_intel.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/suppressions?enabled=&rule_id=&system_id=&agent_id=&q=` | `rules:read` | | paginated `{id, name, reason, enabled, rule_id, system_id, agent_id, conditions, expires_at, expired, hit_count, last_hit_at, created_by, created_at}` |
| POST | `/suppressions` | `rules:write` | `{name, reason?, enabled?, rule_id?, system_id?, agent_id?, conditions? ({field: value}, ≤ 50), expires_at?}` — at least one scope or condition | 201 |
| GET | `/suppressions/{id}` | `rules:read` | | suppression |
| PATCH | `/suppressions/{id}` | `rules:write` | same fields; `null` clears `rule_id`/`system_id`/`agent_id`/`expires_at` | suppression; 422 when nothing would limit it any more |
| DELETE | `/suppressions/{id}` | `rules:write` | | 204 |
| GET | `/threat-indicators?kind=&source=&enabled=&q=` | `rules:read` | | paginated `{id, kind, value, severity, source, description, enabled, expires_at, expired, hit_count, last_hit_at, created_by, created_at, list_id}`; `list_id` is the threat list an entry came from, else null |
| POST | `/threat-indicators` | `rules:write` | `{kind: ip\|cidr\|domain\|url\|sha256\|process_name\|file_path, value, severity?, source? (default "manual"), description?, expires_at?, enabled?}` | 201; 409 `already_exists` (kind+value+source) |
| POST | `/threat-indicators/import` | `rules:write` | `{kind, source, values (one per line; blank and # lines skipped; ≤ 100000), severity? (default high), description?, expires_at?}` | `{kind, source, total, imported, duplicates, invalid, skipped, results:[{line, value, status: imported\|duplicate\|invalid, message?, id?}], results_truncated}` |
| GET / PATCH / DELETE | `/threat-indicators/{id}` | read: `rules:read`; write: `rules:write` | PATCH `{severity?, description?, enabled?, expires_at? (null clears)}` | indicator / 204; DELETE of an entry of a threat list: 409 `managed_by_list` (switch it off with PATCH `{enabled: false}` instead, which later downloads respect) |

#### Threat lists (`api/threat_lists.rs`)

Lists of addresses, domains or file hashes that the server downloads on a
schedule. Their entries are ordinary threat indicators with the source
`list: <name>`, which stays when the list is renamed. Nothing is configured after installation. "Session" means an
interactive login: an API token gets 403 `session_required`, because these
calls choose an address the server contacts.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/threat-lists` | `rules:read` | | `{items: [list]}`, by name |
| GET | `/threat-lists/suggestions` | `rules:read` | | `{items: [{name, url, kind, format, csv_column, interval_hours, needs_secret, license, terms_url, note}]}`: well-known lists to prefill the form; contacts nobody |
| POST | `/threat-lists/preview` | `rules:write`, session | `{url, secret?, kind, format?, csv_column?}` | downloads the list and stores nothing. Always 200: `{ok: true, entries, invalid, excluded, samples: [{kind, value}] (≤ 20), left_out: [{value, reason}]}` or `{ok: false, error}` with a sentence for a person. Two at a time on the server, else 429 `rate_limited`; ends after 15 s |
| POST | `/threat-lists` | `rules:write`, session | `{name, url, kind, secret?, format?, csv_column?, severity? (default high), description?, enabled? (default false), interval_hours? (1..168, default 24), keep_days? (1..365, default 14), max_entries? (1..500000, default 200000)}` | 201 list; 409 `already_exists` (the name is taken), 409 `too_many_lists` (50) |
| GET | `/threat-lists/{id}` | `rules:read` | | list |
| PATCH | `/threat-lists/{id}` | `rules:write`, session | the fields of POST, all optional; `secret: ""` removes the secret | list; 422 `secret` when the address moves to another server and the secret is not entered again |
| DELETE | `/threat-lists/{id}` | `rules:write` | | 204; deletes its entries as well |
| POST | `/threat-lists/{id}/run` | `rules:write` | `{}` or `{accept_shrink: true}` | 202 list; the download follows in the background, poll the list until `last_attempt_at` changes. 409 `list_disabled` |

Fields of a request:

* `kind`: `ip` (addresses and networks), `domain` or `sha256`.
* `format`: `text` (one entry per line; comments with `#` or `;` and further
  words on the line are ignored) or `csv` with `csv_column`, counted from 1.
* `url`: `https://` or `http://`. `{secret}` in it is replaced by `secret`
  (letters, digits, `-._~`, at most 256), which is stored encrypted and never
  returned; the list shows `has_secret`.

List: `{id, name, source, url, has_secret, kind, format, csv_column, severity,
description, enabled, interval_hours, keep_days, max_entries, last_result,
last_error, last_counts, failures, entries, active, valid_until, next_run_at,
last_attempt_at, last_success_at, last_changed_at, created_at, updated_at}`.
`url` is null without `rules:write`. `last_result`:

| Value | Meaning |
|---|---|
| `never` | not downloaded yet |
| `ok` | downloaded and stored; `last_counts` = `{added, removed, invalid, excluded}` |
| `unchanged` | the server of the list reported no change |
| `held` | the answer lost more than half of the entries (or all): the stored entries stay, `last_error` says so. `run` with `accept_shrink: true` takes it over |
| `failed` | `last_error` says why; the stored entries stay, the next attempt comes sooner than the usual interval |

`active` is true while the entries are matched: the list is enabled and its last
successful download is not older than `keep_days`. `excluded` counts entries that
are never imported: private, loopback, link-local and other special addresses,
networks that contain them or are very large, and the server's own names and
addresses.

Example body of `POST /threat-lists`:

```json
{"name": "Block list", "url": "https://lists.example.org/bad.txt", "kind": "ip", "enabled": true}
```

### Maintenance windows (`api/maintenance_windows.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/maintenance-windows?active=` | `rules:read` | `active=true`: in progress now; `false`: the others | paginated windows |
| POST | `/maintenance-windows` | `rules:write` | `{name, reason?, enabled? (true), scope_type: all\|system\|agent, scope_id (null for all), schedule, hold_critical? (false)}` | 201 window |
| GET | `/maintenance-windows/{id}` | `rules:read` | | window |
| PATCH | `/maintenance-windows/{id}` | `rules:write` | same fields, all optional; `schedule` as a whole; `scope_id` with `scope_type` | window |
| DELETE | `/maintenance-windows/{id}` | `rules:write` | | 204; one in progress ends |

`schedule` is `{"type":"once", "starts_at", "ends_at"}` (RFC 3339, at most 31
days) or `{"type":"weekly", "weekdays":["mon".."sun"], "start_time":"22:00",
"end_time":"02:00", "time_zone":"Europe/Warsaw"}`: local times of an IANA time
zone; the weekday is that of the start, and an end not after the start is on the
next day. 422 names the field, for example `details.fields["schedule.ends_at"]`.

```json
{
  "id": "0197…", "name": "Patch night", "reason": "", "enabled": true, "state": "scheduled",
  "scope_type": "system", "scope_id": "0197…", "scope_name": "Web shop",
  "schedule": {"type": "weekly", "weekdays": ["sun"], "start_time": "22:00", "end_time": "02:00", "time_zone": "Europe/Warsaw"},
  "hold_critical": false,
  "next": {"starts_at": "2026-05-10T20:00:00Z", "ends_at": "2026-05-11T00:00:00Z"},
  "last": {"starts_at": "2026-05-03T20:00:00Z", "ends_at": "2026-05-04T00:00:00Z", "finished": true, "held_incidents": 2, "silent_agents": 1},
  "created_by": "0197…", "created_at": "…", "updated_at": "…"
}
```

`state`: `active`, `scheduled`, `over` or `disabled`. `next` is the current
occurrence while `active`; `last` the latest one that has begun, or null.

### Vulnerabilities (`api/vulnerabilities.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/vulnerabilities/findings?agent_id=&system_id=&status=&severity_min=&advisory_id=&q=` | `events:read` | `status` comma list of `open\|accepted\|fixed` | paginated findings with advisory severity, summary, fixed version, agent and system names |
| PATCH | `/vulnerabilities/findings/{id}` | `incidents:write` | `{status: open\|accepted\|fixed}` | finding |
| GET | `/vulnerabilities/advisories?q=&severity_min=` | `events:read` | | paginated advisories with `open_findings` |
| POST | `/vulnerabilities/advisories/import` | `rules:write` | OSV JSON: one advisory object or an array | `{imported, findings_created, errors}`; 422 when no advisory is valid (`details.errors`) |

#### Advisory synchronisation (`api/osv_sync.rs`)

Scheduled download of OSV advisories, off after installation.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/vulnerabilities/sync` | `rules:read` | | `{enabled, base_url, interval_hours, ecosystems: [{ecosystem, last_result, last_error, last_counts, failures, next_run_at, last_attempt_at, last_success_at, last_changed_at}], available: [{ecosystem, in_inventory}]}` |
| PUT | `/vulnerabilities/sync` | `rules:write`, session | `{enabled?, base_url?, interval_hours? (1..168), ecosystems? (names from `available`)}`; absent fields stay | the same as GET; 422 `base_url`, `ecosystems`, `interval_hours` |
| POST | `/vulnerabilities/sync/run` | `rules:write` | `{}` | 202, the same as GET; the download follows in the background. 409 `sync_disabled` when it is off or no ecosystem is chosen |

`base_url` (null without `rules:write`) defaults to the public OSV storage,
`https://storage.googleapis.com/osv-vulnerabilities`. A mirror has to offer
`<base_url>/<ecosystem>/all.zip`; with `<ecosystem>/modified_id.csv` and
`<ecosystem>/<id>.json` as well, later runs fetch only what changed.
`in_inventory` is true for the ecosystems whose packages the agents report.
`last_result` is `never`, `ok`, `unchanged` or `failed`; `last_counts` is
`{read, stored, withdrawn, skipped}`. Advisories of an ecosystem that is no
longer chosen stay stored and are not updated.

```json
{"enabled": true, "ecosystems": ["Debian", "Ubuntu"]}
```

### Remediation (`api/remediation.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/remediations?status=&incident_id=&agent_id=&action_type=` | `remediation:read` | statuses: `proposed, approved, rejected, executing, succeeded, failed, expired, blocked_by_policy` | paginated rows `{id, incident_id, incident_ref, action_type, label, executor, risk, agent_id, agent_name, os_family, params, rationale, status, policy_decision, proposed_by, proposed_by_type, proposed_by_name, decided_by, decided_by_name, decision_note, decided_at, result, order, expires_at, created_at, updated_at}`; `order` is described under *Host actions* |
| GET | `/remediations/{id}` | `remediation:read` | | row |
| POST | `/remediations/{id}/approve` | `remediation:approve` (session only) | optional `{note?}` (empty body allowed) | row; server actions run, manual actions become `approved` with `result.instructions`. 409 `invalid_state`, `expired`, `unknown_action`, `blocked_by_policy`, `self_approval_forbidden` (see below). Host actions: a signed order is made (`executing`); also 403 `reauth_required` and the 409 codes under *Host actions* |
| POST | `/remediations/{id}/reject` | `remediation:approve` | optional `{note?}` | row; 409 `invalid_state`, `expired` |
| POST | `/remediations/{id}/result` | `remediation:propose` | `{status: succeeded\|failed, note?}` | row; manual actions only: 409 `not_manual`, `invalid_state` |
| GET | `/remediation/catalog` | `remediation:read` | | bare array of 16 actions `{action_type, label, description, params_schema, os, risk, executor: server\|manual\|agent, requires_agent, requires_incident}` |
| GET | `/remediation/policies` | `remediation:read` | | `{items:[{action_type, enabled, require_approval, allow_ai_proposal, max_auto_severity, label, executor, risk, in_catalog, updated_by, updated_at}], ...}` |
| GET | `/remediation/policies/{action_type}` | `remediation:read` | | policy |
| PUT | `/remediation/policies/{action_type}` | `settings:write` (session only) | `{enabled?, allow_ai_proposal?, require_approval?, max_auto_severity?}` | policy. 422 if `require_approval:false` or a non-null `max_auto_severity` (automatic remediation is not supported), or `allow_ai_proposal:true` for a host action |
| GET | `/remediation/settings` | `remediation:read` | | `{require_distinct_approver, proposal_expiry_hours, host_actions}` — the remediation settings the UI needs, readable without `settings:read` |

Every remediation row (`/remediations`, `/remediations/{id}`, the
approve/reject/result answers and `/incidents/{id}/remediations`) carries
`proposed_by` (user id for `proposed_by_type: "user"`; for other proposers the
identifier they recorded, e.g. the AI model, or null) and `proposed_by_name`: the proposing user's username, or
`null` for AI and rule proposals and for users that no longer exist.

**Four-eyes approval.** While the setting
`remediation.require_distinct_approver` is true (the default; boolean, changed
with `PUT /settings/remediation.require_distinct_approver`, `settings:write`,
403 `reauth_required` for switching it off without a confirmed session,
audited as `settings.update`), a user cannot approve a remediation they
proposed themselves (`proposed_by_type: "user"` and `proposed_by` = the
caller's id): `POST /remediations/{id}/approve` answers 409
`self_approval_forbidden` with `details.setting` =
`"remediation.require_distinct_approver"`, the row is unchanged and the attempt
is audited as `remediation.approve` with outcome `denied`. Rejecting one's own
proposal stays allowed; proposals by the AI (`ai`) or by rules are approved as
before. The UI should hide or disable Approve when
`proposed_by_type == "user"`, `proposed_by` is the current user and
`require_distinct_approver` is true. Approval is the only way into `approved` /
`executing`: there is no automatic approval and no bulk endpoint.

Server-executed actions: `disable_agent`, `revoke_agent`, `create_suppression`,
`add_threat_indicator`, `mark_false_positive`. Manual (tracked operator task):
`isolate_host`, `kill_process`, `disable_user_account`, `block_ip`,
`stop_service`, and others listed by `/remediation/catalog`. Carried out by an
agent: the three host actions below; there is no general command channel to agents.

### Host actions (`api/response.rs`)

`agent_isolate_host` (`{hours?: 1..72}`, default 4), `agent_release_host` (`{}`) and
`agent_stop_process` (`{event_id}`: an event of that computer with a process;
`pid`, `start_time` and `exe` are filled in by the server). They work only when the
setting `remediation.host_actions` is on (default off; changing it needs a
session confirmed with `POST /auth/confirm`) and `[response]` in `agent.toml` on the
computer allows them. How they are secured: SECURITY.md section 13.

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/agents/{id}/response` | `remediation:read` | | below; 404 for a device or an unknown agent |
| POST | `/agents/{id}/response` | `remediation:propose` (session only) | `{action_type, params?, rationale?}` | 201 remediation row (`proposed`), without an incident. For an incident use `POST /incidents/{id}/remediations` with the same action types (session only as well) |

```json
{"host_actions": true,
 "reported": {"enabled": true, "actions": ["isolate_host", "release_host", "stop_process"],
              "unavailable": {"isolate_host": "nft is missing; install the package nftables"}},
 "actions": [{"action_type": "agent_isolate_host", "label": "Isolate host (by the agent)", "possible": false,
              "code": "host_action_unavailable", "reason": "the agent cannot do this now: nft is missing; …"}],
 "isolation": {"order_id": "0197…", "since": "…", "until": "…", "confirmed": true},
 "orders": [{"id": "0197…", "remediation_id": "0197…", "action": "isolate_host", "params": {"hours": 4},
             "approved_by": "admin", "state": "executed", "detail": "isolated until 2026-12-23 14:00 UTC",
             "created_at": "…", "expires_at": "…", "delivered_at": "…", "finished_at": "…",
             "released_at": null, "released_reason": null}]}
```

`reported` is `null` when the agent does not report host actions (older version, or its
helper is not running). `isolation` is what the last heartbeat said, or `null`.
`orders` holds the latest 20; the same object without `remediation_id`, `params` and
`approved_by` is `order` in every remediation row (`null` when there is none).

Order states: `waiting` (for the agent), `running`, `executed`, `refused` (nothing was
done, `detail` says why), `failed` (tried and undone), `expired` (no answer within
15 minutes). The remediation is `executing` meanwhile, then `succeeded`, `failed` or
`expired`. A late answer of the agent corrects `expired`.

Proposing and approving answer 409 with one of these codes when the action is
not possible now; a proposal stays `proposed`: `host_actions_disabled`,
`host_action_not_allowed`, `host_action_unavailable`, `agent_not_active`,
`order_pending` (one open order of a kind for a computer), `update_running`. An API
token gets 403 `session_required`.

### AI (`api/ai.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/ai/status` | `ai:read` | | `{enabled, local_only, service_running, providers:{total, enabled, local}, routes_configured, routed_tasks, analyses_24h:{ok, error, blocked_by_policy, invalid_output}, tokens_24h, budget:{daily_limit, used_today}, queue:{automatic_pending, capacity, concurrency}, breakers}` |
| GET | `/ai/provider-kinds` | `ai:read` | | bare array `[{kind, label, default_base_url, needs_api_key, is_local_default, notes}]`; kinds `openai, anthropic, openrouter, gemini, ollama, lmstudio, vllm, localai, openai_compatible, custom` |
| GET | `/ai/providers` | `ai:read` | | bare array of providers |
| POST | `/ai/providers` | `ai:write` | `{name, kind, base_url?, api_key?, is_local?, trusted_endpoint? (needs ai:egress), enabled?, timeout_secs? (1..600), max_retries? (0..10), extra_headers? (≤ 20), settings? (object ≤ 16 KiB)}` | 201 provider; 409 `name_taken`; 422 `is_local` / `trusted_endpoint` / `base_url` / `extra_headers` (rules below); 403 `forbidden` with `details.required: "ai:egress"` |
| GET | `/ai/providers/{id}` | `ai:read` | | `{id, name, kind, base_url, effective_base_url, is_local, trusted_endpoint, enabled, timeout_secs, max_retries, settings, has_api_key, has_extra_headers, extra_header_names, last_test_at, last_test_ok, last_test_detail, model_count, created_at, updated_at}` — secrets are never returned |
| PATCH | `/ai/providers/{id}` | `ai:write` | same fields; `kind` cannot change. Omit `api_key` to keep it, `""` to remove it | provider; 409 `name_taken`; 422 / 403 as for POST; 422 when `base_url` moves to another scheme, host or port (or `api_key_header` changes) and a stored `api_key` / `extra_headers` is not sent again |
| DELETE | `/ai/providers/{id}` | `ai:write` | | 204 |
| POST | `/ai/providers/{id}/test` | `ai:write` | | `{ok, detail, latency_ms, models_found, error_kind}`; 409 `local_only_mode` for a non-local provider in local-only mode |
| POST | `/ai/providers/{id}/refresh-models` | `ai:write` | | `{found, added, marked_unavailable, models}`; 502 `provider_error`; 409 `local_only_mode` |
| GET | `/ai/models?provider_id=` | `ai:read` | | bare array `{id, provider_id, provider_name, provider_kind, is_local, model, display_name, context_tokens, max_output_tokens, enabled, available, ...}` |
| POST | `/ai/models` | `ai:write` | `{provider_id, model, display_name?, context_tokens?, max_output_tokens?, enabled?}` | 201 model; 409 `already_exists` |
| PATCH / DELETE | `/ai/models/{id}` | `ai:write` | PATCH: `display_name`, `context_tokens`, `max_output_tokens` (null clears), `enabled` | model / 204 |
| GET | `/ai/routes` | `ai:read` | | bare array, one entry per task: `{task, configured, enabled, model_id, model, provider_id, provider_name, is_local, fallback_model_ids, temperature, max_output_tokens, updated_at, usable}` |
| PUT | `/ai/routes/{task}` | `ai:write` | `{enabled?, model_id? (null clears), fallback_model_ids? (≤ 5, no repeats), temperature? (0..2), max_output_tokens? (1..100000)}` | route; 404 for an unknown task |
| GET | `/ai/policy` | `ai:read` | | `{enabled, local_only, auto_analyze_min_severity, verify_min_severity, verify_with_different_model, max_events_per_prompt, daily_token_budget, external:{allow_cmdline, allow_usernames, allow_ips, allow_hostnames, allow_file_paths, allow_raw}, local:{...}}` |
| PUT | `/ai/policy` | `ai:write` (egress fields: `ai:egress`) | partial patch of the same shape; `null` thresholds mean "never", `daily_token_budget: null` = unlimited | policy; 403 `forbidden` with `details: {required: "ai:egress", fields: [...]}` when a change to an egress field is requested without `ai:egress` (nothing is saved) |
| GET | `/ai/analyses?incident_id=&status=&task=` | `ai:read` | comma lists | paginated analyses |
| GET | `/ai/analyses/{id}` | `ai:read` | | analysis `{id, incident_id, task, provider_id, provider_name, model, status, result, verdict, severity, confidence, injection_suspected, request_meta, error, prompt_tokens, completion_tokens, duration_ms, requested_by, requested_by_name, automatic, advisory:true, created_at}` |

Tasks: `classification, investigation, verification, correlation,
risk_assessment, false_positive, explanation, recommendation, report`.
All AI output is advisory; `result` and `request_meta` are returned already
de-pseudonymised.

**Local providers.** `is_local: true` is accepted only when the provider's
effective URL points at a local address: loopback, RFC 1918,
CGNAT `100.64.0.0/10`, IPv6 ULA `fc00::/7`, or a host name that resolves
*only* to such addresses. A hosted kind
(`openai`, `anthropic`, `openrouter`, `gemini`) on its default endpoint is never
local (422 field `is_local`); "hosted" means a kind with a default URL that
is not local by default (`/ai/provider-kinds` `is_local_default: false`). Otherwise the check runs on create and whenever
`is_local`, `base_url` or `trusted_endpoint` is sent; a failure is 422 field
`is_local` with the reason (e.g. the public address found). The check is
repeated before every request to a local provider (chat, model listing, test):
host names are resolved through a filter that refuses any non-local address
(proxies are not used for local providers), and a failing provider is refused
with `blocked_by_policy` (analysis `status: "blocked_by_policy"`, `error`
naming the reason; the provider test answers `{ok:false, error_kind:
"blocked_by_policy"}`).

`trusted_endpoint: true` (needs `ai:egress`; audited) lets an administrator
keep `is_local` for an endpoint outside those ranges (e.g. a GPU host reached
through a VPN with public addressing); the address checks are then skipped. It
is refused for a hosted kind on its default endpoint (422 field
`trusted_endpoint`). Sending a different `trusted_endpoint` without `ai:egress`
is 403 `forbidden` (`details.required: "ai:egress"`, `details.fields:
["trusted_endpoint"]`). When a caller without `ai:egress` changes `base_url`,
the override is reset to false (audited as `trusted_endpoint_reset`) and the
new URL must pass the address check; sending `trusted_endpoint: true` along with
the new URL is the 403 above. An API token cannot add a provider or change
`base_url`, `is_local` or `trusted_endpoint` at all, whatever its scopes (403
`session_required`); the other fields, models and routes stay available to it. On upgrade, existing providers get
`trusted_endpoint: false`; a provider marked local whose URL is not local is
not switched silently but blocked at send time until it is fixed or trusted.

**Addresses and headers.** Link-local addresses and the metadata services of
clouds (`169.254.0.0/16`, `fe80::/10`, `100.100.100.200`, `fd00:ec2::254`, also
as IPv4-mapped IPv6) are refused for every provider and every caller: 422 field
`base_url` when saved, `blocked_by_policy` when a name resolves to one later. A
provider with a loopback or private address that is not `is_local` needs
`ai:egress` (403, `details.fields: ["base_url"]`), and a provider saved without
that permission may only reach public addresses from then on. `extra_headers`
(and `api_key_header`) must not contain connection headers (`Host`,
`Connection`, `Transfer-Encoding`, `Proxy-*`, ...) or headers that metadata
services ask for. What the provider answers with an error is never returned or
stored: `detail` and `last_test_detail` give the HTTP status and, where there is
one, the short error code; the text is in the server log at level `debug`.

**Egress fields.** Changing these AI policy fields needs `ai:egress`, both on
`PUT /ai/policy` and on `PATCH /modules/ai.analysis {settings}`: `local_only`,
`external.{allow_cmdline, allow_usernames, allow_ips, allow_hostnames,
allow_file_paths, allow_raw}` and `local.{...same six}`. API tokens cannot
change them at all (403 `session_required`). `PUT /settings/ai.<field>` follows
the same rules. `enabled`, the
severity thresholds, `verify_with_different_model`, `max_events_per_prompt` and
`daily_token_budget` stay `ai:write`. Sending an egress field with its current
value is not a change and is allowed.

Real cloud providers were only tested against protocol-level mocks.

### Notifications (`api/notifications.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/notifications/channel-kinds` | `integrations:read` | | bare array `[{kind, label, description, config_schema}]`; kinds `telegram, discord, slack, matrix, smtp, gotify, ntfy, webhook` |
| GET | `/notifications/channels` | `integrations:read` | | bare array `{id, name, kind, enabled, config (secrets masked "********"), last_test_at, last_test_ok, last_test_detail, last_sent_at, last_delivery_status, created_at, ...}`; `last_delivery_status` = `sent\|failed\|null`, `failed` also while a message is being tried again |
| POST | `/notifications/channels` | `integrations:write` | `{name, kind, enabled?, config (object ≤ 32 KiB)}` | 201 channel; 409 `name_taken` |
| GET | `/notifications/channels/{id}` | `integrations:read` | | channel |
| PATCH | `/notifications/channels/{id}` | `integrations:write` | `{name?, enabled?, config?}`; secret fields omitted, masked or `""` keep the stored value, `null` removes a field; `kind` cannot change | channel |
| DELETE | `/notifications/channels/{id}` | `integrations:write` | | 204 (removed from policies) |
| POST | `/notifications/channels/{id}/test` | `integrations:write` | | `{ok, detail, attempts, error_code, delivery_id}` (a `test` delivery row is written) |
| GET | `/notifications/policies` | `integrations:read` | | bare array `{id, name, enabled, triggers, min_severity, system_ids, categories, channel_ids, throttle_window_secs, throttle_max, dedup_window_secs, created_at, updated_at}` |
| POST | `/notifications/policies` | `integrations:write` | same fields; `triggers` ≥ 1 of `incident_created, incident_escalated, incident_status_changed, incident_ai_analyzed, agent_offline, agent_online, remediation_pending, system_health`; `min_severity` does not apply to `agent_offline` and `system_health`; `channel_ids` ≥ 1 (≤ 50); `system_ids` ≤ 500; `categories` ≤ 50 | 201 policy |
| GET / PATCH / DELETE | `/notifications/policies/{id}` | read / write | | policy / 204 |
| GET | `/notifications/deliveries?status=&channel_id=&incident_id=&trigger=&from=&to=` | `integrations:read` | | paginated `{id, ts, policy_id, policy_name, channel_id, channel_name, channel_kind, incident_id, incident_ref, trigger, status, attempts, subject, error, sent_at}`; statuses `queued` (to be sent, or tried again when `attempts` > 0)`, sent, failed, throttled, deduplicated, test`; the digest uses trigger `throttle_digest`, the summary at the end of a maintenance window `maintenance_summary`, the periodic one `summary` (neither can be chosen in a policy) |

Channels never contact link-local or cloud metadata addresses. Loopback and
private addresses are allowed (a mail server or Gotify in the own network)
until an administrator sets `notifications.allow_private_addresses` to false.
The stored SMTP password belongs to host, port and `security`: when one of them
changes it has to be entered again (422).

Only protocol-level mocks of the third-party chat services were tested.

### Summary (`api/summary.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/summary` | `integrations:read` | | `{enabled, frequency, weekday, hour, time_zone, channel_ids, next_at, last_period_end}`; `next_at` is null while off |
| PUT | `/summary` | `integrations:write` | `{enabled, frequency: daily\|weekly, weekday? (mon..sun, default mon; used for weekly), hour (0..23), time_zone (IANA name), channel_ids}` | as GET; 422 on the field (`channel_ids` must not be empty when enabled) |
| POST | `/summary/send` | `integrations:write` | | 202 `{channels}` (their number): a summary of the last day or week goes to the saved channels now, also while the schedule is off; 409 `no_channel` when none of them is enabled |

```json
{"enabled": true, "frequency": "weekly", "weekday": "mon", "hour": 8, "time_zone": "Europe/Warsaw",
 "channel_ids": ["0197…"], "next_at": "2026-05-11T06:00:00Z", "last_period_end": "2026-05-04T06:00:00Z"}
```

The outcome is in `/notifications/deliveries?trigger=summary`.

### Server modules and plugins (`api/modules.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/modules?kind=&source=` | `modules:read` | | bare array `{id, name, version, kind, description, source: builtin\|plugin, enabled, settings, signature_status, signer_id, signer_name, sha256, health, running, plugin, settings_supported, toggle_supported, installed_at, ...}`. `toggle_supported` is true exactly when `PATCH /modules/{id} {enabled}` accepts a change (both come from one rule): false only for `core.server`, `core.incidents` and `core.remediation`; true for the `detect.*`, `ai.*`, `notify.*` built-ins and for plugins (a plugin switch can still fail on dependencies or its signature). `settings_supported`: plugins and `ai.analysis` |
| GET | `/modules/{id}` | `modules:read` | | module (with manifest) |
| PATCH | `/modules/{id}` | `modules:write` | `{enabled?, settings?}` | module. 409 `cannot_disable` (`core.server`), `toggle_not_supported` (`core.incidents`, `core.remediation`; the `detect.*` modules can be switched without restart), `settings_not_supported`, `dependencies_disabled` (`details.missing`), `required_by_enabled` (`details.required_by`), `dependency_error`, `signature_not_verified`, `plugin_kind_unsupported` (only `detection` plugins run), `plugin_load_failed`, `plugin_init_failed` |
| DELETE | `/modules/{id}` | `modules:write` | | 204 (plugins only); 409 `builtin_module`, `required_by_enabled` |
| POST | `/modules/install` | `modules:write` | multipart field `file` (plugin package, ≤ 32 MiB) | 201 module + `signature`; always installed **disabled**. 409 `id_reserved`, `already_installed`; 413 `too_large`; 422 invalid package |
| GET | `/modules/signers` | `modules:read` | | bare array of trusted signers |
| POST | `/modules/signers` | `pki:manage` | `{name, public_key}` (base64 Ed25519) | 201 signer + `plugins:[{id, signature_status}]` (all plugins re-verified); 409 `already_exists` |
| DELETE | `/modules/signers/{id}` | `pki:manage` | | `{id, name, revoked:true, disabled_plugins}` |

Values in the settings of plugins that look like secrets (by the name of the
field, headers, credentials in URLs) are shown as `***`, also in the audit log.
Sending `***` or `********` back keeps the stored value; 422 when there is none.

`ai.analysis` settings are the AI policy (`/ai/policy`); changing its egress
fields there also needs `ai:egress` (403 `forbidden`, `details.fields`). See
[PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md) for packages.

### Reports (`api/reports.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/reports?kind=` | `reports:read` | | paginated `{id, kind, title, params, format:"markdown", ai_generated, ai_model, created_by, created_by_name, created_at, size}` |
| POST | `/reports` | `reports:write` | `{kind: incident\|system_summary\|security_overview\|compliance_audit, title?, params:{incident_id?, system_id?, range?, from?, to?}, use_ai?, audience?}`; `incident` needs `params.incident_id`, `system_summary` needs `params.system_id`; `compliance_audit` needs `audit:read` (also for `GET`; the list leaves it out without it); period ≤ 366 days | 201 report + `content` (Markdown). Generated synchronously; the AI narrative (if allowed) is a separate, marked section |
| GET | `/reports/{id}?download=1` | `reports:read` | | report + `content`; with `download=1\|true` the raw Markdown as an attachment (`text/markdown`) |
| DELETE | `/reports/{id}` | `reports:write` | | 204. Only the author or an administrator (403 `not_owner`); `compliance_audit` also needs `audit:read` |

### Audit and settings (`api/audit.rs`, `api/settings.rs`)

| Method | Path | Perm | Request | Response / errors |
|---|---|---|---|---|
| GET | `/audit?actor=&actor_type=&action=&target_type=&target_id=&outcome=&range=&from=&to=` | `audit:read` | `actor` matches the name (case-insensitive) or id; `action` exact or prefix (`auth` → `auth.*`); `outcome` `success\|failure\|denied` | paginated `{id, ts, actor_type, actor_id, actor_name, action, target_type, target_id, outcome, ip, details, prev_hash, hash}` (hex hashes), newest first |
| GET | `/audit/verify` | `audit:read` | | `{ok, entries, first_broken_id?, tail}` — recomputes the keyed hash chain; an edited, deleted-in-the-middle or unkeyed row (also a whole chain recomputed with plain SHA-256) is reported as `first_broken_id`. `tail`: `ok`, `truncated` (the newest entries are missing), `invalid_mark` (the sealed mark is damaged or forged) or `no_mark`; `ok` is false for `truncated` and `invalid_mark` |
| GET | `/settings` | `settings:read` | | `{key: {value, default, description, schema}}` |
| GET | `/settings/{key}` | `settings:read` | | one entry |
| PUT | `/settings/{key}` | `settings:write` | `{value}` | updated entry; 404 unknown key; 422 invalid value; 403 `session_required` for API tokens on the keys listed under Authentication; AI egress keys also need `ai:egress` |

Settings registered by the server core (`crates/ilios-server/src/settings.rs`):
`retention.events_days`, `retention.metrics_days`,
`security.require_mfa_for_admins`, `agents.offline_after_secs`,
`agents.offline_grace_secs`,
`agents.certificate_days`, `enrollment.default_expiry_hours`,
`events.default_range_hours`, `ingest.max_event_bytes`,
`ingest.max_future_skew_secs`, `ingest.max_batch_events`, `ui.instance_name`.
The pipeline, AI and notification services register more at start
(e.g. `pipeline.max_queue_events`, `rules.test_max_events`,
`rules.test_max_range_days`, `remediation.proposal_expiry_hours`,
`remediation.require_distinct_approver` (bool, default true; see Remediation),
AI policy keys); `GET /settings` lists the complete set with types and ranges.

---

## WebSocket

`GET /api/v1/ws` (`crates/ilios-server/src/realtime.rs`). Authentication:

* `?ticket=<t>` from `POST /auth/ws-ticket` — single use, valid 30 s; or
* the session cookie. A cookie upgrade with an `Origin` header whose host
  differs from `Host` is refused (403 `forbidden`). Requests without `Origin`
  (non-browser clients) are accepted.

Frames are JSON text messages `{"type", "ts", "data"}`. Client messages are
ignored; maximum message size 64 KiB.

| `type` | `data` | Sent to callers with |
|---|---|---|
| `hello` | `{user_id}` | everyone, once after connect |
| `ping` | — (no `data`) | everyone, every 30 s |
| `lagged` | `{missed}` | everyone, when the client fell behind; re-fetch state |
| `events_ingested` | `{system_id, agent_id, count, max_severity}` | `events:read` |
| `agent_online` / `agent_offline` / `agent_enrolled` / `agent_updated` | `{agent_id}` | `agents:read` |
| `incident_created` | `{incident_id}` | `incidents:read` |
| `incident_updated` | `{incident_id, change: status_changed\|escalated\|detection_added\|assigned\|commented\|edited}` | `incidents:read` |
| `ai_analysis_completed` | `{incident_id, analysis_id}` | `ai:read` |
| `remediation_proposed` | `{remediation_id, incident_id\|null}` | `remediation:read` |
| `remediation_decided` | `{remediation_id}` | `remediation:read` |
| `notification_delivery` | `{delivery_id}` | `integrations:read` |

The session or token is re-checked every 30 s; when it is no longer valid the
server closes the socket with close code **4401** ("session ended"). Frames
carry ids only: clients re-fetch the resource through REST.
