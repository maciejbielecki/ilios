# ILIOS administrator guide

This guide covers day-2 operation of an ILIOS server and its agents: users, agents,
configuration, detection, incidents, remediation, AI, notifications, reports, audit,
retention, health and troubleshooting.

- Installation and first start: [../install/INSTALL.md](../install/INSTALL.md)
- Every REST endpoint with request and response shapes: [../api/REST.md](../api/REST.md)
- Design background: [../architecture/ARCHITECTURE.md](../architecture/ARCHITECTURE.md)
- What has been verified end to end, and how: [../VERIFIED_FEATURES.md](../VERIFIED_FEATURES.md) and [../status/](../status/)

Conventions in this guide:

- API paths are relative to `/api/v1` on the HTTPS port (default `8443`). `POST /rules` means
  `POST https://ilios.example.org:8443/api/v1/rules`.
- UI references name the page (route) and the tab or panel, as defined in `web/src/App.tsx` and
  `web/src/pages/**`.
- Source files are cited relative to the repository root.
- Status wording follows the status files. "Implemented, not verified" means the code and its unit
  tests exist, but no end-to-end run has confirmed the behaviour.

Contents:

1. [Users and roles](#1-users-and-roles)
2. [Account security](#2-account-security)
3. [Systems and agents](#3-systems-and-agents)
4. [Agent configuration](#4-agent-configuration)
5. [Detection](#5-detection)
6. [Incidents](#6-incidents)
7. [Remediation](#7-remediation)
8. [AI analysis (optional)](#8-ai-analysis-optional)
9. [Notifications](#9-notifications)
10. [Modules and plugins](#10-modules-and-plugins)
11. [Reports](#11-reports)
12. [Audit log](#12-audit-log)
13. [Retention and settings reference](#13-retention-and-settings-reference)
14. [Health and monitoring](#14-health-and-monitoring)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Users and roles

### 1.1 Roles and permissions

ILIOS has four fixed roles. Permissions are fixed per role; custom roles do not exist
(`crates/ilios-core/src/rbac.rs`).

| Permission | admin | operator | analyst | viewer |
|---|:-:|:-:|:-:|:-:|
| `dashboard:read` | yes | yes | yes | yes |
| `systems:read` | yes | yes | yes | yes |
| `systems:write` | yes | yes | | |
| `agents:read` | yes | yes | yes | yes |
| `agents:write` | yes | yes | | |
| `agents:enroll` | yes | yes | | |
| `updates:manage` | yes | | | |
| `events:read` | yes | yes | yes | yes |
| `incidents:read` | yes | yes | yes | yes |
| `incidents:write` | yes | yes | yes | |
| `rules:read` | yes | yes | yes | yes |
| `rules:write` | yes | yes | | |
| `ai:read` | yes | yes | yes | yes |
| `ai:write` | yes | yes | | |
| `ai:analyze` | yes | yes | yes | |
| `ai:egress` | yes | | | |
| `integrations:read` | yes | yes | yes | yes |
| `integrations:write` | yes | yes | | |
| `modules:read` | yes | yes | yes | yes |
| `modules:write` | yes | yes | | |
| `reports:read` | yes | yes | yes | yes |
| `reports:write` | yes | yes | yes | |
| `remediation:read` | yes | yes | yes | yes |
| `remediation:propose` | yes | yes | yes | |
| `remediation:approve` | yes | | | |
| `audit:read` | yes | | | |
| `users:manage` | yes | | | |
| `settings:read` | yes | | | |
| `settings:write` | yes | | | |
| `pki:manage` | yes | | | |

What the admin-only permissions gate (from the route handlers in `crates/ilios-server/src/api/*.rs`):

| Permission | Endpoints |
|---|---|
| `users:manage` | all of `/users*` |
| `settings:read` / `settings:write` | `GET /settings`, `GET /settings/{key}` / `PUT /settings/{key}`; also `PUT /remediation/policies/{action}` |
| `audit:read` | `/audit`, `/audit/verify` |
| `remediation:approve` | `POST /remediations/{id}/approve`, `POST /remediations/{id}/reject` |
| `pki:manage` | `POST /modules/signers`, `DELETE /modules/signers/{id}` (plugin trust) |
| `updates:manage` | `POST /agent-updates`, `DELETE /agent-updates/{id}` (signed agent builds; section 3.6) |
| `ai:egress` | changing `local_only`, `external.*` or `local.*` through `PUT /ai/policy` or `PATCH /modules/ai.analysis`; setting `trusted_endpoint` on an LLM provider (section 8) |

API token scopes are intersected with the owner's role, so a scoped token of a non-admin can never
hold an admin-only permission. A token without scopes has all permissions of its owner except
`updates:manage`, which has to be named.

Other notable gates:

- Agent updates: `GET /agent-updates` needs `agents:read`; upload and delete need `updates:manage`.
- Enrollment tokens (list, create, revoke) need `agents:enroll`.
- Vulnerability findings and advisories are read with `events:read`. Importing advisories needs
  `rules:write`. Changing a finding's status needs `incidents:write`.
- Manual remediation results (`POST /remediations/{id}/result`) need `remediation:propose`.

The UI hides navigation entries the user cannot use. Routes are guarded with the same permission
names (`web/src/App.tsx`). The **Settings** page shows its tabs per permission:

| Tab | Permission |
|---|---|
| General | `settings:read` |
| Users | `users:manage` |
| Remediation | `remediation:read` |
| Agent updates | `agents:read` |

### 1.2 Managing users (UI and API)

UI: **Settings → Users**. API: `/users` (`crates/ilios-server/src/api/users.rs`).

| Action | API |
|---|---|
| List / get | `GET /users`, `GET /users/{id}` |
| Create | `POST /users` with `{username, password, role, email?, display_name?, must_change_password?}` |
| Change role, e-mail, display name, disabled flag | `PATCH /users/{id}` |
| Delete | `DELETE /users/{id}` |
| Reset password | `POST /users/{id}/reset-password` with `{new_password}` |
| Reset MFA | `POST /users/{id}/reset-mfa` |

Rules enforced by the server:

- Creating, changing, deleting and resetting users needs a browser session, not an API token, and
  your own password (with MFA also a code) not older than 10 minutes. The login counts; later the
  server asks again (403 `reauth_required`, `POST /auth/confirm`).
- Usernames are 3–64 characters from `A–Z a–z 0–9 . _ @ -`. A duplicate gives 409 `username_taken`.
- The last enabled admin cannot be demoted, disabled or deleted: 409 `last_admin`.
- Disabling a user revokes that user's sessions.
- A password reset by an administrator:
  - unlocks the account;
  - revokes the user's sessions and API tokens;
  - sets `must_change_password`.
  - removes the account's link with the login provider (section 2.5) if somebody added it. The answer
    names the account at the provider; the user can link it again on the profile page. The link of an
    account that the provider made stays, because it is that account's normal way in: when the account
    at the provider was stolen, disable it there and disable the user in ILIOS.
- `reset-mfa` removes the user's authenticator app, passkeys and recovery codes and revokes the user's
  sessions, because whoever is logged in could otherwise set up a second factor of their own. API tokens
  stay. It leaves a link with the login provider and names it in the answer.
- After an account was taken over do **both**. A password reset alone leaves passkeys, which open the
  account without a password; `reset-mfa` alone leaves the password and the link.
- `must_change_password` is refused (422) for an account without a password.
- Neither works on your own account (409 `own_account`): change your password and MFA on the
  profile page, which asks for the current ones.

### 1.3 Command-line user administration

The server binary can manage users directly in the database. Use it to recover when no
administrator can log in. Admin commands run pending migrations first. They write audit entries
with actor type `system`, actor id `cli` and actor name `cli@<host>` (`crates/ilios-server/src/main.rs`).

```text
ilios-server admin create-user --username <U> [--role admin|operator|analyst|viewer] [--email <E>] [--must-change-password]
ilios-server admin reset-password --username <U> [--keep-api-tokens]
ilios-server admin reset-mfa --username <U>
ilios-server admin list-users
ilios-server admin accept-audit-tail
```

- The password is read as one line from standard input. When standard input is a terminal, the
  command prompts and warns `(input is visible; pipe it via stdin to avoid that)`.
- The default role is `admin`.
- `list-users` prints the columns `USERNAME ROLE DISABLED MFA LOCKED`.
- `reset-password` unlocks the account and revokes its sessions and, without `--keep-api-tokens`,
  its API tokens. Unlike the API reset it does **not** set `must_change_password`. It does not touch
  MFA. It treats a link with the login provider as section 1.2 describes and prints what it did, and
  how many passkeys are left.
- `reset-mfa` switches MFA off, removes all passkeys, unlocks the account and revokes its sessions. The
  password stays, and so does a link with the login provider; the command warns about it.
- `accept-audit-tail` is for the time after a database restore; see
  [../install/BACKUP_RESTORE.md](../install/BACKUP_RESTORE.md).

Linux (shell):

```bash
printf '%s\n' "$NEW_PASSWORD" | sudo ilios-server -c /etc/ilios/server.toml admin reset-password --username alice
sudo ilios-server -c /etc/ilios/server.toml admin list-users
```

Windows (elevated PowerShell):

```powershell
$cfg = "$env:ProgramData\ILIOS\server\server.toml"
$NewPassword | & "$env:ProgramFiles\ILIOS\ilios-server.exe" -c $cfg admin reset-password --username alice
& "$env:ProgramFiles\ILIOS\ilios-server.exe" -c $cfg admin list-users
```

`%ProgramFiles%\ILIOS` is the install directory used by `packaging/windows/install-server.ps1`
and the MSI; see [../install/INSTALL.md](../install/INSTALL.md).

**The only administrator is locked out.** Whoever may run programs as administrator or root on the
ILIOS server can always get back in:

| Lost | What to do |
|---|---|
| Password | `admin reset-password --username <U>` |
| Phone or passkey, and recovery codes | `admin reset-mfa --username <U>`, log in with the password, set MFA up again on the profile page |
| Both, or somebody else was in the account | both commands |
| User name | `admin list-users` |

The server may keep running. Each command is recorded in the audit log as `cli@<host>`. To need this
less often, keep the recovery codes somewhere other than the phone and create a second administrator.

Status: `create-user`, `reset-password`, `reset-mfa` and `accept-audit-tail` are run by the
integration tests; `list-users` has not been run end to end.

### 1.4 Password policy

From `crates/ilios-server/src/auth/password.rs`:

- at least 10 characters and at most 1024 bytes;
- must not contain the username (case-insensitive);
- must not consist of a single repeated character;
- on change, the new password must differ from the current one.

Passwords are hashed with Argon2id (m = 19 MiB, t = 2, p = 1).

### 1.5 `must_change_password`

A session of a user with `must_change_password = true` is restricted. Every endpoint except
`GET /auth/me`, `POST /auth/logout` and `POST /auth/password` returns 403
`password_change_required`. The UI sends such users to the change-password page
(`web/src/pages/auth/ChangePasswordPage.tsx`).

### 1.6 Login lockout and rate limits

Lockout is configured in `server.toml` under `[security]`. These values are not runtime settings
(`crates/ilios-server/src/config.rs`).

| Key | Default | Effect |
|---|---|---|
| `login_max_failures` | 5 | failed logins before the account is locked |
| `login_lockout_minutes` | 15 | lock duration |
| `rate_limit_per_minute` | 600 | general API requests per client IP |
| `auth_rate_limit_per_minute` | 20 | login / setup requests per client IP |

Behaviour:

- Failed MFA codes count toward the lockout as well.
- A locked account gets 423 `account_locked` ("too many failed logins; the account is temporarily
  locked"), with a `Retry-After` header and `details.retry_after_secs`.
- Ways to unlock before the lock expires:
  - `POST /users/{id}/reset-password` by another administrator;
  - `ilios-server admin reset-password` or `admin reset-mfa`.
- A name without an account is answered in the same way, so the answer does not tell which names exist.
- IPv6 clients are counted per /64 network.
- A locked account, and 30 or more failed logins within 10 minutes across all accounts, open an
  incident of the system "ILIOS server" (section 12).

---

## 2. Account security

### 2.1 Multi-factor authentication

A second factor is an authenticator app (TOTP) or a passkey (section 2.4); a user can have both.

From `crates/ilios-server/src/auth/mfa.rs` and `crates/ilios-server/src/api/auth.rs`.

- RFC 6238 TOTP: SHA-1, 6 digits, 30-second step, ±1 step tolerance.
- A code is accepted once per step per user. Replay tracking is held in memory per server process.
- Enabling MFA returns 10 single-use recovery codes in the form `xxxxx-xxxxx`. Another factor added
  later brings no new ones: the first ones stay valid. It needs a confirmed session.

| Step | API | UI |
|---|---|---|
| Start enrolment | `POST /auth/mfa/setup` returns `{secret, otpauth_url}`. The issuer is the `ui.instance_name` setting. | Profile page; the QR code is drawn in the browser, the secret stays readable below it |
| Confirm | `POST /auth/mfa/enable` with `{code}` returns `{recovery_codes}` | Profile page |
| Disable | `POST /auth/mfa/disable` with `{password, code}` | Profile page |

Errors:

| Code | Meaning |
|---|---|
| 409 `mfa_already_enabled` | an authenticator app is already set up |
| 409 `mfa_setup_required` | `enable` was called before `setup` |
| 401 `invalid_code` | wrong TOTP or recovery code |

**Enforcing MFA for administrators.** Set `security.require_mfa_for_admins` to `true` (runtime
setting, section 13). An admin without an authenticator app or passkey then gets 403
`mfa_enrollment_required` on everything except `/auth/me`, `/auth/logout`, `/auth/password`,
`/auth/confirm` and the routes that set up one of them.

**Login with MFA.** A login for a user with MFA returns `{mfa_required: true}`. Until the code is
verified, other calls return 401 `mfa_required`.

### 2.2 Sessions

Browser sessions use an opaque cookie and need the `X-CSRF-Token` header on state-changing
requests. A missing or wrong token gives 403 `csrf_failed`.

Lifetimes are `server.toml` settings under `[security]`:

| Key | Default |
|---|---|
| `session_idle_minutes` | 30 |
| `session_absolute_hours` | 12 |

The idle value must not exceed the absolute value; `ilios-server config check` reports that.

- Users see and revoke their own sessions: `GET /auth/sessions`, `DELETE /auth/sessions/{id}`.
- `POST /auth/password` with `{current_password, new_password}` revokes all of the user's other
  sessions (`other_sessions_revoked`) and all API tokens (`api_tokens_revoked`), because somebody
  who knew the password could have created one. `keep_api_tokens` with a list of token ids exempts
  tokens you know.

### 2.3 API tokens

API tokens are for scripts and integrations. Send them as `Authorization: Bearer <token>`.

| Property | Value |
|---|---|
| Create | `POST /auth/tokens` with `{name, scopes?, expires_at?, never_expires?}` returns `{token, record}`. Needs your password from the last 10 minutes (section 1.2) |
| Lifetime | 90 days, or until `expires_at`; `never_expires: true` for a token without an end. Tokens created by earlier versions keep the lifetime they have |
| Format | `ilios_pat_` followed by 43 characters. The token is shown once; only its SHA-256 is stored. `token_prefix` (first 8 characters after `ilios_pat_`) identifies it in lists. |
| Scopes | Each scope must be a permission the creating user's role has (otherwise 422). Effective permissions are role ∩ scopes. Empty or missing scopes mean the full role. |
| Revoke | `DELETE /auth/tokens/{id}` |
| Audit | Actions are recorded with actor type `api_token` and actor id `<user id>:<token id>` |

`GET /auth/me` reports `auth_method` as `session` or `api_token`.

Some operations need an interactive session. Calls with a token return 403 `session_required`
("this operation requires an interactive session, not an API token"). These are:

- `POST /auth/password`;
- `POST /auth/mfa/setup`, `POST /auth/mfa/enable`, `POST /auth/mfa/disable`, `/auth/passkeys`;
- `/auth/sessions` and `/auth/tokens` (a token cannot mint, list or revoke tokens; it may revoke
  itself);
- creating, changing, deleting and resetting users;
- approving remediations and changing remediation policies;
- the settings `security.*`, `remediation.*`, `monitoring.*`, `notifications.*`, `retention.*`,
  `ai.local_only`, `ai.external.*` and `ai.local.*`;
- adding an AI provider and changing the address, `is_local` or `trusted_endpoint` of one.

Example: a read-only token for a monitoring script.

```bash
curl -s -H "Authorization: Bearer $ILIOS_API_TOKEN" https://ilios.example.org:8443/api/v1/incidents/stats
```

```powershell
Invoke-RestMethod -Headers @{ Authorization = "Bearer $env:ILIOS_API_TOKEN" } -Uri https://ilios.example.org:8443/api/v1/incidents/stats
```

If the server uses its internal CA, the client must trust that CA. See [../install/INSTALL.md](../install/INSTALL.md).

### 2.4 Passkeys

UI: **profile page → Passkeys** and the login page.

A passkey is a key kept by a device, a password manager or a security key. It replaces the code after
the password, or, unlocked with a PIN, fingerprint or face, the whole login. It cannot be guessed and
does not work on a forged login page.

**What you have to set up once.** Enter the address people open ILIOS under in the setting
`notifications.public_base_url`, for example `https://ilios.example.org:8443`:

- It must be a name. Browsers do not allow passkeys for an IP address such as
  `https://192.168.1.10:8443`; give the server a name in your DNS or in the `hosts` files.
- It must start with `https://`, and the browser must trust the certificate. After clicking away a
  certificate warning browsers refuse passkeys; import the ILIOS CA certificate or use a certificate
  of your own ([../install/INSTALL.md](../install/INSTALL.md)).
- Everybody must open ILIOS under exactly this address, including the port.
- Choose the name for good: passkeys belong to it. After a change of the name they no longer work
  (they are shown as unusable); users log in with an authenticator app or a recovery code and add new
  ones. An administrator helps with `reset-mfa`.

**Users** add, rename and remove passkeys on their own (up to 20 each), after a confirmation with the
password. The first second factor of an account comes with 10 recovery codes, shown once. A passkey
fulfils `security.require_mfa_for_admins`.

**Lost device:** log in with another passkey, the authenticator app or a recovery code and remove the
lost one. Without any of these an administrator resets MFA (section 1.2) or uses the command line
(section 1.3).

**"A passkey of ILIOS account … may have been copied"** is an incident ILIOS opens when the counter
some security keys keep went backwards: two devices may hold the same key. The login was refused. Ask
the user, then remove the passkey and add a new one.

### 2.5 Login through your own login provider (OpenID Connect)

UI: **Settings → Login provider**. The page has the steps for Entra ID, Keycloak and Google, the callback
address to copy and a test of the provider's address.

Users can log in with the account they already have at Microsoft Entra ID, Keycloak, Authentik,
Google Workspace or another OpenID Connect provider. One provider can be configured. It is off after
an installation or upgrade, and passwords keep working next to it.

**At the provider** create an application (also called client or app registration):

| Asked for | Enter |
|---|---|
| Type | web application, confidential client, authorization code flow |
| Redirect URI | the address ILIOS shows as `redirect_uri`: `<notifications.public_base_url>/api/v1/auth/oidc/callback`, character for character |
| Signature of the ID token | RS256 (the usual default) or ES256 |
| Claims of the ID token | `preferred_username`, `name`, `email`; for roles from groups also the groups. They must be in the ID token: ILIOS does not ask the userinfo endpoint |

**In ILIOS** first set `notifications.public_base_url` to the address people open ILIOS under
(`https://…`), then enter (`PUT /auth/oidc/provider`):

| Field | Meaning |
|---|---|
| `name` | text of the button on the login page |
| `issuer` | the address the provider calls itself, for example `https://id.example.org/realms/staff` or `https://login.microsoftonline.com/<tenant id>/v2.0`. ILIOS reads the rest from `<issuer>/.well-known/openid-configuration` and says so when the spelling differs, including a `/` at the end |
| `client_id`, `client_secret` | from the application at the provider. The secret is stored encrypted and never shown again. When it expires there, enter the new one here |
| `ca_pem` | only for a provider with a certificate of your own CA: that CA certificate |
| `scopes` | what is requested, normally `openid profile email`. Some providers need `groups` in addition |
| `groups_claim` | name of the claim with the groups, `groups` by default; Keycloak roles: `realm_access.roles` |
| `role_mapping` | which group gets which role; the highest matching role counts. Entra ID sends the object id of a group, not its name |
| `auto_create` | who gets an account at the first login: `off` nobody, `mapped` members of a group in the mapping, `all` everybody your provider lets in, as viewer unless a group says more. With a public provider such as Google never use `all` |
| `trusted_mfa` | values in `amr` or `acr` that mean that the provider asked for a second factor, for example `mfa`. Empty: ILIOS asks for its own whenever the account has one. Such a login also satisfies `security.require_mfa_for_admins`; API tokens of an administrator still need a second factor in ILIOS |
| `password_for_linked` | `false`: linked users other than administrators can no longer log in with their ILIOS password |

**Existing users** link their account on the profile page. ILIOS never links by name or e-mail
address, because these can change hands; it uses the permanent id (`sub`) of the provider. An account
created automatically gets a name with a suffix when the plain one is taken.

**Roles.** The role of an automatically created account follows the groups at every login. Once an
administrator changes the role in ILIOS it stays as set. Linked accounts keep their ILIOS role. An
administrator role comes only from an explicit line in the mapping and opens an incident for the
other administrators. Somebody who left all mapped groups is refused with `mapped`: at that login
attempt (or when they confirm an open session at the provider) the account also loses its sessions and
API tokens, and neither password nor passkey opens it until the groups are back, also when the provider
is switched off or removed. Another role changes nothing about that. **Settings → Users** marks the
account "No access" and has **Restore access**: from then on the role is set in ILIOS. On the server
`ilios-server admin reset-password` does the same. The last administrator who can still log in is never
demoted and keeps the other ways in. People whose account the provider
made cannot remove the link themselves.

**Removing people.** Disabling somebody at the provider stops new logins, but not a session that is
open in ILIOS (at most `session_absolute_hours`), API tokens, passkeys or the ILIOS password. Disable
the user in ILIOS as well.

**When the provider is down** nobody can log in through it. Open sessions go on. Everybody with an
ILIOS password or passkey uses that; with `password_for_linked: false` linked users wait (their
passkeys do not work either), unless an administrator turns the setting or the provider off. Administrators can always use their password:
keep at least one administrator with a password and second factor that work without the provider. If
none is left, `ilios-server admin reset-password` (section 1.3) gives one a new password.

**Confirmation.** Where ILIOS asks for the password again, linked users can log in at the provider
again. The provider must state the time of the login (`auth_time`) in the ID token; Entra ID offers it
as an optional claim. Without it use the ILIOS password or a passkey. A user without either gets a
password from an administrator.

**After changing the issuer** links to the old one no longer count: users link again, and accounts
created automatically would be created a second time.

Failed attempts are in the audit log as `auth.sso_login`, `auth.sso_link` and `auth.confirm` with the
reason. Codes, tokens and the client secret are never recorded. A reverse proxy in front of ILIOS may
log the callback address with the code in it; the code is useless without the cookie of that browser and the client
secret, and works only once. Verified against a provider in the integration tests, not against the
products named here.

---

## 3. Systems and agents

### 3.1 Systems

A *system* groups agents and incidents, for example a server role or an application environment.
UI: **Systems** page. API: `/systems` (`crates/ilios-server/src/api/systems.rs`).

Fields:

- `name` (unique; a duplicate gives 409 `name_taken`)
- `description`
- `environment`
- `criticality` (0–4)
- `owner`
- `tags` (at most 50)

A system that still has agents or incidents cannot be deleted. The response is 409
`system_in_use` ("the system still has agents or incidents; move or remove them first") with
`details.agents` and `details.incidents`.

### 3.2 Enrollment tokens

UI: **Agents → Add computer** (`/agents/enroll`). The page calls the bundle the *install code* and
`max_uses` the *number of computers*, and shows how many of them have connected. API: `/enrollment-tokens` (`crates/ilios-server/src/api/enrollment.rs`).

`POST /enrollment-tokens` accepts:

| Field | Default | Range |
|---|---|---|
| `system_id` | required | |
| `name` | | |
| `max_uses` | 1 | 1–10000 |
| `expires_in_hours` | setting `enrollment.default_expiry_hours` (24) | 1–8760 |

The response contains:

- `record`;
- a `bundle` string (server URL, token and pinned CA fingerprint);
- install commands (`install.windows`, `install.linux`) generated by
  `crates/ilios-server/src/api/enrollment.rs`:

```powershell
# Elevated PowerShell (Run as Administrator).
# Agent not installed on this host yet? In the release folder run only this line instead:
#   .\install\install-agent.ps1 -Bundle '<bundle>'
# Agent already installed (MSI, or install-agent.ps1 -NoEnroll): run the four lines below, one at a time.
'<bundle>' | & "$env:ProgramFiles\ILIOS\ilios-agent.exe" enroll --bundle-stdin
icacls "$env:ProgramData\ILIOS\agent\state" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "NT SERVICE\ilios-agent:(OI)(CI)M"
icacls "$env:ProgramData\ILIOS\agent\state\*" /reset /T /C /Q
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" service start
```

```bash
printf '%s\n' '<bundle>' | sudo runuser -u ilios-agent -- ilios-agent enroll --bundle-stdin
sudo systemctl enable --now ilios-agent-helper ilios-agent
```

Notes:

- The bundle is passed on standard input so it does not appear in process listings. It is still
  a secret: it stays in the shell history of whoever pastes the command. Alternatively save it to a
  file and use `enroll --bundle-file <PATH>` (see [../install/INSTALL.md](../install/INSTALL.md)).
  `--bundle <value>` still works but exposes the bundle in process listings.
- Linux enrolls as the service account, so the identity files belong to `ilios-agent`.
- Windows: an elevated `enroll` with the `ilios-agent` service installed gives the service account
  access to the state directory and `agent.key` (`crates/ilios-agent/src/secure_state.rs`). This
  path has not been run (needs Administrator); the `icacls ... /reset` step is kept so the
  inherited ACL from `service install` applies in any case.

- The secret is shown once; only its SHA-256 is stored.
- Token status is reported in this order of precedence: `revoked`, `used` (uses ≥ `max_uses`),
  `expired`, `active`.
- `DELETE /enrollment-tokens/{id}` revokes a token.

The agent can also enroll without a bundle:

```text
ilios-agent enroll --server <URL> --token <TOKEN> (--ca-fingerprint <SHA256> | --ca-file <PEM>) [--name <NAME>] [--force]
```

Enrollment failures seen by the agent:

- `invalid or expired enrollment token`
- `too many enrollment attempts, retry later`

Verified: pinned-CA enrollment of a Linux and a Windows agent against a Linux server, and of a
Windows agent against a Windows server.

### 3.3 Certificates and rotation

Each agent has a P-256 client certificate issued by the server's agent CA
(`crates/ilios-server/src/pki/`).

- Validity is the runtime setting `agents.certificate_days` (default 90, range 1–825). A change
  applies to certificates issued after it.
- The server flags renewal when less than one third of the lifetime remains. The agent then
  renews over the authenticated gRPC channel (`docs/status/pki.md`).
- The gRPC port (default `8444`) requires mutual TLS. The server refuses a connection with one of
  these messages (`crates/ilios-server/src/grpc/link.rs`):
  - `client certificate has been revoked`
  - `agent is disabled` (or another non-active status)
  - `unknown client certificate`
  - `client certificate does not match the registered identity`

The agent CA fingerprint is logged when the gRPC listener starts:
`agent gRPC listening on <addr> (TLS, agent CA <fingerprint>)`.

### 3.4 Disable, enable, revoke, delete

UI: **Agents** page and agent detail page. API: `crates/ilios-server/src/api/agents.rs`. All of
these need `agents:write`.

| Action | API | Effect |
|---|---|---|
| Rename / move | `PATCH /agents/{id}` with `{name?, system_id?}` | Moving to another system bumps the agent's config version, so the new system's configuration applies. |
| Disable | `POST /agents/{id}/disable` | Status `disabled`. The next gRPC call is refused; the identity is kept. |
| Enable | `POST /agents/{id}/enable` | Status `active` again. |
| Revoke | `POST /agents/{id}/revoke` | Status `revoked`, all certificates revoked. Permanent: the host must re-enroll. |
| Delete | `DELETE /agents/{id}` | Only for revoked agents. Otherwise 409 `agent_not_revoked` ("only revoked agents can be deleted; revoke it first"). |

Enable or disable on a revoked agent returns 409 `agent_revoked` ("the agent identity has been
revoked; it must re-enroll"). To reinstall an agent on a host whose identity was revoked, run
`enroll` again with a new token; `--force` replaces an existing local identity.

When a host whose agent is still `active` enrolls anew (`enroll --force`, or the Windows Setup
wizard with a pasted bundle), the agent tells the server and the previous entry becomes `revoked`
by itself, with the reason "replaced by agent …" on its certificate and an `agent.replace` entry in
the audit log. The revoked entry keeps its history; delete it when you no longer need it. If the
old entry stays `active` (the server could not be told, or the agent is older than this feature),
revoke it by hand.

### 3.5 Liveness

An agent is **online** when its status is `active` and its last contact is within the offline
threshold:

- The threshold is the setting `agents.offline_after_secs`.
- `0` (the default) means 3 × the heartbeat interval. With the default heartbeat of 30 s this is
  90 s.
- A server loop checks every 5 seconds. It logs `agent went offline` and publishes AgentOffline /
  AgentOnline events.
- The notification triggers `agent_offline` and `agent_online` follow what has been reported, which
  is stored: an agent that disappears while the server is down is reported after the start, and
  "back online" is sent only for an agent that was reported offline.
- Every outage that lasts is reported. After one was reported, the next one of the same computer is
  reported 15 minutes later at the earliest, and only if it is still away then, so that a computer
  that goes on and off does not send a message each time. The same goes for devices (syslog).
- After a start or a database outage the agents first get `agents.offline_grace_secs` (at least the
  offline threshold) to send a heartbeat.
- For a computer that is often switched off (a laptop), the switch **Often switched off** on the
  agent's page (API: `PATCH /agents/{id}` with `{"often_off": true}`) turns these notifications off.

Per-agent data is available on the agent detail page and through these endpoints:

- `GET /agents/{id}/config` returns the effective configuration;
- `GET /agents/{id}/software` returns the inventory;
- `GET /agents/{id}/metrics`.

### 3.6 Agent updates

UI: **Settings → Agent updates**, which also counts the computers that updated, wait, or need an
installation by hand. API: `/agent-updates` (`crates/ilios-server/src/api/agent_updates.rs`).

Publishing is reserved for administrators: uploading and deleting need `updates:manage`, which
only the `admin` role holds; listing needs `agents:read`. A published build runs on every matching
agent that accepts updates, so this is code execution on monitored hosts. In the UI, the upload and
delete controls are shown only to users with `updates:manage` (implemented; not yet verified in a
browser). Before an upload the console asks for the password again when the last confirmation is too
old. An API token can publish only when its scopes name `updates:manage`; a token without scopes cannot.

Trust chain: the server signs the SHA-256 of the file together with version, system, architecture and
package type (context `ILIOS-UPDATE-V2`; for agents up to 0.1.3 also
`"ILIOS-UPDATE-V1" || 0x00 || SHA-256(file)`) with an Ed25519 key
whose private half is stored in the database (`pki_authorities`, purpose `update_signing`) sealed
with the master key. Agents pin the public key at enrollment and verify before installing. Whoever
controls the database and the master key can therefore sign builds; on hosts where that is not
acceptable, set `[update] enabled = false` in `agent.toml`.

The server reads the version, system and architecture from the file where the format allows it
(Windows programs and RPM packages; for DEB, MSI and Linux programs the version in the file name) and
refuses an upload whose labels say something else. If the version cannot be found, the answer has a
`warning`. Every upload opens an incident of the system "ILIOS server" (section 12).

Upload with a multipart `POST /agent-updates`:

| Field | Values |
|---|---|
| `version` | letters, digits, `.`, `-`, `+`; max 64 |
| `os` | `windows` or `linux` |
| `arch` | lowercase letters, digits, `_`; max 16 |
| `package` | `msi`, `deb`, `rpm` or `binary` |
| `release_notes` | optional |
| `file` | the artifact; size limit `[http] max_upload_bytes` (default 512 MiB) |

The server hashes the file (SHA-256), signs it with its Ed25519 update key and stores it under
`<data_dir>/updates/`. Errors:

- 409 `already_exists`: the version/os/arch/package combination already exists;
- 413 `payload_too_large`: the file is over the size limit.

**An upload is offered immediately**, unless it is rolled out in stages (below). Every agent with a
matching os, arch and package type and an older version is offered the newest newer version at its
next heartbeat. Remove an update with `DELETE /agent-updates/{id}`.

Packages (`deb`, `rpm`, `msi`) are not offered to agents of 0.1.3 and older: there the installer runs inside
the service that the package restarts, and does not survive it. A rollout shows such computers as "by hand" with this
reason. Install the package there once yourself; later ones arrive through the server. `binary` builds are
offered to every version.

**Staged rollout.** Set `agents.update_rollout` to `staged` (**Settings → General**, "Who gets a new
agent version"), or choose **In stages** for one upload, and a build goes to a few computers first:

- Stages: an optional test group (chosen agents or a system), then 10 %, then 50 %, then all
  computers that can install the build. Computers that are online come first.
- The next stage begins by itself when the updated computers of the current one have worked for an
  hour. Computers that are switched off are not waited for once one computer of the stage has worked
  with the build; before that, up to 24 hours. One that went off in the middle of the update is
  waited for up to 45 minutes, because the update may be the reason.
- When the build has worked nowhere for 24 hours because all computers of the stage are off or do not
  take it, a `system_health` notification says for whom the rollout waits.
- The rollout stops, and nobody else is offered the build, when more than 10 % of the computers it
  reached undo or refuse the update, fail to install it, run more failed modules than before, or are
  not heard of for 45 minutes while the server was running. A computer marked as often switched off has
  three days to come back; until then the list says that it vanished. When two computers of a stage
  vanish in the update, both count at once. With few computers one failure is enough, also a false one
  from a computer that somebody else controls: look at it, then press **Continue**. You get a `system_health`
  notification with their names.
- **Settings → Agent updates** shows each open rollout: its stage, how many computers updated, and the
  computers with a problem and why. Administrators can press **Pause**, **Continue** or **Give up**
  there. **Offer in stages** starts a rollout for a build that is already in the list.
- Continue after a stop offers the build to the failed
  computers again; an agent that has undone a build does not install the same file again, so upload
  a corrected build instead. It is offered whatever became of the earlier one. The next stage begins only
  when the build has worked on a computer of the stage that failed.
- An agent that cannot download or start an update, for example because its folder is not writable,
  says so (`update_delayed`) and tries again with growing pauses. It counts as failed after about a
  quarter of an hour of attempts. Agents of 0.1.x do not say it; they count as failed when they still
  run the old version 24 hours after the download.
- A computer whose own configuration does not let the agent install the build (`update.enabled = false`,
  or an OS package without `allow_package_updates`) is shown as `manual`: install the build there by
  hand. It neither stops the rollout nor holds it up.

Agent side (`crates/ilios-agent/src/update.rs`):

- The download is resumable. The SHA-256 and the Ed25519 signature (which covers version, OS,
  architecture and package type) are checked against the update key pinned at enrollment. The
  privileged helper keeps its own copy of the key in `<state_dir>-helper`; after moving an agent to
  another server run `ilios-agent pin-update-key` as root / Administrator.
- A version older than the installed one is refused.
- A rejected artifact is deleted, reported as an `update_rejected` event, and not downloaded again
  for a day. After any other failure (the helper refuses it, the installer fails) the agent waits 5
  minutes, then twice as long each time, up to a day. The times are kept in `update-retry.json` in
  the state directory; delete the file and restart the agent to try again at once.
- `binary` updates replace the executable atomically, after the new file has been started once to
  print its version, which must be the announced one. The agent then exits with code 75 so the
  service manager restarts it.
- The previous executable is kept until the new version is confirmed: both processes have run for a
  minute and the server has answered. It is put back automatically when the new version fails at
  three starts in a row, when the main process does not report to the helper for 10 minutes, or when
  the server accepts connections for 30 minutes but no session comes about. A server that cannot be
  reached at all changes nothing. The agent reports `update_rolled_back` (severity high) and does
  not install the same file again; upload a corrected build. This covers `binary` updates only.
- Installers of `msi`, `deb` and `rpm` updates run outside the helper service (Linux: transient unit
  `ilios-agent-update`). The result is reported as `update_installed` or `update_failed`.
- `msi`, `deb` and `rpm` updates are installed only with `allow_package_updates = true` in
  `[update]` of `agent.toml`. Otherwise the agent reports `update {v} available — manual
  installation required ({pkg} package; set update.allow_package_updates = true to install
  automatically)`.
- `[update] enabled = false` turns updates off on that agent. Defaults: `enabled = true`,
  `allow_package_updates = false`, so only `binary` updates are installed automatically.

Status: implemented. A real update rollout through a service manager has not been verified
(service installation needs Administrator on Windows).

### 3.7 Agent command line for troubleshooting

`ilios-agent --help` lists these commands:

| Command | Purpose |
|---|---|
| `run [--service] [--privilege-mode single\|separated]` | run in the foreground |
| `helper [--service]` | privileged collector helper (separated mode) |
| `enroll ...` | see 3.2 |
| `status [--json]` | identity, connection, buffer and module health |
| `modules [--json]` | modules with manifests and a live capability probe |
| `collect --module <ID> [--seconds 10] [--settings <file.json>]` | run one collector locally and print events as JSON lines |
| `service install\|uninstall\|start\|stop` | manage the system service |
| `version` | version information |

- Configuration file: `--config`, or `ILIOS_AGENT_CONFIG`. The default is `/etc/ilios/agent.toml`
  or `%ProgramData%\ILIOS\agent\agent.toml`.
- Exit codes: 0 success, 1 error, 2 `collect` failure, 75 restart requested.

```bash
sudo ilios-agent status
sudo ilios-agent modules
sudo ilios-agent collect --module linux.auth --seconds 30
```

```powershell
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" status
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" modules
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" collect --module windows.eventlog --seconds 30
```

Module ids differ per platform; `ilios-agent modules` lists the ones present on the host.

`agent.toml` keys (`crates/ilios-agent/dist/agent.toml.example`):

| Key | Default |
|---|---|
| `server_url` | set by `enroll` |
| `state_dir` | `/var/lib/ilios-agent` / `%ProgramData%\ILIOS\agent\state` |
| `helper_state_dir` | `<state_dir>-helper` (writable by root / Administrators only) |
| `log_level` | `info` |
| `log_format` | `text` (or `json`) |
| `privilege_mode` | `single` (or `separated`) |
| `ipc_endpoint` | `/run/ilios-agent/helper.sock` / `\\.\pipe\ilios-agent-helper` |
| `agent_user` | `ilios-agent` |
| `helper_modules` | `[]` |
| `shutdown_timeout_secs` | 10 |
| `compression` | `true` |
| `[update] enabled` | `true` |
| `[update] allow_package_updates` | `false` |
| `[update] package` | `binary` |
| `[response] enabled`, `actions`, `server_addresses` | off, `[]`, `[]` (section 7.5; no environment variables) |

- Keys can be overridden with `ILIOS_AGENT_<KEY>` environment variables
  ([../status/agent-core.md](../status/agent-core.md)).
- `ILIOS_AGENT_LOG` sets a log filter.

### 3.8 Devices without an agent (syslog)

UI: **Agents → Devices without an agent**.

Routers, firewalls and NAS boxes can send their log to ILIOS. The messages become events like those
of agents: they can be searched, are checked by the rules and are deleted with the other events.

1. Open a listener in `server.toml`, for example

   ```toml
   [syslog]
   udp_bind = "0.0.0.0:5514"
   ```

   restart the server, and allow the port in the firewall of the server for your own network only.
   `tcp_bind` and `tls_bind` (with the certificate of the web UI) work the same way; prefer them when
   the device offers them. Ports below 1024 need an extra right on Linux, see the head of
   `ilios-server.service`.
2. Enter the server's address and this port as syslog or remote log target in the device.
3. The device now appears under **Unknown senders** (`GET /devices/unknown`). Its messages are
   dropped until you register it: click **Register** and choose a name and a system (`POST /devices`).

- **Silence:** with `silence_minutes` the notification triggers `agent_offline` and `agent_online`
  also report a device that has sent nothing for that long. Choose a time in which the device always
  writes something. Off by default.
- **Limits:** each device may send `max_per_minute` (6000) messages, all together `max_per_second`
  (2000, `server.toml`). What exceeds them is dropped, counted and shown in `/system/status`.
- **Recognised messages:** logins of OpenSSH, Dropbear, MikroTik and Synology and the firewall lines
  of Linux (netfilter), pfSense and OPNsense become login and firewall events, so that the rules for
  password guessing and port scans and the threat indicators apply. Everything else is stored as a log
  entry with its text. These formats were implemented from their documentation and tested with
  written samples, not with real devices.
- **Time:** the device's own time is used only when it names its time zone and is plausible;
  otherwise the time of arrival counts.
- **Forged messages:** anybody who can reach the UDP port can send messages under the address of a
  registered device. Treat events of devices as hints. Nothing automatic follows from them:
  incidents that consist only of device events get no automatic AI analysis, and an agent cannot be
  told to act on a device. With TCP or TLS a sender cannot pretend another address so easily; the
  devices do not prove who they are in either case.
- Passwords in messages are masked with the same patterns the agents use by default.

---

## 4. Agent configuration

Agent behaviour is configured centrally. `agent.toml` holds only local bootstrap settings.

### 4.1 Layering

Configuration has three scopes: `global`, `system` and `agent`. The more specific scope wins
(`crates/ilios-server/src/agents/config.rs`).

- **Module configs**: `PUT /module-configs` with
  `{scope_type: global|system|agent, scope_id, module_id, enabled, settings}`.
  - `enabled` comes from the most specific scope that sets it.
  - `settings` are deep-merged across scopes over the module manifest's defaults. The result is
    validated against the manifest's JSON Schema. On failure the response is 422 with
    `details.fields.settings`.
  - Settings for a module id the server has no manifest for are stored with `validated: false`.
  - The response includes `agents_affected`.
- **Agent policies**: `PUT /agent-policies` with `{scope_type, scope_id, policy}`;
  `DELETE /agent-policies/{id}`. Policies are deep-merged in scope order. **Arrays replace**
  rather than merge.

Every change bumps the `config_version` of the affected non-revoked agents. Agents see the new
version in the heartbeat response, fetch the configuration (GetConfig) and apply it without a
restart.

`GET /agents/{id}/config` shows `{config, source_scope, profile, policy_scopes, applied_version}`.
Compare `applied_version` with the server's version to see whether the agent picked the change
up. The catalog of agent modules and their schemas is at `GET /module-catalog`.

### 4.2 Agent policy keys

| Key | Default | Range |
|---|---|---|
| `heartbeat_interval_secs` | 30 | 5–3600 |
| `batch_max_events` | 500 | 1–10000, not above the setting `ingest.max_batch_events` |
| `batch_max_delay_ms` | 2000 | 100–600000 |
| `buffer_max_mb` | 512 | 16–65536 |
| `privacy` | see 4.3 | |

The agent buffers events on disk up to `buffer_max_mb` while the server is unreachable and
redelivers them later. This offline buffering and redelivery is verified.

### 4.3 Privacy settings

The `privacy` object (`crates/ilios-core/src/agent.rs` `PrivacyPolicy`) is applied **on the agent**
before events leave the host (`crates/ilios-agent/src/privacy.rs`).

| Key | Default | Effect |
|---|---|---|
| `collect_cmdline` | `true` | `false` removes `process.cmdline`, `process.parent_cmdline` and `auth.command` |
| `collect_raw` | `false` | keep the raw source record |
| `collect_usernames` | `true` | `false` replaces `actor.user`, `process.user`, `auth.user`, `auth.target_user`, `file.owner` and `service.account` with `anon:<16 hex>` (salted SHA-256; the salt is per agent) |
| `redact_patterns` | the 3 patterns of 0.1.3 | Your own patterns. Common forms of passwords, tokens and keys are replaced in any case ([list](../architecture/EVENT_VOCABULARY.md)); what is recognised grows with the version of the agent, not with this setting. Regexes, case-insensitive, at most 100. Matches are replaced with `[REDACTED]` in the message, command lines, raw record and all string fields. |
| `max_field_len` | 8192 | 64–1048576 |

Example policy for one system:

```json
{
  "scope_type": "system",
  "scope_id": "6f1c2a6e-0000-4000-8000-000000000001",
  "policy": {
    "heartbeat_interval_secs": 60,
    "privacy": { "collect_usernames": false, "collect_cmdline": true }
  }
}
```

Disabling command lines or usernames reduces what detection rules can match. Many built-in rules
use `process.cmdline` or `auth.user`.

### 4.4 Helper placement (privilege separation)

With `privilege_mode = "separated"`:

- The agent runs as `agent_user`.
- Modules that need elevated rights run in the `ilios-agent helper` process (root / LocalSystem).
  The two communicate over `ipc_endpoint`.
- Placement is decided from the permissions in each module's manifest. `helper_modules` in
  `agent.toml` forces additional modules into the helper.

`single` runs everything in one process. Details: [../status/agent-core.md](../status/agent-core.md).

Status: running the Windows service in either mode needs Administrator and has not been verified.

### 4.5 Collection profiles

A profile is a ready-made choice of what computers report, for all computers, a system or one agent
(contents in `crates/ilios-server/src/agents/profiles.rs`).

UI: **Modules → Collection profiles**. Choose whom the profile is for, then the profile; the page lists
what would change and which settings of your own stay. Nothing happens before **Apply the profile**.
API: `/collection-profiles`.


| Profile | Compared with the defaults |
|---|---|
| `workstation` | metrics every 5 minutes, connections looked at every 10 to 15 seconds, journal from priority notice, no containers |
| `server` | also database logs and the search for secrets in files; keeps up to 1024 MB while the server is unreachable |
| `minimal` | no processes, connections, file, registry, container and configuration changes; journal from priority warning; metrics every 5 minutes. Rules that need the missing data cannot fire |
| `custom` | no profile, the default |

- With the API, look at `POST /collection-profiles/diff` before applying: it shows every value that changes, for how
  many computers, and which individual settings stay.
- Individual module settings and policies always win over a profile, also global ones over the
  profile of a single agent. The page **Modules** stores only the fields you change; the switch of the
  module is always stored with them and then no longer follows a profile.
- Of several profiles only the most specific one counts, as a whole.
- An applied profile stays as it was after a server upgrade. When the new version has a changed
  one, the page and `newer_version` say so; apply it again to get it.

---

## 5. Detection

Detection is deterministic and runs on the server. Built-in and custom rules use the same YAML
language (`crates/ilios-detect`). Threat intelligence, behaviour analytics and vulnerability
matching add further detections. Each rule detection either opens or updates an incident, or is
suppressed.

UI: **Detection Rules** page (`/rules`), with the tabs Rules, Suppressions, Threat indicators and
Vulnerabilities. The rule editor is at `/rules/new` and `/rules/{id}`.

### 5.1 Rule language reference

Source: rustdoc of `crates/ilios-detect/src/lib.rs`, `rule.rs` and `cond.rs`.

**Top-level keys**

| Key | Notes |
|---|---|
| `id` | `[a-z0-9][a-z0-9._-]*`, at most 96 characters |
| `name`, `description` | |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `category` | free text, e.g. `credential_access` |
| `os` | `windows`, `linux` or `any` |
| `mitre`, `tags` | lists |
| `enabled` | |
| `confidence` | 0–1, default 0.7 |
| `title`, `summary`, `potential_impact`, `recommended_response` | templates (see below) |
| `false_positives`, `references`, `author` | |
| `group_by` | fields that separate incidents |
| `detect` | exactly one of `match`, `threshold`, `sequence`, `absence` |
| `tests` | embedded tests; they must pass for the rule to be accepted |

**Field paths**

- Top-level: `id`, `ts`, `observed_at`, `agent_id`, `system_id`, `os`, `host`, `module`,
  `category`, `action`, `outcome`, `severity`, `message`, `tags`, `raw`.
- Sections: `actor.*`, `process.*`, `file.*`, `network.*`, `auth.*`, `service.*`, `registry.*`,
  `source.*`.
- `fields.<key>`: a literal dotted key is tried first.

The event vocabulary is in [../architecture/EVENT_VOCABULARY.md](../architecture/EVENT_VOCABULARY.md).

**Conditions**

- A mapping is an AND of its keys. A list of conditions is also an AND.
- `any:`, `all:` and `not:` combine conditions.
- A key is written `path[|transform][|operator][|cs]`. A list value means "any of these values".

| Operators | |
|---|---|
| equality | `equals` (alias `eq`, `is`; the default), `in` |
| substring | `contains`, `contains_any`, `contains_all`, `startswith` (`starts_with`), `endswith` (`ends_with`) |
| pattern | `regex` (`re`), `glob` |
| network | `cidr` |
| numeric | `gt`, `gte`, `lt`, `lte` |
| presence | `exists` |

| Transforms | |
|---|---|
| `len` (`length`) | string or list length |
| `entropy` | Shannon entropy of the string |
| `basename` | last path component |

Matching is case-insensitive unless `|cs` is appended.

**Detect kinds**

| Kind | Keys | Semantics |
|---|---|---|
| `match` | condition | one event |
| `threshold` | `where`, `group_by`, `count`, `window`, `distinct`, `cooldown` (default = window), `across_hosts` | `count` matching events (or `count` distinct values of `distinct`) per group within `window`. Fires once, then re-reports at doubling milestones. |
| `sequence` | `window`, `by`, `across_hosts`, `cooldown`, `steps` (2–16 entries with `name`, `where`, `count`, `by`) | ordered steps within `window`, correlated by `by` |
| `absence` | `trigger`, `expected`, `within`, `by` | `trigger` seen and no `expected` within `within` |

**Templates.** `{{field.path}}` inserts event values. These context names are also available:

- `count`, `threshold`, `window`
- `distinct_field`, `distinct_count`, `distinct_sample`
- `group`, `first_ts`, `last_ts`
- `steps`, `within`
- `rule.id`, `rule.name`

**Incident grouping.** Detections with the same group key (`rule:<id>:<hash of group_by values>`)
update one live incident.

**Embedded tests.** Each entry of `tests` has:

- `name`;
- `expect`: the number of detections;
- `events`: each with optional `repeat`, `every`, `increment`, `at` and `ts`.

`POST /rules`, `PUT /rules/{id}` and `POST /rules/validate` run the tests. A failing test rejects
the rule with `embedded test "<name>" expected N detection(s), got M`. The rule source is limited
to 1 MiB.

### 5.2 Examples from the built-in pack

**Match** (`crates/ilios-detect/rules/builtin/windows/windows-powershell-encoded.yml`, excerpt).
This rule produced a real incident on a Windows host in the verified Windows run.

```yaml
id: windows-powershell-encoded
name: PowerShell with encoded command
severity: medium
category: execution
os: windows
mitre: [T1059.001, T1027]
confidence: 0.6
title: "Encoded PowerShell command on {{host}}"
summary: "{{process.user}} ran: {{process.cmdline}} (parent {{process.parent_name}})"
detect:
  match:
    any:
      - category: process
        action: process_start
        process.name|basename: [powershell.exe, pwsh.exe, powershell_ise.exe]
        process.cmdline|regex: '\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[a-z0-9+/=]{16,}'
      - category: process
        action: script_execution
        tags: encoded_command
```

**Threshold** (`common/auth-bruteforce-source.yml`, excerpt with one of its tests):

```yaml
id: auth-bruteforce-source
severity: high
title: "Brute force: {{count}} failed logins from {{auth.src_ip}} on {{host}}"
detect:
  threshold:
    where:
      category: authentication
      action: login_failed
      auth.src_ip|cidr: [0.0.0.0/0, "::/0"]
      not:
        auth.src_ip|cidr: [127.0.0.0/8, "::1/128"]
    group_by: [auth.src_ip]
    count: 10
    window: 5m
tests:
  - name: twelve SSH failures from one address fire once
    expect: 1
    events:
      - category: authentication
        action: login_failed
        outcome: failure
        auth: {user: root, service: sshd, src_ip: 203.0.113.50}
        repeat: 12
```

**Sequence** (`common/auth-success-after-failures.yml`, excerpt):

```yaml
detect:
  sequence:
    window: 15m
    by: [auth.user, auth.src_ip]
    steps:
      - name: failures
        where: {category: authentication, action: login_failed}
        count: 5
      - name: success
        where: {category: authentication, action: login_success}
```

**Absence** (`common/agent-stopped-not-restarted.yml`, excerpt):

```yaml
detect:
  absence:
    trigger: {category: agent, action: agent_stop}
    expected: {category: agent, action: agent_start}
    within: 15m
```

### 5.3 Built-in rules (62)

Location: `crates/ilios-detect/rules/builtin/`. All are `match` rules unless marked otherwise.

**Common (31)**

| Rule id | Severity |
|---|---|
| `account-privileged-group-add` | high |
| `account-user-created` | low |
| `agent-buffer-overflow` | medium |
| `agent-module-failures` (threshold) | medium |
| `agent-stopped-not-restarted` (absence) | high |
| `agent-tamper-command` | high |
| `app-health-check-failing` (threshold) | medium |
| `app-restart-loop` (threshold) | medium |
| `audit-policy-changed` | medium |
| `auth-account-lockout-burst` (threshold) | medium |
| `auth-bruteforce-source` (threshold) | high |
| `auth-password-spray` (threshold) | high |
| `auth-success-after-failures` (sequence) | high |
| `config-drift-critical-file` | high |
| `container-docker-socket-mount` | high |
| `container-privileged` | high |
| `db-bulk-read` | medium |
| `db-destructive-schema-change` | high |
| `db-login-failure-burst` (threshold) | high |
| `db-privilege-change` | medium |
| `db-sql-injection` | high |
| `disk-almost-full` (above the limit of `agent.metrics`, 90 %) | medium |
| `disk-full` (99 %) | high |
| `dns-suspicious-query` | medium |
| `firewall-disabled` | high |
| `ilios-secret-access` | critical |
| `log-cleared` | high |
| `malware-detected` | high |
| `network-outbound-suspicious-port` | medium |
| `network-port-scan` (threshold) | medium |
| `secret-exposed` | medium |

**Linux (17)**

| Rule id | Severity |
|---|---|
| `linux-authorized-keys-modified` | medium |
| `linux-base64-to-shell` | high |
| `linux-credential-file-access` | high |
| `linux-cron-modified` | medium |
| `linux-data-exfiltration` | medium |
| `linux-download-pipe-shell` | high |
| `linux-exec-from-tmp` | medium |
| `linux-history-tampering` | medium |
| `linux-kernel-module-load` | medium |
| `linux-ld-preload` | high |
| `linux-new-suid-binary` | high |
| `linux-process-injection` | high |
| `linux-reverse-shell` | critical |
| `linux-ssh-root-login` | medium |
| `linux-sudo-root-shell` | low |
| `linux-sudoers-modified` | high |
| `linux-uid0-account` | critical |

**Windows (14)**

| Rule id | Severity |
|---|---|
| `windows-amsi-bypass` | high |
| `windows-credential-dumping` | critical |
| `windows-defender-disabled` | high |
| `windows-defender-exclusion` | high |
| `windows-lolbin-certutil` | high |
| `windows-lolbin-proxy-execution` | high |
| `windows-office-spawns-shell` | high |
| `windows-powershell-download-cradle` | high |
| `windows-powershell-encoded` | medium |
| `windows-rdp-logon-public-ip` | high |
| `windows-run-key-persistence` | medium |
| `windows-scheduled-task-suspicious` | high |
| `windows-service-install-suspicious-path` | high |
| `windows-shadow-copy-deletion` | critical |

Some rules depend on event sources that need Administrator or are not implemented on Windows,
such as the Security log and ETW (`windows.etw` is not implemented). Those rules cannot fire
until the source delivers events. See [../status/platform-windows.md](../status/platform-windows.md)
and [../status/collectors.md](../status/collectors.md).

### 5.4 Managing rules

API: `crates/ilios-server/src/api/rules.rs`. Every change hot-reloads the engine; the state of
unchanged rules is kept.

| Action | API | Notes |
|---|---|---|
| Create | `POST /rules` with `{yaml}` | 409 `already_exists` for a duplicate id |
| Edit | `PUT /rules/{id}` with `{yaml}` | The YAML `id` must equal the path id. The current enabled flag is kept. Editing a built-in marks it `overridden`. |
| Enable / disable | `POST /rules/{id}/enable`, `POST /rules/{id}/disable` | |
| Reset a built-in | `POST /rules/{id}/reset` | Restores the pack version. A custom rule gives 409 `not_builtin`. |
| Delete | `DELETE /rules/{id}` | A built-in gives 409 `builtin_rule` ("built-in rules cannot be deleted; disable or override them instead") |
| Validate | `POST /rules/validate` | syntax, semantics and embedded tests |
| Engine statistics | `GET /pipeline/stats` | loaded and rejected rules, indicators, suppressions, module switches |

**Sigma rules** can be imported (`crates/ilios-detect/src/sigma.rs`). UI: **Detection Rules → Import
Sigma rules**, up to 500 files at once.

1. Drop the files on the page or paste a rule (`POST /rules/sigma/preview`). It shows each converted rule and, for a rule that
   cannot be converted, every part that has no counterpart here.
2. Import the rules you want (`POST /rules/sigma/import`). They are stored as drafts, which means
   switched off.
3. Test a draft against stored events (section 5.5) and enable it.

- Translated are the categories `process_creation`, `network_connection`, `file_event`,
  `file_delete`, `dns_query`, `registry_*`, on Windows also `ps_script` and the categories only
  Sysmon supplies (such as `image_load`), the Windows logs the agents read (such as `security`), and
  the messages of `sshd`, `su` and `login` on Linux.
- Not translated are counting and time windows, correlation rules, encodings (`base64`, `wide`),
  comparisons of two fields, placeholders and regular expressions with look-around. Such a rule is
  refused as a whole.
- Many Windows rules look at fields that only Sysmon records. They are converted, and a note says so.
- Mind the licence of the rules. Author, references and the Sigma id are kept in the converted rule.

### 5.5 Testing a rule against stored events (dry run)

`POST /rules/test` with either `yaml` or `rule_id`. Optional fields:

- the time window: `range`, or `from` and `to` (default: the last 24 hours);
- `system_id`, `agent_id`;
- `limit`.

Limits:

- The window must not exceed the setting `rules.test_max_range_days` (default 7, max 30).
- The **newest** `limit` events in the window are scanned, newest first. `limit` is capped by
  `rules.test_max_events` (default 50000). Older events in the window are not scanned when the cap
  is reached; `truncated` is then true.
- The run times out after 60 seconds: 408 `timeout`.
- At most 1000 detections are returned.
- Response fields: `events_scanned`, `events_unreadable`, `truncated`, `limit`, `from`, `to`,
  `duration_ms`, `detection_count`, `detections`.

A dry run does not create detections or incidents. Threshold and sequence state comes only from
the scanned events.

### 5.6 Suppressions

UI: **Detection Rules → Suppressions**. API: `/suppressions` (`crates/ilios-server/src/api/suppressions.rs`).

Body fields:

- `name`, `reason`, `enabled`
- `rule_id`, `system_id`, `agent_id`
- `conditions` (at most 50)
- `expires_at`

How conditions match (`crates/ilios-detect/src/suppress.rs`):

- A key starting with `detection.` matches the detection itself.
- Any other key is an event path. All event conditions must hold on the same linked event.
- Values are case-insensitive. `*` and `?` turn a value into a glob.

A suppressed detection is still stored, with `suppressed = true`. It does not open or update an
incident.

Alerts about ILIOS itself (`ilios.self.*`: attacks on logins, new administrators, published agent
builds, a damaged audit log) are never suppressed, nor held back by a maintenance window.

### 5.7 Threat intelligence

UI: **Detection Rules → Threat indicators**. API: `/threat-indicators` (`crates/ilios-server/src/api/threat_intel.rs`).

- Kinds: `ip`, `cidr`, `domain`, `url`, `sha256`, `process_name`, `file_path`.
- Create one indicator with `{kind, value, severity (default high), source (default "manual"),
  description, expires_at, enabled}`. The same kind + value + source gives 409 `already_exists`.
- Bulk import with `{kind, source, severity?, description?, expires_at?, values}`:
  - one value per line;
  - empty lines and lines starting with `#` are skipped;
  - at most 100000 lines;
  - the response reports a result per line.

Example (bulk import from a file):

```bash
jq -Rs '{kind:"ip", source:"blocklist-2026-12", values:.}' blocklist.txt |
  curl -s -H "Authorization: Bearer $ILIOS_API_TOKEN" -H 'Content-Type: application/json' \
       -d @- https://ilios.example.org:8443/api/v1/threat-indicators/import
```

```powershell
$body = @{ kind = 'ip'; source = 'blocklist-2026-12'; values = (Get-Content -Raw blocklist.txt) } | ConvertTo-Json
Invoke-RestMethod -Method Post -Headers @{ Authorization = "Bearer $env:ILIOS_API_TOKEN" } -ContentType 'application/json' `
  -Body $body -Uri https://ilios.example.org:8443/api/v1/threat-indicators/import
```

**Threat lists** are downloaded by the server on a schedule. None is set up after installation.
UI: **Detection Rules → Threat lists**.

1. Choose **Add a list**. The page (`GET /threat-lists/suggestions`) names a few well-known free lists with their licence
   terms. Check that the terms allow your use. Any other text or CSV list of addresses, domains or
   SHA-256 hashes works too, also one on a server of your own.
2. Choose **Check the list** (`POST /threat-lists/preview`). The answer shows how many entries were found, some
   examples, and what would be left out.
3. Choose **Add and switch on** (`POST /threat-lists` with `"enabled": true`). The first download
   starts at once.

What the server takes care of:

- Entries that have left the list are removed; entries you switched off by hand stay off.
- Private addresses, the server's own address and very large networks are never imported.
- When a download fails, or a list suddenly arrives empty or loses more than half of its entries,
  the stored entries stay and `/system/status` (component `downloads`) reports it. If the short list
  is right, open the list and choose **Accept the shorter list** (`POST /threat-lists/{id}/run` with
  `{"accept_shrink": true}`).
- After `keep_days` (14) without a successful download the entries are no longer matched, because
  old addresses belong to somebody else.
- One download may have 64 MiB and `max_entries` (200000) entries; all lists together one million.
- Addresses in your own network are contacted only while `notifications.allow_private_addresses`
  is on; link-local and cloud metadata addresses never.

A list tells the operator of its server that you use it, and from which address. Lists of addresses
can contain errors: watch the detections of a new list for some days before you act on them.

### 5.8 Behaviour analytics

The server runs six behaviour analyzers (`crates/ilios-detect/src/behavior.rs`):

- `first_seen_process`
- `new_login_source`
- `new_listening_port`
- `new_outbound_destination`
- `unusual_login_hours`
- `volume_spike`

Each entity learns a baseline for 7 days before it can alert. Baselines are saved every
`pipeline.behavior_persist_secs` (default 300).

Switches:

- `pipeline.behavior_enabled` turns behaviour analytics off. It takes effect after a server
  restart.
- Switching off the module `detect.behavior` (section 10) discards behaviour detections
  immediately, while baselines keep learning.

There are no per-analyzer settings on the server; the defaults of `BehaviorConfig` are used.

### 5.9 Vulnerabilities (OSV)

UI: **Detection Rules → Vulnerabilities**.

- Import advisories in OSV JSON (one object or an array) with
  `POST /vulnerabilities/advisories/import` (`rules:write`).
- Advisories are matched against the software inventory that agents report.
- Findings are listed with `GET /vulnerabilities/findings`. Set their status with
  `PATCH /vulnerabilities/findings/{id}` and `{status: open|accepted|fixed}`.
- Packages of Debian, Ubuntu, AlmaLinux and Rocky Linux are compared only with advisories for the
  release the agent runs on. Matching limits are listed in [../status/detect.md](../status/detect.md).

**Automatic synchronisation** is off after installation. To let the server fetch advisories:

1. On the page **Vulnerabilities** choose the distributions you run; those of your enrolled computers
   are chosen already. Then **Switch on** (`PUT /vulnerabilities/sync` with
   `{"enabled": true, "ecosystems": ["Debian"]}`). `GET /vulnerabilities/sync` lists the names;
   those with `in_inventory` can match something the agents report.
2. The first run downloads the whole archive of each ecosystem into the data directory, up to 2 GiB,
   and deletes it afterwards. Later runs (every 24 hours by default) fetch only what changed.
3. The result per ecosystem is on the same page (`GET /vulnerabilities/sync`); failures also appear in
   `/system/status` (component `downloads`).

Without internet access, set `base_url` to a mirror in your own network. The server sends no
inventory anywhere: it downloads complete lists and compares them itself.

### 5.10 Maintenance windows

A maintenance window holds back notifications during planned work, once or every week, for all
computers, a system or one agent. Weekly windows keep their local time when the clocks change.

UI: **Notifications → Maintenance**, button **Plan maintenance**; the pages of a system and of an agent
have the same button. It needs `rules:write`. API: `/maintenance-windows`.
While a window is in progress, **Overview**, **Incidents** and **Notifications** say so at the top, to
everyone with `rules:read`.

- Detections and incidents are stored as always. Only the notifications about incidents and about
  computers going offline wait.
- When it ends, each channel gets one message with the incidents and silent computers that its policies
  would have reported. Nothing is sent when nothing was held back. A computer that is still silent is
  then reported as offline.
- Critical incidents are never held back, unless the window has `hold_critical`. Incidents about ILIOS
  itself (section 12) and `system_health` always go out.
- What counts is the time of the notification: events that an agent delivers after the window, about
  things that happened during it, notify as usual.

---

## 6. Incidents

UI: **Incidents** page and incident detail page (timeline, evidence, AI panel, remediation
panel). API: `crates/ilios-server/src/api/incidents.rs`, `crates/ilios-server/src/pipeline/incidents.rs`.

**Statuses**

- `open`, `investigating`, `contained`, `resolved`, `closed`, `false_positive`.
- `open`, `investigating` and `contained` are *live*. A new detection with the same group key
  updates the live incident instead of creating a new one.
- An incident can be addressed by UUID, by reference (`INC-000042`) or by number (`42`) on every
  `/incidents/{id}/...` route.

**Workflow**

| Step | API |
|---|---|
| List and filter | `GET /incidents` (`status`, `severity_min`, `system_id`, `agent_id`, `assignee_id`, `unassigned`, `category`, `source`, `rule_id`, `q`, `range`/`from`/`to`, `sort`, `order`) |
| Create manually | `POST /incidents` with `{title, description, severity, system_id, agent_id?, category, event_ids, tags}` |
| Triage: assign, change status/severity, edit | `PATCH /incidents/{id}` (`status`, `severity`, `assignee_id`, `title`, `description`, `tags`, `resolution`, `category`) |
| Comment | `POST /incidents/{id}/comments` with `{text}` |
| Record a decision | `POST /incidents/{id}/decisions` with `{decision, note}` |
| Merge | `POST /incidents/{id}/merge` with `{into_id}` |
| Evidence | `GET /incidents/{id}/events`, `/detections`, `/timeline` |
| Metrics | `GET /incidents/stats` (counts, MTTA, MTTR; see [../status/server-pipeline.md](../status/server-pipeline.md)) |

- **Decisions** are `true_positive`, `false_positive`, `benign`, `accepted_risk` or `escalate`.
  A decision is recorded on the timeline and in the audit log; it does **not** change the status.
  Set the status separately.
- **Merge:**
  - The source's detections move to the target, and event snapshots are combined up to the cap.
  - The target's severity becomes the higher of the two.
  - The source is closed with the resolution `Merged into INC-…`.
  - A merged incident is final: changing its status or resolution, or merging another incident
    into it, gives 409 `incident_merged`; a second merge of the same source gives 409
    `already_merged`. Comments, decisions and other fields stay editable. Merging into itself
    gives 422.
- **Assignee:** only enabled users whose role has `incidents:write` (admin, operator, analyst) can
  be assigned; anything else gives 422. `GET /users/assignable` (permission `incidents:write`)
  lists them with `id`, `username` and `display_name` only; the UI's assignee control uses it.
- **Reopening** a closed incident while another live incident has the same group key gives
  409 `live_incident_exists`.
- Each incident keeps at most `pipeline.incident_max_linked_events` (default 500) event
  snapshots. Snapshots stay after the source event partitions are dropped by retention.

---

## 7. Remediation

Remediation in ILIOS is **proposal → human approval → execution**:

- There is no automatic remediation.
- There is no general command channel to agents. Three host actions can be ordered from an agent;
  they are off by default (section 7.5).
- Actions marked `manual` are tracked operator tasks with instructions. The `server` actions
  are carried out by ILIOS itself (`crates/ilios-server/src/pipeline/remediation.rs`).

### 7.1 Action catalog (16)

`GET /remediation/catalog` returns the catalog with JSON Schemas for `params`. All actions apply
to Windows and Linux.

| Action | Executor | Risk | Needs | Parameters |
|---|---|---|---|---|
| `disable_agent` | server | medium | agent | none |
| `revoke_agent` | server | high | agent | `reason?` |
| `create_suppression` | server | low | | `name` (required), `reason`, `rule_id`, `system_id`, `agent_id`, `conditions`, `expires_in_hours` |
| `add_threat_indicator` | server | low | | `kind`, `value` (required), `severity`, `description`, `expires_in_hours` |
| `mark_false_positive` | server | low | incident | `note?` |
| `isolate_host` | manual | high | agent | `allow` (up to 20 entries) |
| `kill_process` | manual | medium | agent | `pid` or `process_name` |
| `disable_user_account` | manual | medium | agent | `username` |
| `block_ip` | manual | medium | agent | `ip`, `direction` (`inbound`, `outbound`, `both`) |
| `stop_service` | manual | medium | agent | `service_name` |
| `quarantine_file` | manual | medium | agent | `path` |
| `rotate_credentials` | manual | low | | `account`, `scope?` |
| `collect_forensics` | manual | low | agent | `artifacts` (`memory`, `processes`, `network`, `logs`, `persistence`, `disk`) |
| `agent_isolate_host` | agent | high | agent | `hours` (1 to 72, default 4) |
| `agent_release_host` | agent | low | agent | none |
| `agent_stop_process` | agent | high | agent | `event_id` (an event that names the process) |

For actions that need an agent, `agent_id` defaults to the incident's agent.

### 7.2 Policies

UI: **Settings → Remediation**. API: `GET /remediation/policies`; `PUT /remediation/policies/{action}`
(`settings:write`) with `{enabled?, require_approval?, allow_ai_proposal?, max_auto_severity?}`.

Initial state:

| Field | Server actions | Manual actions | Host actions (`agent`) |
|---|---|---|---|
| `enabled` | `false` | `true` | `true` (section 7.5 describes their locks) |
| `require_approval` | `true` | `true` | `true` |
| `allow_ai_proposal` | `true` | `true` | `false`, cannot be changed |

Enable a server action explicitly before it can be approved.

`require_approval: false` is rejected with 422 ("automatic remediation is not supported in this
version; every action requires approval"). A non-null `max_auto_severity` is also rejected.

### 7.3 Flow

1. **Propose:** `POST /incidents/{id}/remediations` with `{action_type, agent_id?, params, rationale}`
   (`remediation:propose`). AI analysis can also propose actions when `allow_ai_proposal` is true.
   A proposal for a disabled action is stored as `blocked_by_policy`.
2. **Decide:** `POST /remediations/{id}/approve` or `/reject`, with an optional `{note}`
   (`remediation:approve`, admin only).
   - Parameters and policy are re-checked at decision time.
   - Possible errors: 409 `blocked_by_policy`, 409 `invalid_state`, 409 `expired`,
     409 `self_approval_forbidden` (see 7.4).
   - Approval is the only way to reach `approved`/`executing`; no policy can skip it.
3. **Execute:**
   - Server actions run immediately after approval. Statuses: `executing`, then `succeeded` or
     `failed`.
   - Manual actions become a task (`task_status` `pending`) with OS-specific instructions. The
     operator who carried it out records the outcome with `POST /remediations/{id}/result` and
     `{status: succeeded|failed, note}`. This works only for manual actions (409 `not_manual`)
     in the right state (409 `invalid_state`).
4. **Expiry:** undecided proposals expire after `remediation.proposal_expiry_hours` (default 72).
   The incident timeline then shows `Remediation proposal {at} expired without a decision`.

### 7.4 Four-eyes rule

The setting `remediation.require_distinct_approver` (default `true`) stops a user from approving a
remediation they proposed themselves:

- `approve` on one's own proposal returns 409 `self_approval_forbidden` and is recorded in the audit
  log as `remediation.approve` with outcome denied. The proposal stays `proposed`.
- Rejecting one's own proposal is allowed.
- Proposals made by AI analysis or by rules are not affected.
- Changing the setting needs `settings:write` (admin only): `PUT /settings/remediation.require_distinct_approver`
  with `{"value": false}`. Switching it off needs a confirmed session. The change is audited. `GET /remediation/settings`
  (`remediation:read`) returns `require_distinct_approver`, `proposal_expiry_hours` and `host_actions`.
- In the UI, **Approve** is disabled for one's own proposal, with an explanation (implemented; not
  yet verified in a browser).

Only `admin` holds `remediation:approve`. A site with a single administrator must either create a
second administrator account for approvals or turn the setting off; the first-run setup in the
browser asks about this. The rule does not stop one
person who holds two accounts, or an administrator who creates a second account or turns the
setting off; each of those steps is in the audit log.

### 7.5 Host actions: isolate a computer, stop a process

An agent can isolate its computer, end the isolation and stop one process. Nothing else can be
ordered, and nothing happens without a person's approval. All of this has to be done first:

1. On the server: `PUT /settings/remediation.host_actions` with `{"value": true}` (admin, in a
   confirmed session: password and code, passkey or login provider).
2. On each computer where it is wanted, as administrator, in `agent.toml`. Change the lines that are
   already there: a section that is in the file twice is an error, and the agent then does not start.
   `privilege_mode` stands above the first `[section]`; `[response]` is added at the end only when the
   file has none yet (lines that start with `#` do not count).

   ```toml
   privilege_mode = "separated"

   [response]
   enabled = true
   actions = ["isolate_host", "release_host", "stop_process"]
   ```

   Save the file and run `ilios-agent response check` as root / Administrator **before** the restart.
   It reads the file and reports a mistake in it. Restart both services only when the file has no
   error; until then the check says that they need the restart. Then run it again. It does two things:

   - It looks up the address of the server and stores it for the helper. On many Linux systems the
     helper cannot do that itself, because it has no network access. Until the check has run,
     `isolate_host` is shown as unavailable there.
   - It asks the running helper what would work and shows its answer, without doing anything. When
     the helper does not answer, it says so.

   Linux needs the package `nftables`. When no address is found, name it in `server_addresses`.
   After enrolling with another server run `ilios-agent pin-update-key`; it looks the new address up
   as well.

   **When the server gets another address, run `ilios-agent response check` again.** With an old
   address nothing worse happens than an isolation that fails: the agent does not reach the server,
   and the isolation is lifted after 2 minutes.
3. A user proposes the action (`POST /agents/{id}/response`, or for an incident), and **another
   user** approves it in a confirmed session (section 7.4).

The agent gets the order with its next heartbeat. An order that is not carried out within 15 minutes
expires.

**Isolation.** Only the ILIOS server, DNS, DHCP and loopback stay reachable; remote desktop, SSH and file
shares do not. It ends:

- at the end of the time (1 to 72 hours), also without the server and after a restart (when the clock was
  set back in between, a restart makes it that much longer; set back to before its start, it ends);
- with `agent_release_host`;
- on the computer with `ilios-agent response release`, as administrator;
- after 2 minutes when the agent cannot reach the server through it; the order then counts as failed, and
  an earlier isolation that was in force goes on until its own end;
- when `[response]` is switched off and the services are restarted.

On Windows it also ends while the service `ilios-agent-helper` is stopped, and it is set up again when
that starts. On Linux the kernel keeps it when the helper stops. If `response release` fails there because
the helper does not answer, restart that service: `Restart-Service ilios-agent-helper -Force`.

**After an update from 0.1.3 or older on Linux** isolating can be shown as unavailable with a "network
namespace of its own": the update replaced the program but not its service units. Run
`sudo ilios-agent service install` on the computer, see
[UPGRADE.md](../install/UPGRADE.md#agents-of-013-or-older).

**The computer of the ILIOS server is not isolated.** That would cut off the console and all other agents
for hours. The helper refuses it, and the console shows the reason, when an address of the server is
one of this computer. It cannot see this when the server is reached at an address that is not one of this
computer. Do not allow `isolate_host` on the computer of the server in these cases:

- The server is behind a reverse proxy, a load balancer or a port forwarding on another machine. The
  proxy loses its connection to the server as well, so the isolation should be lifted after 2 minutes;
  until then nobody reaches the server.
- The server runs in a container or a virtual machine on this computer and the agent uses the address
  of that container or machine. Here the isolation stays until its end.

**Stopping a process.** The process has to be the one of the event: same pid, start time and executable.
The agent refuses processes of the operating system, of logon sessions and of ILIOS.

Isolating and stopping a process are refused while the agent is being updated. Every step is in the
audit log, on the timeline of the incident and sent to policies with the trigger `system_health`.

UI: the switch is under **Settings → Remediation**, *Let agents act on their computers*. The page of a
computer has the section *Isolate this computer, stop a process*: it says what is still missing, with the
lines for `agent.toml` to copy, and lists the latest orders with their result. **Isolate this computer** asks
for the hours and a reason; while the computer is isolated a banner shows the end and offers **End the
isolation**. **Stop this process** is on an event that names a process with its pid, start time and program.
Each of these only proposes; the approval is under **Incidents → Approvals**, where the dialog names the
computer, the action and the time or the process. What became of an order is on the page of the computer,
in the incident and under *Recently decided* on the Approvals page.

Try it on a computer you can reach at its console before you rely on it. On Windows the isolation has
been written against the documentation of the Windows Filtering Platform and has not been run yet.

All statuses: `proposed`, `blocked_by_policy`, `approved`, `rejected`, `executing`, `succeeded`,
`failed`, `expired`.

---

## 8. AI analysis (optional)

AI is optional and **off by default** (`ai.enabled = false`). Detection, incidents and remediation
work without it.

AI output is advisory:

- Models have no tools.
- The output never changes incident status, severity, assignment or closing.
- The output may fill `ai_summary`, `potential_impact` and `recommended_response` (only while
  empty or still holding earlier AI text) and move `confidence` by at most ±0.15
  (`crates/ilios-server/src/ai_service/worker.rs`).

Status: AI behaviour is verified against mock providers and an OpenAI-compatible stand-in server. One real
local model was run end to end (qwen2.5:1.5b on Ollama 0.40.25, 2026-12-19): the pipeline held, the answers of
a model that small were poor and often rejected as `invalid_output`. No cloud LLM and no larger local model
has been tested ([../status/ai.md](../status/ai.md), [../status/server-ai-notify.md](../status/server-ai-notify.md)).

UI: **AI** (`/ai`, with the panels Policy, Task routing and Recent analyses) and
**AI → Providers** (`/ai/providers`). The incident detail page has an AI panel.

### 8.1 Providers and models

API: `/ai/providers` (`crates/ilios-server/src/api/ai.rs`, `crates/ilios-ai/src/config.rs`).

| `kind` | Default base URL | API key | Local by default |
|---|---|---|---|
| `openai` | `https://api.openai.com/v1` | required | no |
| `anthropic` | `https://api.anthropic.com/v1` | required | no |
| `openrouter` | `https://openrouter.ai/api/v1` | required | no |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta` | required | no |
| `ollama` | `http://127.0.0.1:11434` | no | yes |
| `lmstudio` | `http://127.0.0.1:1234/v1` | no | yes |
| `vllm` | `http://127.0.0.1:8000/v1` | no | yes |
| `localai` | `http://127.0.0.1:8080/v1` | no | yes |
| `openai_compatible` | none, `base_url` required | optional | no |
| `custom` | none, `base_url` required | optional | no |

**Context size and Ollama.** A prompt is sized for the model's `context_tokens` (8192 when the model record
has none) and ILIOS sends that number to Ollama as `num_ctx` with every request; the provider setting
`num_ctx` overrides it. Ollama allocates the window per request and cuts a longer prompt **without an error**,
and its own default can be as small as 4096 tokens, so set `context_tokens` to what the model and the machine
can really hold: a larger window costs memory on the model server. An incident prompt needs about 2 000 to
6 500 tokens plus 1 500 for the answer; with an 8 000-token window the largest incidents are close to the
limit, 16 000 or more leaves room. Other local servers (LM Studio, vLLM, LocalAI) take their context size from
their own configuration, which must be at least `context_tokens`.

**Provider body** (`POST /ai/providers`, `PATCH /ai/providers/{id}`):

| Field | Notes |
|---|---|
| `name` | unique, 1–128 characters |
| `kind` | from the table above |
| `base_url` | |
| `api_key` | `""` clears the stored key |
| `is_local` | accepted only for an address inside your network (see below) |
| `trusted_endpoint` | administrator override for `is_local`; needs `ai:egress` |
| `enabled` | |
| `timeout_secs` | 1–600 |
| `max_retries` | 0–10 |
| `extra_headers` | at most 20 |
| `settings` | JSON object, at most 16 KiB |

API keys and extra headers are stored encrypted. Reads return only `has_api_key` and
`extra_header_names`.

**Local providers** (`crates/ilios-server/src/ai_service/locality.rs`). A provider counts as local
(the `local` data policy applies and it may be used in local-only mode) only when:

- its base URL host is a loopback, RFC 1918 (10/8, 172.16/12, 192.168/16), CGNAT
  (100.64.0.0/10) or IPv6 ULA (fc00::/7) address, or a host name that
  resolves **only** to such addresses; and
- it is not a hosted kind (`openai`, `anthropic`, `openrouter`, `gemini`) on its default endpoint
  (never local, cannot be trusted either).

The check runs when the provider is saved (a refused `is_local` is a 422 on the field `is_local`)
and again before every request. If it fails at send time, nothing is sent and the run is recorded
as `blocked_by_policy` with the reason. A local provider's HTTP client connects only to addresses
that pass the same filter and does not use a proxy.

`trusted_endpoint = true` is an administrator's assertion (`ai:egress`) that an endpoint outside
those ranges is local, for example an internal service reached through a public address. It skips
the address check. It is reset to `false` when a user without `ai:egress` changes the provider's
`base_url`; every change is audited. In the UI the trusted badge and toggle are shown only to users
with `ai:egress` (seen in a browser as an administrator; not checked as an operator).

**Addresses.** Link-local addresses and the metadata services of clouds are refused for every
provider. A provider in your own network that is not marked local can only be added by an
administrator (`ai:egress`); one added by an operator may reach public addresses only. For Ollama or
another server of your own, add the provider as an administrator and mark it local. Errors show the
HTTP status and a short code, not the text the provider answered (that is in the server log at level
`debug`).

**Custom adapter settings** (`crates/ilios-ai/src/provider/custom.rs`):

- `request_template` (with the placeholders `{{model}}`, `{{system}}`, `{{prompt}}`,
  `{{temperature}}`, `{{max_tokens}}`, `{{messages}}`);
- `response_text_pointer`;
- optional `prompt_tokens_pointer` / `completion_tokens_pointer`;
- `api_key_header` / `api_key_prefix`;
- `models_url` (on the same scheme, host and port as the base URL), `models_pointer`, `model_id_field`;
- `test_model`.

Changing the scheme, host or port of the base URL (or `api_key_header`) needs the API key and the
extra headers again: a stored key is never sent to a server it was not entered for. The same holds
for the secrets of notification channels.

Other provider operations:

- `POST /ai/providers/{id}/test` runs a connection test.
- `POST /ai/providers/{id}/refresh-models` fetches the model list.
- Models can also be added by hand: `POST /ai/models` with
  `{provider_id, model, display_name, context_tokens, max_output_tokens, enabled}`.

### 8.2 Task routing

Tasks:

- `classification`, `investigation`
- `verification`
- `correlation`, `risk_assessment`, `false_positive`
- `explanation`, `recommendation`
- `report`

Configure each task with `PUT /ai/routes/{task}` and `{enabled, model_id, fallback_model_ids,
temperature, max_output_tokens}`. The router tries the primary model, then the fallbacks. A
failing provider is skipped by a circuit breaker.

- Automatic analysis uses `investigation` when it is routed, otherwise `classification`. Only these
  two tasks update incident fields; other tasks are stored and shown on the timeline.
- `report` is used for the optional narrative in reports (section 11).

### 8.3 Policy

API: `GET /ai/policy`, `PUT /ai/policy` (`ai:write`; changing `local_only` or any `external.*` /
`local.*` data-policy field additionally needs `ai:egress`, otherwise 403 `forbidden` naming the
fields). The same rule applies to `PATCH /modules/ai.analysis`. In the UI these controls are
read-only without `ai:egress` (verified in a browser as an operator). The same values are the
settings of the `ai.analysis` module and are stored as `ai.*` settings (`crates/ilios-server/src/ai_service/policy.rs`).

| Setting | Default | Meaning |
|---|---|---|
| `ai.enabled` | `false` | master switch |
| `ai.local_only` | `false` | never contact providers that are not local by the address rule (or trusted by an administrator) |
| `ai.auto_analyze_min_severity` | `high` | lowest incident severity analysed automatically (`never` disables; in the API `null` means `never`) |
| `ai.verify_min_severity` | `high` | lowest severity whose analysis is verified by a second model |
| `ai.verify_with_different_model` | `true` | verification must use another model |
| `ai.max_events_per_prompt` | 50 | 1–500 |
| `ai.daily_token_budget` | 0 (unlimited) | estimated tokens per day; `null` in the API is stored as 0 |

Automatic analysis also requires the module `ai.analysis` to be enabled and a usable
`investigation` or `classification` route.

### 8.4 Data policy

Two data policies apply: one for providers marked local and one for all others (`external`).
Disallowed values are replaced by stable pseudonyms such as `user_1`. Secrets matching the
redaction rules are always removed.

| Setting | external default | local default |
|---|---|---|
| `allow_cmdline` | `false` | `true` |
| `allow_usernames` | `false` | `true` |
| `allow_ips` | `false` | `true` |
| `allow_hostnames` | `false` | `true` |
| `allow_file_paths` | `false` | `true` |
| `allow_raw` | `false` | `false` |

Keys are `ai.external.<name>` and `ai.local.<name>`. In `PUT /ai/policy` they are set through the
`external` and `local` sub-objects.

### 8.5 Running and verifying analyses

- Manual run: `POST /incidents/{id}/analyze` with `{task?, model_id?}` (`ai:analyze`).
- Errors:
  - 409 `ai_disabled`;
  - 409 `no_route`;
  - 409 `local_only_mode` (the chosen model is not local while `ai.local_only` is on);
  - 503 `queue_full`.
- Results: `GET /incidents/{id}/analyses`, `GET /ai/analyses`.
- The answer must be one JSON object that passes schema checks. One repair attempt is made; after
  that the run fails with `invalid_output`.
- Verification runs when the incident's severity reaches `ai.verify_min_severity` and a
  `verification` route exists. The incident's `ai_status` becomes `verified` or `disputed`.

Known limits (from [../status/ai.md](../status/ai.md)):

- token counts are estimated as characters / 3;
- the default context is 8192 tokens;
- no streaming;
- the evidence selection keeps the first, last and highest-severity events;
- prompt-injection phrasing in telemetry is flagged (`meta.injection`), not removed;
- the daily budget is implemented, not verified.

---

## 9. Notifications

UI: **Notifications** page (`/notifications`), with the tabs Channels, Policies, Summary, Maintenance and Delivery log. API:
`/notifications/*` (`crates/ilios-server/src/api/notifications.rs`, `crates/ilios-notify`).

Status: delivery for all eight kinds is verified against mock services only. No real chat or
mail service has been tested ([../status/notify.md](../status/notify.md)).

### 9.1 Channels

`POST /notifications/channels` with `{name, kind, enabled, config}`.

- `GET /notifications/channel-kinds` returns each kind's JSON Schema.
- Secret fields are masked as `********` on read. Sending `********` back in a PATCH keeps the
  stored value.
- A stored SMTP password belongs to host, port and `security`; change one of them and you have to
  enter it again.
- `POST /notifications/channels/{id}/test` sends a test message.
- Channels never contact link-local or cloud metadata addresses. Set
  `notifications.allow_private_addresses` to false if no channel is in your own network.

| Kind | Fields (required in bold, secret marked *s*) |
|---|---|
| `telegram` | **`bot_token`** *s*, **`chat_id`**, `message_thread_id`, `silent_low_severity` (default true), `api_base_url` (default `https://api.telegram.org`), `tls_ca_pem` |
| `discord` | **`webhook_url`** *s*, `username`, `avatar_url`, `thread_id` |
| `slack` | `mode` (`webhook` default, or `bot`), `webhook_url` *s* (webhook mode), `bot_token` *s* and `channel` (bot mode), `api_base_url` (default `https://slack.com/api`) |
| `matrix` | **`homeserver_url`**, **`access_token`** *s*, **`room_id`** (an internal id such as `!AbCdEf:example.org`), `msgtype` (`m.text` default, or `m.notice`), `tls_ca_pem` |
| `smtp` | **`host`**, `port` (587), `security` (`starttls` default, `tls`, `none`), `username`, `password` *s*, **`from`**, **`to`** (list), `reply_to`, `subject_prefix` (`[ILIOS]`), `helo_name` (`localhost`), `allow_insecure_auth` (false), `tls_ca_pem` |
| `gotify` | **`server_url`**, **`app_token`** *s*, `tls_ca_pem` |
| `ntfy` | `server_url` (default `https://ntfy.sh`), **`topic`**, `access_token` *s*, or `username` + `password` *s*, `tls_ca_pem` |
| `webhook` | **`url`**, `method` (`POST` default, `PUT`, `PATCH`), `headers` (secret map), `secret` *s* (HMAC-SHA256 signing), `signature_header` (`X-Ilios-Signature`, value `sha256=<hex>`), `timestamp_header` (`X-Ilios-Timestamp`), `content_type` (`application/json`), `body_template`, `tls_ca_pem` |

- `tls_ca_pem`: when set, **only** these CA certificates are trusted for the channel, instead of
  the system trust store.
- `smtp` with several recipients: one that the mail server refuses does not keep the message from the
  others. An address refused for now (4xx) is tried again within the same delivery, without those who
  have the message, and then with growing pauses for `notifications.retry_hours`. The delivery fails only
  when nobody was accepted. While addresses are refused for good, **System status** names the channel. Refused addresses are in the
  answer to the channel test, in the server log and in the delivery log, where the message counts as `sent`.
- A public ntfy topic can be read by anyone who knows its name.

### 9.2 Policies and triggers

A policy routes triggers to channels. Create it with `POST /notifications/policies`:

| Field | Default | Range / values |
|---|---|---|
| `name`, `enabled` | | |
| `triggers` | | see below |
| `min_severity` | | |
| `system_ids` | empty = all | |
| `categories` | empty = all | |
| `channel_ids` | | |
| `throttle_window_secs` | 300 | 0–86400 |
| `throttle_max` | 10 | 0–10000 |
| `dedup_window_secs` | 900 | 0–604800 |

Triggers (`crates/ilios-notify/src/model.rs`):

- `incident_created`
- `incident_escalated`
- `incident_status_changed`
- `incident_ai_analyzed`
- `agent_offline`
- `agent_online`
- `remediation_pending`
- `system_health`

`min_severity` ranks incidents and what follows from them. It does not apply to `agent_offline` and
`system_health`: a policy that names them gets them. Use `system_ids` to follow only some computers.
A policy with `categories` never sends messages about computers, and one with `system_ids` or
`categories` never sends `system_health`; the policy dialog warns about both.

`system_health` is sent when a component of the server itself (section 14) has needed attention for
a minute, and when it has recovered.

A new installation has the policy "Important alerts" (new incidents from medium severity,
escalations, offline agents, system health). It has no channel: create one and add it to the policy.
Upgraded installations keep the policies they have.

**Throttling:**

- At most `throttle_max` messages per channel per sliding window of `throttle_window_secs`.
- Alerts of critical severity, computers going offline and `system_health` have `throttle_max` messages
  of their own in each window, so many small alerts cannot hold them back.
- Excess alerts are counted and later sent as one digest ("Alerts suppressed"), which names the five
  most severe ones.
- `0` in either field disables throttling.

**Deduplication:**

- A repeat notification for the same channel, incident and trigger within `dedup_window_secs` is
  held back, unless the severity rose. Changes of the status, recurrences and computers going
  offline or coming back are news each time and are never held back as a repeat.
- `0` disables deduplication.

The state of both is stored in the database and survives a restart.

**Summary.** **Notifications → Summary** (`PUT /summary`) turns on a daily or weekly message to the
channels you choose, at an hour of your time zone: new and open incidents with the most important ones by name, silent computers,
components of ILIOS that need attention, pending agent updates, and the number of new incidents in the
previous period. When there is nothing to report it says "all quiet", so a missing summary is a
warning sign. If the server was off at that hour, the summary is sent once after the start.
**Send now** (`POST /summary/send`) sends one
at once.

### 9.3 Deep links

Set `notifications.public_base_url` (for example `https://ilios.example.org:8443`) to include links
of the form `<public_base_url>/incidents/<id>` in messages. When the setting is empty, messages
contain no links; the Notifications page then shows a notice, and an administrator can save the
address in use there with one click.

### 9.4 Delivery log

`GET /notifications/deliveries` lists every outcome. Filters: `status`, `channel_id`,
`incident_id`, `trigger`, `from`, `to`.

UI: **Notifications → Delivery log**, which calls `queued` "Being sent" or, after a failed attempt,
"Will be tried again".

| Status | Meaning |
|---|---|
| `queued` | not sent yet; with `attempts` above 0 the channel did not accept it and it is tried again, at growing intervals up to 30 minutes, for `notifications.retry_hours` |
| `sent` | delivered |
| `failed` | given up: the retries ran out, or the channel refused the message for good |
| `throttled` | held back by throttling |
| `deduplicated` | held back by deduplication |

Each dispatch also adds a `notification` entry to the incident timeline, and another one when a later
attempt settles it. Notifications survive a restart. If the server crashes at the moment of sending,
a message can arrive twice.

---

## 10. Modules and plugins

UI: **Modules** page; server modules, plugins and trusted signers are under its **Advanced** tab. API: `/modules` (`crates/ilios-server/src/api/modules.rs`). The module
contract and plugin authoring are documented in [../modules/MODULE_CONTRACT.md](../modules/MODULE_CONTRACT.md)
and [../modules/PLUGIN_DEVELOPMENT.md](../modules/PLUGIN_DEVELOPMENT.md).

### 10.1 Built-in modules

| Module | Switchable | Notes |
|---|---|---|
| `core.server` | no | 409 `cannot_disable` ("the server core module cannot be disabled") |
| `detect.rules` | yes | the rule set is empty while off |
| `detect.behavior` | yes | behaviour detections are discarded while off; baselines keep learning |
| `detect.threat_intel` | yes | the indicator set is empty while off |
| `detect.vuln` | yes | no matching while off; a full re-match runs when it is switched on again |
| other pipeline modules (for example `core.incidents`, `core.remediation`) | no | 409 `toggle_not_supported` |
| `ai.analysis` | yes | its settings are the AI policy (section 8.3) |
| `ai.*`, `notify.*` | yes | switches honoured by the AI and notification services |

- Detection module switches apply without a restart. Verified for `detect.rules` and
  `detect.threat_intel`; the `detect.behavior` and `detect.vuln` switches are implemented, not
  verified ([../status/server-pipeline.md](../status/server-pipeline.md)).
- `GET /modules` returns `toggle_supported`, computed by the same check as `PATCH`
  (`toggle_refusal` in `crates/ilios-server/src/api/modules.rs`): `false` only for `core.server`,
  `core.incidents` and `core.remediation`. The Modules page shows a switch only where it is `true`.
- Settings of built-ins other than `ai.analysis` are rejected with 409 `settings_not_supported`.
  Use `/settings`, `/ai` or `/notifications` instead.

### 10.2 Plugins

- Install with a multipart `POST /modules/install` (`file` field).
- Plugins are always installed **disabled**.
- A plugin can be enabled only when its package signature verifies against a trusted signer. Add
  signers with `POST /modules/signers` and `{name, public_key}` (base64 Ed25519; `pki:manage`).
  Remove them with `DELETE /modules/signers/{id}`.

Errors:

| Code | Meaning |
|---|---|
| 409 `already_installed` | delete the plugin first to replace it |
| 409 `id_reserved` | the plugin uses a built-in module id |
| 409 `dependencies_disabled` | enable the required modules first |
| 409 `required_by_enabled` | other enabled modules depend on this one |
| 409 `builtin_module` | built-in modules cannot be deleted |
| 409 `plugin_init_failed` | the plugin rejected its settings |

A detection plugin runs in a WebAssembly sandbox. A plugin that keeps failing is disabled
automatically. Status: see [../status/plugin.md](../status/plugin.md).

---

## 11. Reports

UI: **Reports** page and report view. API: `/reports` (`crates/ilios-server/src/api/reports.rs`).

`POST /reports` (`reports:write`) with `{kind, title?, params, use_ai, audience?}`:

| `kind` | Required params | Default period |
|---|---|---|
| `incident` | `params.incident_id` | |
| `system_summary` | `params.system_id` | 7 days |
| `security_overview` | `params.system_id` optional | 7 days |
| `compliance_audit` (needs `audit:read`, also to read it: it lists accounts and audit figures) | | 30 days |

- The period is set with `params.range`, or `params.from` and `params.to`. It is limited to 366
  days.
- Reports are generated synchronously as Markdown from database facts only.
- With `use_ai: true`, and when the AI policy and a `report` route allow it, an AI narrative is
  appended in a separate, clearly labelled section that names the model. The factual sections
  never depend on AI.
- Read a report with `GET /reports/{id}`; `?download=1` returns it as a file download.
- Delete with `DELETE /reports/{id}`: your own reports, or any as an administrator.

---

## 12. Audit log

UI: **Audit** page (`audit:read`). API: `crates/ilios-server/src/api/audit.rs`, `crates/ilios-server/src/audit.rs`.

Security-relevant changes are appended to a hash-chained audit log. Each entry stores the hash of
the previous one, and the hashes are keyed with a secret derived from the server master key, so
someone who can only write to the database cannot recompute the chain after changing an entry
(details and limits: `docs/security/SECURITY.md`). Examples:

- logins;
- user, setting, rule, policy, agent and module changes;
- remediation decisions.

`GET /audit` filters:

| Filter | Matching |
|---|---|
| `actor` | name substring or exact id |
| `actor_type` | |
| `action` | exact, or a prefix such as `auth` that matches `auth.*` |
| `target_type`, `target_id` | |
| `outcome` | `success`, `failure` or `denied` |
| time | `range`, or `from` and `to` |

`GET /audit/verify` recomputes the whole chain and returns `{ok, entries, first_broken_id, tail}`. When
`ok` is false, either `first_broken_id` is the first entry whose hash does not match, or `tail` is
`truncated` (the newest entries are missing) or `invalid_mark`. Investigate that as possible tampering
with the database. The only harmless reason is a restored backup; confirm it with
`ilios-server admin accept-audit-tail` (see [../install/BACKUP_RESTORE.md](../install/BACKUP_RESTORE.md)).

**Attacks on ILIOS itself.** Some events open an incident of the system "ILIOS server", which is
created with the first of them, so your notification policies apply: a locked account, many failed
logins, a reset second factor, a new administrator, a published agent update, and an audit log that
does not verify (also checked by itself at the start and every hour for missing newest entries). A
policy limited to certain systems does not include this one until you add it. The detection rule ids
start with `ilios.self.`.

```bash
curl -s -H "Authorization: Bearer $ILIOS_API_TOKEN" https://ilios.example.org:8443/api/v1/audit/verify
```

```powershell
Invoke-RestMethod -Headers @{ Authorization = "Bearer $env:ILIOS_API_TOKEN" } -Uri https://ilios.example.org:8443/api/v1/audit/verify
```

The server does not prune the audit log.

---

## 13. Retention and settings reference

### 13.1 Retention

A daily task applies retention, first one minute after start
(`crates/ilios-server/src/db/maintenance.rs`). Its steps are independent; when one fails, the run is
repeated every hour until it succeeds:

| Data | Kept for |
|---|---|
| Events | `retention.events_days` (whole daily partitions are dropped) |
| Metric samples | `retention.metrics_days` |
| Expired or revoked sessions | removed 7 days after expiry or revocation |
| History of maintenance windows, reports about failed agent updates | 90 days |

These are kept unless you set a number of days (0, the default, keeps them):

| Data | Setting |
|---|---|
| Resolved, closed and false-positive incidents with timeline, event snapshots, detections and AI analyses | `retention.closed_incidents_days` |
| Detections without an incident | `retention.detections_days` |
| Notification deliveries | `retention.deliveries_days` |
| AI analyses of incidents that are no longer open | `retention.ai_analyses_days` |
| Timeline entries of incidents that are no longer open | `retention.incident_timeline_days` |
| Software versions a computer no longer reports | `retention.software_versions_days` |

The server never prunes the audit log and reports.

Plan database capacity accordingly. Backups: [../install/BACKUP_RESTORE.md](../install/BACKUP_RESTORE.md).

### 13.2 Runtime settings

Runtime settings are stored in the database and changed without a restart (unless noted):

- UI: **Settings → General**. It shows the everyday settings; **Show expert settings** or a search
  shows the rest. `monitoring.*` is under **Settings → System status**.
- API: `GET /settings`, `PUT /settings/{key}` with `{value}`.
- The server refreshes its in-memory copy every 30 seconds.
- An invalid value gives 422 on `value`.
- Security, remediation, monitoring, notification, retention and AI egress settings cannot be changed
  with an API token (section 2.3).

| Key | Default | Range | Meaning |
|---|---|---|---|
| `retention.events_days` | `[retention]` in server.toml (30) | 1–3650 | event retention |
| `retention.metrics_days` | `[retention]` in server.toml (14) | 1–3650 | metric retention |
| `security.require_mfa_for_admins` | `[security]` in server.toml (false) | bool | restrict admins without MFA |
| `agents.offline_after_secs` | 0 | 0–86400 | offline threshold; 0 = 3 × heartbeat |
| `agents.offline_grace_secs` | 120 | 0–86400 | time for heartbeats after a start or database outage before agents are reported offline |
| `agents.update_rollout` | `all_at_once` | `all_at_once`, `staged` | how a new agent build is offered when the upload does not say, see section 3.6 |
| `agents.certificate_days` | 90 | 1–825 | agent certificate validity |
| `enrollment.default_expiry_hours` | 24 | 1–8760 | default enrollment token lifetime |
| `events.default_range_hours` | 24 | 1–8760 | default window of `/events` |
| `ingest.max_event_bytes` | 262144 | 1024–4194304 | larger events are rejected |
| `ingest.max_future_skew_secs` | 300 | 0–86400 | event timestamps further in the future are clamped |
| `ingest.max_batch_events` | 5000 | 1–100000 | events per agent batch |
| `ui.instance_name` | `ILIOS` | ≤ 64 chars | shown in the UI and as the TOTP issuer |
| `events.search_indexes` | true | bool | indexes for the event search on past days (needs disk space) |
| `retention.*_days` | 0 | 0–36500 | optional retention, see section 13.1 |
| `pipeline.max_queue_events` | 500000 | 1000–50000000 | events waiting for detection in memory; more wait in the database |
| `pipeline.max_queue_mb` | 256 | 8–65536 | the same limit by size |
| `pipeline.backlog_max_hours` | 168 | 1–8760 | older events waiting in the database are given up (stored, not evaluated) |
| `pipeline.backlog_max_events` | 5000000 | 10000–1000000000 | events that may wait in the database |
| `pipeline.recurrence_notify_hours` | 24 | 0–8760 | a live incident detected again after this quiet time is notified again; 0 = never |
| `pipeline.tick_secs` | 30 | 5–600 | detection clock tick (windows, absence) |
| `pipeline.incident_max_linked_events` | 500 | 10–100000 | event snapshots per incident |
| `pipeline.behavior_enabled` | true | bool | behaviour analytics; **restart required** |
| `pipeline.behavior_persist_secs` | 300 | 30–86400 | baseline save interval |
| `rules.test_max_events` | 50000 | 100–1000000 | dry-run event cap |
| `rules.test_max_range_days` | 7 | 1–30 | dry-run window cap |
| `remediation.host_actions` | `false` | boolean | allow orders to agents (section 7.5); changing it needs a confirmed session |
| `remediation.proposal_expiry_hours` | 72 | 1–8760 | undecided proposals expire |
| `notifications.allow_private_addresses` | true | bool | channels, threat lists and the advisory synchronisation may use loopback and private addresses |
| `notifications.public_base_url` | empty | ≤ 256 chars | address people open ILIOS under: links in notifications, passkeys (section 2.4), login provider (section 2.5). Changing the host name makes existing passkeys unusable |
| `notifications.retry_hours` | 24 | 0–168 | how long a delivery is tried again; 0 = only at once |
| `monitoring.heartbeat_url` | empty | http(s) URL | external monitor, see section 14 |
| `monitoring.min_free_disk_mb` | 2048 | 0–100000000 | free space of the data directory below which the server reports a problem; 0 = never |
| `ai.*` | see section 8.3 and 8.4 | | AI policy |

Sources: `crates/ilios-server/src/settings.rs`, `pipeline/mod.rs`, `ai_service/policy.rs`,
`notify_service/`, `db/maintenance.rs`, `system_status.rs`.

### 13.3 server.toml

Static configuration is read at start.

- Location: `-c`, or `ILIOS_CONFIG`. The default is `/etc/ilios/server.toml` or
  `%ProgramData%\ILIOS\server\server.toml`.
- Any key can be overridden with `ILIOS_<SECTION>__<KEY>`.
- `ilios-server config example` prints a full example.
- `ilios-server config check` validates a file.

| Section | Keys (defaults) |
|---|---|
| `[server]` | `data_dir` (`/var/lib/ilios` / `%ProgramData%\ILIOS\server\data`), `hostnames` (`["localhost"]`), `public_grpc_url` (`https://localhost:8444`, must start with `https://`) |
| `[database]` | connection settings, `max_connections` (20; two fifths are reserved for events, detection and notifications, the rest serves the API and the UI), `connect_timeout_secs` (10) |
| `[http]` | `bind` (`0.0.0.0:8443`), `tls` (`internal`, `files`, `off`), `static_dir` (`web/dist`), `trusted_proxies`, `max_body_bytes` (2 MiB), `max_upload_bytes` (512 MiB), `request_timeout_secs` (30), `max_connections` (2048), `max_connections_per_client` (256, does not apply to `trusted_proxies`) |
| `[grpc]` | `bind` (`0.0.0.0:8444`), `max_connections` (8192), `max_connections_per_client` (1024; raise it when more agents than that share one address behind NAT) |
| `[security]` | `login_max_failures` (5), `login_lockout_minutes` (15), `session_idle_minutes` (30), `session_absolute_hours` (12), `rate_limit_per_minute` (600), `auth_rate_limit_per_minute` (20), `require_mfa_for_admins` (initial value of the runtime setting) |
| `[retention]` | `events_days` (30), `metrics_days` (14); initial values of the runtime settings |
| `[syslog]` | `udp_bind`, `tcp_bind`, `tls_bind` (all empty = off), `max_per_second` (2000), see section 3.8 |
| `[telemetry]` | `otlp_endpoint`: must stay empty (section 14) |
| `[logging]` | `level` (`info`), `format` (`text` or `json`) |

See [../install/INSTALL.md](../install/INSTALL.md) for the full file and TLS options.

---

## 14. Health and monitoring

`/health` and `/health/ready` are served both at the server root and under `/api/v1`, without
authentication and without audit entries. Unmatched paths below `/health` or `/api` return 404
(never the UI). The other endpoints in the table are under `/api/v1`.

| Endpoint | Auth | Response |
|---|---|---|
| `GET /health` | none | `{"status":"ok","version":"<version>"}`. Liveness: the process answers. |
| `GET /health/ready` | none | `{"status":"ok"\|"unavailable","database":bool,"migrated":bool}`. 200 when the database is reachable and all migrations are applied, otherwise 503. |
| `GET /system/status` | `dashboard:read` | state of the server's components: database, detection (backlog, lag), notifications, retention, disk space, certificates, background tasks, scheduled downloads, syslog intake |
| `GET /pipeline/stats` | `rules:read` | queue, rules, indicators, suppressions, module switches |
| Modules page / `GET /modules` | `modules:read` | health of built-in modules, computed from live data (for example `notify.<kind>` is degraded when the latest delivery of an enabled channel failed) |
| Dashboard | `dashboard:read` | overview counters |

UI: **Settings → System status** shows the state of each component and what to do about a problem;
the Overview names a component only while it needs attention.

Use `/api/v1/health/ready` for load balancer and orchestration probes:

```bash
curl -fsS https://ilios.example.org:8443/api/v1/health/ready
```

```powershell
Invoke-RestMethod -Uri https://ilios.example.org:8443/api/v1/health/ready
```

On the server host itself, `ilios-server healthcheck` probes `/health/ready` without `curl` and
without disabling certificate checks:

```bash
sudo runuser -u ilios -- ilios-server --config /etc/ilios/server.toml healthcheck --timeout-secs 5
```

```powershell
& "$env:ProgramFiles\ILIOS\ilios-server.exe" --config "$env:ProgramData\ILIOS\server\server.toml" healthcheck
```

It loads the configuration like `run`, connects to `http.bind` (`0.0.0.0` / `::` become the
loopback address), and with TLS trusts only the server's own configured certificate
(`<data_dir>/tls/server.crt` for `http.tls = "internal"`, `http.cert_file` for `"files"`). It
prints `ready` and exits 0 only on HTTP 200 with status `ok`; otherwise it prints one line with the
reason on stderr and exits 1. `--timeout-secs` defaults to 5. It must run as an account that can
read the certificate file.

- **Logs:** `[logging] level` and `format`. Use `json` for log shippers. On Linux the service logs
  go to the systemd journal (`journalctl -u ilios-server`, unit `deploy/systemd/ilios-server.service`).
  On Windows the service is named `ilios-server`.
- **OpenTelemetry export is not implemented.** A non-empty `[telemetry] otlp_endpoint` makes
  configuration validation fail with `telemetry.otlp_endpoint: OpenTelemetry export is not
  implemented in this version; leave it empty`.
- When events arrive faster than they are evaluated, they wait in the database and are caught up
  later. `/system/status` shows the backlog and reports it when the oldest event waits longer than
  10 minutes.
- **Notification channels:** `/system/status` reports every enabled channel whose latest message did
  not arrive, until one arrives. Send a test message after a repair.
- **One server per database:** a second `ilios-server` on the same database waits a minute for the
  first one to end and then stops with `another ILIOS server uses this database`. A server that loses
  the connection to the database goes on; only if another server has taken its place meanwhile does it
  end. `ilios-server admin` and `migrate` work beside a running server.
- **External monitor:** ILIOS cannot report its own death. Set `monitoring.heartbeat_url`
  (**Settings → System status**) to an address of a monitoring service that raises the alarm when requests stop ("dead man's switch").
  The server requests it with GET every minute while no component has failed. This is outgoing
  traffic to a place you choose; the request carries no data. An address in the own network works
  as well.
- **Background tasks** that fail are restarted. When one fails six times within ten minutes, the
  server ends with an error so that systemd or the Windows service manager starts it afresh.

---

## 15. Troubleshooting

Where the logs are:

- Server on Linux (systemd): `journalctl -u ilios-server`. Docker: `docker compose logs server`.
- Server as a Windows service: stdout is discarded, so set `[logging] file` in `server.toml`
  (see [../install/INSTALL.md](../install/INSTALL.md#6-server-native-windows)); otherwise there
  are no server logs.
- Agent on Linux: `journalctl -u ilios-agent -u ilios-agent-helper`.
- Agent as a Windows service: `%ProgramData%\ILIOS\agent\logs\agent.log`; the privileged helper:
  `%ProgramData%\ILIOS\agent\state-helper\logs\helper.log`, readable by administrators only
  (rotated at 10 MiB, one old file kept; no Event Log).

Messages below are quoted from the code.

| Symptom / message | Where | Cause and fix |
|---|---|---|
| `UI not built. The REST API is available under /api/v1.` | browser, `https://<host>:8443/` | `[http] static_dir` does not contain the built web UI. Point it at the installed UI directory or build `web/`. |
| 423 `account_locked` | login | Wait for `Retry-After`, or unlock with `POST /users/{id}/reset-password` or `ilios-server admin reset-password`. |
| 403 `password_change_required` | any API call | The user must change the password first (`POST /auth/password`). |
| 403 `sso_required` | login with a password | The account is linked and the login provider is mandatory for linked accounts (section 2.5). |
| 403 `mfa_enrollment_required` | any API call by an admin | `security.require_mfa_for_admins` is on; enrol MFA via the Profile page. |
| 403 `session_required` | token-based script | The endpoint needs an interactive session (section 2.3). |
| 403 `csrf_failed` | browser or cookie-based client | Missing or stale `X-CSRF-Token` header. |
| `invalid or expired enrollment token` | `ilios-agent enroll` | The token was revoked, used up or expired. Create a new one (section 3.2). |
| `too many enrollment attempts, retry later` | `ilios-agent enroll` | Enrollment rate limit; wait and retry. |
| `client certificate has been revoked` / `agent is disabled` | agent log | The agent was revoked (re-enroll) or disabled (enable it). |
| `unknown client certificate` | agent log | The server has no record of this identity, for example after the agent was deleted or the database was restored. Re-enroll with `--force`. |
| Agent shown offline but running | Agents page | Check the network path to port 8444 and the agent's `ilios-agent status`. The threshold is `agents.offline_after_secs` (section 3.5). |
| `update {v} available — manual installation required (...)` | agent log | Package-type update without `allow_package_updates = true` (section 3.6). |
| `cannot open the Service Control Manager (run as Administrator)` | `ilios-agent service ...` on Windows | Run the command in an elevated PowerShell. |
| `privileged helper not reachable: ...` | `ilios-agent status` in separated mode | The helper service or process is not running, or `ipc_endpoint` differs between agent and helper. |
| `linux.auditd` reports `AUDIT_GET denied although running as root: ...` | `ilios-agent modules` on Linux | The kernel refuses audit control outside the initial namespace (WSL2, containers). auditd cannot run there; the other Linux collectors still work. |
| `the service subcommands manage a Windows service; on Linux use the systemd unit (...)` | `ilios-server service ...` on Linux | Use `systemctl` on Linux. |
| `telemetry.otlp_endpoint: OpenTelemetry export is not implemented in this version; leave it empty` | server start / `config check` | Clear `otlp_endpoint`. |
| `embedded test "<name>" expected N detection(s), got M` | saving a rule | Fix the rule or its tests (section 5.1). |
| 408 `timeout` from `POST /rules/test` | rule editor | Narrow the window or lower `limit` (section 5.5). |
| 409 `system_in_use` | deleting a system | Move or revoke and delete its agents and close out its incidents first. |
| 409 `blocked_by_policy` | approving remediation | The action is disabled in **Settings → Remediation** (server actions start disabled). |
| 409 `ai_disabled` / `no_route` | Analyze button | Enable AI (`ai.enabled`) and route `investigation` or `classification` to a model. |
| Notification not received | Notifications → Delivery log | Check the status: `failed` (see the error, use the channel test), `throttled` or `deduplicated` (policy windows, section 9.2). |
| Event timestamps look shifted | Events | Agent clocks ahead of the server by more than `ingest.max_future_skew_secs` are clamped; fix time synchronisation on the host. |
| `another ILIOS server uses this database (connected from ...)` | server start | Only one server may use a database. Stop the other one, or give this one its own (`database.url`). |
| `/api/v1/health/ready` returns 503 | probes | The database is unreachable or migrations are pending (`ilios-server migrate`). |

Useful commands:

```bash
sudo ilios-server -c /etc/ilios/server.toml config check
sudo ilios-agent status --json
```

```powershell
& "$env:ProgramFiles\ILIOS\ilios-server.exe" -c "$env:ProgramData\ILIOS\server\server.toml" config check
& "$env:ProgramFiles\ILIOS\ilios-agent.exe" status --json
```

Not verified (see [../VERIFIED_FEATURES.md](../VERIFIED_FEATURES.md)):

- everything that needs Administrator on Windows: service installation, the Security event log,
  account, firewall and Defender change collection, and ETW (`windows.etw` is not implemented);
- process monitoring by polling (2 s) on Windows and on Linux outside the initial PID namespace
  (containers, WSL2): very short-lived processes can be missed;
- the CI workflows (never run on GitHub);
- real cloud LLM providers and real chat or mail services (tested against mocks only);
- a Linux agent connecting to a Windows server through WSL NAT.
