# Work package NOTIFY — `crates/ilios-notify`

Status as of 2026-12-17.

"verified (mock)" means that an automated test sends real HTTP/SMTP traffic to an
in-process mock server and checks the exact request (or the full SMTP dialogue
and MIME message). **No provider has been verified against the real service yet**,
because no credentials or accounts were available to this work package. Use
`examples/notify_send.rs` for that (see below).

## Features

| Feature | Status | How it was verified | Notes |
|---|---|---|---|
| `Notification` model, `Trigger`, `DeliveryReceipt` | verified | unit tests (`model.rs`), serde round trips | `fields` is `Vec<Field{label,value}>` instead of tuples (cleaner JSON); `system`/`host`/`os`/`url`/`incident_ref` are `Option` |
| `Channel` trait (`kind`, `send`, `test`, `deliver`), `build_channel(_with)` | verified | all provider tests | `deliver()` also returns the attempt count on failure (`DeliveryFailure`) |
| Telegram (`sendMessage`, HTML parse mode, `message_thread_id`, `api_base_url`) | verified (mock) | `tests/providers.rs` telegram_* | HTML escaping (`& < > "`), ≤ 4096 chars, link previews off, info/low silent (configurable) |
| Discord (webhook, embed, `wait=true`, `thread_id`) | verified (mock) | discord_* | markdown escaped, `allowed_mentions: {parse: []}`, severity colour, ≤ 6000 embed chars |
| Slack incoming webhook (Block Kit) | verified (mock) | slack_incoming_webhook_blocks, slack_webhook_invalid_token_* | mrkdwn `& < >` escaped incl. fallback `text` |
| Slack bot token + `chat.postMessage` | verified (mock) | slack_bot_* , slack_429_waits_for_retry_after_header | `ok:false` errors classified (auth / rate limit / rejected) |
| Matrix (`PUT …/send/m.room.message/{txnId}`) | verified (mock) | matrix_* | Bearer token header; plain + `org.matrix.custom.html`; txnId reused across retries (idempotent) |
| SMTP (own client: EHLO, STARTTLS, implicit TLS, AUTH PLAIN/LOGIN, MAIL/RCPT/DATA, dot-stuffing, QUIT) | verified (mock) | `tests/smtp.rs` (plain, STARTTLS with test CA, implicit TLS, wrong CA, STARTTLS missing, 535, 451 retry, some or all recipients refused, QUIT not answered, unreachable, timeout) | multipart/alternative text+HTML, base64 parts, RFC 2047 subject/display names, Reply-To, Message-ID, `Auto-Submitted` |
| Gotify (`POST /message`, `X-Gotify-Key`) | verified (mock) | gotify_* | priority map info 2 / low 4 / medium 5 / high 8 / critical 10; markdown + click URL extras |
| ntfy (`POST /{topic}`, X-Title/Priority/Tags/Click, Bearer or Basic) | verified (mock) | ntfy_* | non-ASCII title as RFC 2047 encoded-word (documented by ntfy); body ≤ 3900 bytes |
| Webhook (method, headers, JSON envelope, HMAC-SHA256 `X-Ilios-Signature: sha256=<hex>`, `X-Ilios-Timestamp`, body template) | verified (mock) | webhook_* , `hmac_known_vector` (RFC 4231) | `verify_signature()` (constant time, ring) exported for receivers |
| `channel_kinds()` with JSON Schema (titles, descriptions, defaults, `x-secret`, `format: password`, `writeOnly`, `x-order`) | verified | `catalog_covers_all_kinds_with_schemas` | Slack uses `allOf/if/then` for mode-dependent `required` |
| `validate_config`, `mask_secrets`, `merge_secrets`, `secret_fields`, `config_schema` | verified | `validation_accepts_valid_and_rejects_invalid`, `mask_and_merge_round_trip`, `merge_semantics` | merge: shallow, `null` removes, `MASK`/omitted secret keeps stored value (per entry for webhook headers) |
| URL rules (http/https only, no credentials, no fragment) | verified | `service_url_rules`, validation tests | |
| `AddressPolicy` (`allow_private_addresses`, default true) | verified | `private_ip_detection`, `address_policy`, `private_address_policy_blocks_before_any_request` | see SSRF note below |
| Throttle (sliding window, suppression counting, digest with severity breakdown) | verified | `throttle.rs` unit tests, `dispatcher_throttles_and_emits_digest` | pure, explicit `now`, `ManualClock`; no sleeping in tests |
| Deduper (incident/system + trigger + optional discriminator; escalation bypass) | verified | `dedup_window_and_escalation`, dispatcher tests | failed or throttled deliveries do not create dedup entries |
| `Policy::matches`, `Dispatcher` (plan / dispatch / flush_digests / execute) | verified | `tests/config_policy.rs` | returns `DeliveryRecord`s (status sent/failed/throttled/deduplicated, attempts, redacted error, error_code) |
| Retries / backoff / `Retry-After` (header seconds or HTTP-date; Telegram/Discord/Matrix body fields) / timeouts | verified (mock) | retries_*, retry_after_beyond_limit_fails_fast, request_timeout, telegram_flood_control_* , slack_429_* | default 3 attempts, 1 s doubling to 20 s, Retry-After ≤ 60 s honoured |
| Error classification (`Auth`, `RateLimited`, `InvalidConfig`, `Unreachable`, `Rejected{status, body_snippet}`, `Timeout`) | verified (mock) | provider tests | SMTP: `Rejected.status` is the SMTP reply code |
| Secret redaction in all errors/receipts/logs | verified (mock) | `no_provider_error_contains_its_secret` (every HTTP provider × echoing 400, 401, closed port), discord/slack/telegram/smtp redaction tests | raw, form-encoded and percent-encoded forms; Telegram token secret part; Slack webhook path; Discord webhook token |
| `notify_modules()` | verified | `manifests_are_valid` | `notify.<kind>`, kind `integration`, `ModuleManifest::validate()` passes |
| `examples/notify_send.rs` | verified (error paths only) | ran on Windows: unreachable webhook → exit 1 with redacted error; invalid config → exit 2; no args → usage | not yet run against a real service |
| Real-service delivery for any provider | not implemented / not verified | — | needs credentials; see "Real-world verification" |

### API documents checked (2026-12-17)

Telegram Bot API (sendMessage, HTML formatting rules, ResponseParameters.retry_after),
Discord "Execute Webhook" (docs.discord.com), Slack `chat.postMessage` and
incoming-webhook docs (docs.slack.dev), Matrix client-server spec (Bearer auth,
`M_LIMIT_EXCEEDED`, `Retry-After`, txnId idempotency), Gotify OpenAPI
(`gotify/server` `docs/spec.json`), ntfy publish docs (headers, auth, RFC 2047,
4096-byte limit). Discord per-field embed limits were taken from Discord's
documented limits (not shown on the fetched page); the implementation stays far
below them.

## Reproduce

```
cargo test -p ilios-notify                                   # Windows: 71 passed (23 unit, 10 config_policy, 29 providers, 9 smtp)
pwsh scripts/dev/wsl-cargo.ps1 test -p ilios-notify          # Linux (WSL Ubuntu): 71 passed
cargo clippy -p ilios-notify --all-targets                   # no warnings
cargo doc -p ilios-notify --no-deps                          # no warnings
cargo tree -p ilios-notify -e normal --prefix none | grep -iE "aws-lc|openssl|native-tls"
#   Windows: nothing.  Linux: openssl-probe (see Requests to MASTER)
```

### Real-world verification

```
cargo run -p ilios-notify --example notify_send -- channel.json [--test] [--severity critical]
# channel.json: {"kind": "ntfy", "config": {"topic": "…"}}   (optional "allow_private_addresses", "timeout_secs")
```
Exit 0 = delivered (prints provider message id), 1 = delivery failed (redacted
error with code), 2 = usage/config error. The sample notification contains
`<b>`, `*`, `_`, `` ` ``, `@everyone` and a markdown link to check escaping visually.

## Design notes / limitations

* **SMTP client is built in**, not `lettre`: lettre is not in the workspace and
  its TLS features would need auditing for aws-lc/native-tls; the needed subset
  is small and fully tested. No SMTPUTF8 (ASCII addresses only), no
  PIPELINING, no CRAM-MD5/XOAUTH2. STARTTLS is mandatory when configured (no
  downgrade); data received before the TLS handshake is rejected. AUTH over
  `security = none` requires `allow_insecure_auth`.
* **TLS**: rustls + ring only. `ensure_crypto_provider()` installs ring as the
  process default if none is installed (reqwest `rustls-no-provider` panics
  otherwise). `ring_provider()` wraps `rustls::crypto::ring::default_provider()`,
  which rustls 0.23.48 deprecated (no post-quantum KX) — `#[allow(deprecated)]`
  in one place. System trust store via rustls-platform-verifier; with
  `tls_ca_pem` (matrix/gotify/ntfy/webhook/telegram/smtp) **only** those CAs are trusted.
* **SSRF**: private destinations are allowed by default (self-hosted LANs).
  Link-local and cloud metadata addresses (incl. 169.254.169.254) are always
  refused after resolving the host. With `allow_private_addresses = false`
  (setting `notifications.allow_private_addresses`) so are loopback, RFC 1918, CGNAT, ULA etc.
  Residual risk: DNS rebinding between our lookup and reqwest's own lookup.
  Redirects are never followed (3xx → `Rejected`).
* Webhook signature covers the body only (as specified); replay protection
  relies on the receiver checking the timestamp header and the body's `id`/`ts`.
  The webhook `url` is not a secret field — secrets belong in headers or `secret`.
* The server stores throttle and dedup state in the database; it survives a restart. Throttling is per
  channel (limits taken from the policy that routed the alert); each channel
  gets a notification at most once per dispatch even if several policies match.
  Dedup subject is `incident_id`, else `system_id`; without both, no dedup.
  `NotificationContext::dedup_discriminator` (e.g. new status) keeps distinct
  `incident_status_changed` transitions apart.
* Digest notifications use the new trigger value `throttle_digest` (never
  matched by policies). `Trigger::Test` exists for channel tests.
* Retrying after a timeout may duplicate a message on providers without
  idempotency keys (all but Matrix); accepted trade-off.
* Slack: `*_~` cannot be escaped in mrkdwn (no escape syntax) and may toggle formatting.

## Requests to MASTER

1. **`notification_deliveries.trigger`/`status`**: the dispatcher produces
   `trigger = 'throttle_digest'` rows with `policy_id = NULL`, `incident_id = NULL`.
   The column is free text so no change is strictly required; please document the value.
   The server should call `Dispatcher::flush_digests()` and `Dispatcher::prune()`
   periodically (e.g. every 30 s).
2. **TLS rule check on Linux**: the workspace `reqwest` (`rustls-no-provider`)
   always pulls `rustls-platform-verifier → rustls-native-certs → openssl-probe`
   on Linux. `openssl-probe` is a pure-Rust helper that locates CA bundle paths
   (no OpenSSL linkage), but it matches the `openssl*` grep of rule 1. Please
   clarify the rule (e.g. exclude `openssl-probe`) — it affects every crate using reqwest.
3. **Server integration**: store the full config encrypted, `mask_secrets()` →
   `config_public`; PATCH → `merge_secrets(old_full, patch)` then
   `validate_config()`. `POST …/test` → `channel.test()` and a `test` delivery row.
   Map `policies.min_severity` with `Severity::from_i16`, `triggers` with `Trigger::from_str`.
4. Optional: a `last_error_code` column (`NotifyError::code()`) on
   `notification_deliveries` would make the delivery log filterable by cause.
