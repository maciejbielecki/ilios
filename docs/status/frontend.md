# Work package FRONTEND — status

Scope: `web/**` (React 19 + TypeScript 6 strict + Vite 8, react-router 8,
TanStack Query 5, Recharts 3, Radix Dialog/Tabs, lucide icons, IBM Plex fonts
bundled from npm). The backend was **not running** during this work: nothing
has been verified against a live server yet.

## Verification run (2026-12-17, Windows 10, Node 26.13, npm 11.20)

```
cd web
npm ci
npm run typecheck   # tsc -b --noEmit           -> 0 errors
npm run lint        # eslint .                  -> 0 problems
npm test            # vitest run                -> 6 files, 51 tests passed
npm run build       # tsc -b && vite build      -> web/dist built
npx vite --port 5179   # dev server, no backend reachable
```

Dev-server boot check (in-app browser): `/` → session probe → redirected to
`/login` showing the "Server not reachable (HTTP 502)" banner; deep link
`/incidents?status=open` → `/login?next=%2Fincidents%3Fstatus%3Dopen`; dark
and light themes render. Console: only the expected 502 responses from the
proxy, no JavaScript errors. The built bundle contains no third-party request
URLs (only library error-message links).

Tests cover: fetch wrapper (URL/query building, error envelope → `ApiError`,
field errors, CSRF on mutating requests only, multipart, 401 hook and
`skipAuthRedirect`, network errors, 404/405/501 "not available"
classification, 204), pagination helpers, JSON-Schema helpers and the
`SchemaForm` renderer (all supported types, defaults, required, secrets in
edit mode, server field errors, JSON fallback), permission gating (`Can`,
`RequirePerm`, navigation filtering, CSRF from `/auth/me`), WebSocket frame
parsing, frame → invalidation mapping, segment-aware prefix invalidation,
coalescing invalidator (fake clock), backoff and ws URL, severity
normalization/badge, formatting, event field extraction.

## Feature table

"Verified" below means unit-tested or rendered in the dev server; **no page has
been verified against the live backend** (column "Live backend" = none for all).

| Feature / page | Status | How it was verified | Live backend | Notes |
|---|---|---|---|---|
| Fetch wrapper, error envelope, CSRF, 401 | verified (unit) | `client.test.ts` | none | |
| Login + MFA step, first-run setup, must_change_password | implemented, not verified | login page rendered with backend-down state | none | setup/MFA/password screens never exercised end-to-end |
| Theme (system/light/dark, persisted) | verified (manual) | dev server, both schemes | — | |
| App shell, collapsible/mobile nav, RBAC nav filtering | partial verified | `permissions.test.tsx`; mobile layout not viewed | none | |
| WebSocket client, invalidation, toasts | verified (unit) for pure logic | `realtime.test.ts` | none | live reconnect behaviour not observed |
| JSON-Schema form renderer | verified (unit) | `SchemaForm.test.tsx` | none | |
| Overview | implemented, not verified | typecheck/lint | none | |
| Systems list/detail/CRUD | implemented, not verified | typecheck/lint | none | |
| Agents list/detail (capabilities, health, metrics, config, software, cert, actions), enrollment | implemented, not verified | typecheck/lint | none | |
| Incidents list + investigation view (AI, timeline, events, detections, comments, decisions, merge, remediation) | implemented, not verified | typecheck/lint | none | |
| Network / Processes / Files / Databases / Applications / Logs explorers (histogram, top-N, keyset, live tail, drawer) | implemented, not verified | typecheck/lint, `eventFields.test.ts` | none | |
| AI page (status, policy, routes, analyses) | implemented, not verified | typecheck/lint | none | |
| LLM Providers (CRUD, test, model discovery, manual models) | implemented, not verified | typecheck/lint | none | |
| Notifications page (schema-driven channels, test, policies, delivery log) | implemented, not verified | typecheck/lint | none | |
| Modules (catalog, layered config global→system→agent, agent policies, server modules/plugins, upload, signers) | implemented, not verified | typecheck/lint | none | |
| Detection Rules (list, YAML editor, validate, dry-run, suppressions, indicators + bulk import, vulnerabilities + OSV import) | implemented, not verified | typecheck/lint | none | new-rule template follows `crates/ilios-detect` YAML |
| Audit Logs (filters, detail, chain verify) | implemented, not verified | typecheck/lint | none | |
| Settings (general, users, remediation policies + pending approvals, agent updates) | implemented, not verified | typecheck/lint | none | |
| Profile (password, TOTP enrolment + recovery codes, sessions, API tokens, theme) | implemented, not verified | typecheck/lint | none | no QR code (no QR library / external service); secret + otpauth URI shown as text |
| Reports (generate, list, view md/html/json, download) | implemented, not verified | typecheck/lint | none | HTML reports in `sandbox=""` iframe |

## Contract ambiguities and the assumptions made

1. **Collections**: `{items,total,limit,offset}` expected; plain arrays are also accepted everywhere (`asItems`). Static catalogs (`/ai/provider-kinds`, `/notifications/channel-kinds`, `/remediation/catalog`, `/events/top`) are read either way.
2. **"Not available" detection**: 501, 405, a body code `not_implemented`/`route_not_found`, or a **404 without the error envelope** = endpoint missing. A 404 *with* the envelope = resource not found. Please keep unmatched routes as bare 404 (or 501) and resource 404s enveloped.
3. **Validation errors**: field errors are read from `error.details.fields` (`{path: msg}`), or `details.errors` / `details` as `[{path|field|instance_path|pointer, message}]`; JSON pointers `/settings/port` → `settings.port`. Prefixes `config.`, `settings.`, `policy.`, `params.` are stripped to match form fields. Rule errors: `details.errors`/`details.validation` as `[{line?, message}]`.
4. **Event list rows**: projected columns plus (preferably) the full event in `data`; the UI falls back to the projected columns. `/events/{id}?ts=` may return the bare event or a row with `data`.
5. **`/events` has no `os` filter**: the OS filter on explorer pages is applied client-side to loaded rows. Request: add `os=`.
6. **Live tail**: on `events_ingested` the UI calls `/events?…&from=<newest ts shown>`, assuming `from` is inclusive (dedup by id). `/events/histogram` and `/events/top` are also sent `from`/`to` when the user picks an explicit window (REST.md documents only `range`).
7. **Buckets**: `/dashboard/timeseries` and `/events/histogram` get duration strings (`1m,5m,1h,6h,1d`); `/agents/{id}/metrics` gets seconds (`60,300,900,3600`) as in the REST example. Metric names assumed: `cpu.usage_pct`, `mem.used_pct`, `disk.used_pct`, `net.rx_bytes_per_sec`, `net.tx_bytes_per_sec`.
8. **Incident sort keys**: `sort=number|severity|title|status|confidence|event_count|last_event_at`, `order=asc|desc`.
9. **Dashboard**: `agents.by_os.<os>` may be a number or `{total, online, offline}`.
10. **Agent detail**: certificate from `certificate` or `certificates[]`; module health from `health.modules[id]`, falling back to `modules[].health`. `/agents/{id}/config` may be `{config, source_scope}` or the config at top level plus `source_scope`. `/agents?online=true|false`.
11. **AI analysis fields not in REST.md**: `result.injection_suspected` (or `request_meta.injection_suspected`), `result.agrees_with_primary`; verification state from incident `ai_status` (`verified`/`disputed`). Timeline comment/decision text read from `data.text` / `data.note` / `data.decision`.
12. **Secrets (write-only)**: LLM `api_key` omitted on PATCH = keep, `api_key: ""` = remove (explicit checkbox). `extra_headers` write-only; the UI reads a `has_extra_headers` flag (not in REST.md) and sends the full object on replace (`{}` clears). Channel secrets: a secret counts as stored when its key is present and non-empty in the masked `config`; empty secret fields are omitted on PATCH. Schema secret markers: `x-secret: true`, `writeOnly: true` or `format: "password"`.
13. **AI policy**: `auto_analyze_min_severity`/`verify_min_severity` = `null` means never; `daily_token_budget: null` = unlimited. Notification policy `min_severity` sent as a string.
14. **Module catalog**: entries nested (`{manifest, agents_reporting, capability_summary}`) or flat; `capability_summary` read as `{os: {capability_id: {status: count}}}`. Override markers rely on unfiltered `GET /module-configs` returning all scopes.
15. **Threat indicators**: `q`/`kind` filters sent though undocumented (also filtered client-side).
16. **Reports**: `params.range` always, `system_id` for `system_summary` (required), `incident_id` for `incident`. Download uses `GET /reports/{id}?download=1` with `Content-Disposition`.
17. **Remediation**: catalog `os` may be string/array/null; actions without a stored policy are shown with schema defaults, first change PUTs the full policy.
18. **WebSocket**: ticket from `POST /auth/ws-ticket` is tried first; if unavailable the cookie is used. Frame `data` keys assumed snake_case as in `DomainEvent` (`incident_id`, `agent_id`, ...). After a reconnect all queries are refetched.
19. **Settings**: `/settings` = `{key: {value, default, description}}`; editor chosen by the JSON type of value/default.
20. Approve/reject/disable/enable/revoke/refresh-models/test are POSTs with no body (or `{note?}` where documented).

## Known limitations

* Nothing verified against the live server (backend not running).
* Analyses list on the AI page shows the newest 100 without pagination.
* The global query default keeps previous data while a new key loads (no layout shift); on detail pages this can briefly show the previous resource during navigation.
* No end-to-end (browser) tests; component tests cover the shared infrastructure only.
* TOTP enrolment shows the secret / `otpauth://` URI as text (no QR rendering, to avoid an extra dependency/external service).

## Requests to MASTER

1. Backend: add `os=` to `GET /events` (explorer OS filter is client-side today), and document `from`/`to` on `/events/top` and `/events/histogram`.
2. Document the incident `sort` keys, the validation-error `details` shape, and the AI result fields `injection_suspected` / `agrees_with_primary`.
3. Document `has_extra_headers` (or another write-only indicator) for LLM providers and the semantics of clearing `api_key`.
4. The server must serve `web/dist` with an SPA history fallback and keep unmatched `/api/v1/*` routes as bare 404 (no envelope) so the UI can show "not available on this server".
5. When the server is up, schedule the FRONTEND live verification pass (login/MFA, every page against real data, WebSocket frames).
