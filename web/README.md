# ILIOS web UI

React + TypeScript (strict) single-page application for the ILIOS management
server. It talks only to the server's REST API (`/api/v1`, contract in
`docs/api/REST.md`) and WebSocket (`/api/v1/ws`), from the same origin. There
are no runtime requests to third parties: fonts (IBM Plex Sans / Mono) are
bundled from npm, and there is no analytics or telemetry.

## Scripts

| Command | Purpose |
|---|---|
| `npm ci` | install exact dependencies |
| `npm run dev` | Vite dev server (default `http://localhost:5173`) with `/api` (incl. WebSocket) proxied to the server |
| `npm run build` | type-check, then production build into `web/dist` (served by `ilios-server`, `[http] static_dir`) |
| `npm run preview` | serve the built bundle locally (same proxy) |
| `npm run typecheck` | `tsc -b --noEmit` |
| `npm run lint` | ESLint (typescript-eslint, react-hooks) |
| `npm test` | Vitest + Testing Library (jsdom) |

## Environment variables (dev server only)

| Variable | Default | Meaning |
|---|---|---|
| `ILIOS_API_URL` | `https://localhost:8443` | management server the dev proxy forwards `/api` to. TLS verification is **disabled for the dev proxy only**, so the server's internal-CA certificate works without setup |
| `ILIOS_WEB_PORT` | `5173` | dev server port |

The production bundle has no configuration: it uses relative `/api/v1` URLs
and expects the server to provide an SPA history fallback (unknown non-API
paths → `index.html`).

## Structure

```
src/
  main.tsx              providers: QueryClient, router, toasts, auth, realtime
  App.tsx               routes (pages are lazy-loaded), auth gate, permission guards
  api/
    client.ts           the one fetch wrapper: error envelope → ApiError, CSRF header, 401 hook,
                        "not available on this server" detection (404 without envelope / 405 / 501)
    hooks.ts            useApiQuery / useApiMutation; query key = [path, params]; prefix invalidation
    types.ts            TypeScript types for every resource (mirrors ilios-core + 0001_init.sql)
  auth/                 AuthProvider (/setup/status, /auth/me, login → MFA → session), <Can>, <RequirePerm>
  realtime/             WebSocket client (ticket auth, backoff), frame → query invalidation, live-tail hook
  components/           UI primitives, DataTable (sort, keyboard, virtualization), charts (Recharts),
                        SchemaForm (JSON-Schema forms), badges (severity/OS/status/capability), QueryState
  lib/                  formatting, severity, JSON-Schema helpers, theme, URL-state
  layout/               app shell, navigation
  pages/                one folder per area (overview, systems, agents, incidents, events, ai, integrations,
                        modules, rules, audit, settings, profile, reports, auth)
  styles/app.css        design tokens (light + dark), components, responsive rules
```

## Conventions

* Every server call goes through `api/client.ts`; every query uses `useApiQuery(path, params)`.
  Mutations invalidate path prefixes; WebSocket frames invalidate the same way
  (`realtime/invalidation.ts`, coalesced to at most one refetch per prefix per 2 s; a running request is never
  aborted for it). `events_ingested` does not refresh dashboards or the event list:
  dashboards poll every 60 s while visible, the list offers "Show new events".
* Every panel renders loading / empty / error states via `QueryState`; endpoints the
  server does not provide (yet) render "Not available on this server" instead of failing.
* Permissions from `/auth/me` hide or disable controls (`useAuth().can`, `<Can>`); the
  server enforces them regardless.
* Severity is never conveyed by colour alone: badges carry text plus a 5-step level meter.
* Filters of list pages live in the URL query string (bookmarkable).
* Theme: system default, toggle in the top bar (system → light → dark), persisted in
  `localStorage` (`ilios.theme`).

The logo (`public/ilios-logo.svg`) is the official ILIOS mark and is used unmodified,
always on its own white tile.
