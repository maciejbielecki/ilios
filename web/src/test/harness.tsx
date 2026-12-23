// Shared harness for page tests: a fake ILIOS server (fetch stub driven by a
// route table with payloads captured from a real server) and a renderer that
// wires QueryClient, router, toasts and the real AuthProvider with a chosen
// permission set.

import type { ReactNode } from 'react';
import { render } from '@testing-library/react';
import { createMemoryRouter, Route, RouterProvider, Routes } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { vi } from 'vitest';
import type { MeResponse, Permission, Role } from '../api/types';
import { AuthProvider, useAuth } from '../auth/AuthContext';
import { ToastProvider } from '../components/Toasts';

export interface MockRoute {
  method?: string;
  /** Path below `/api/v1` without query string, or a RegExp tested against it. */
  path: string | RegExp;
  /** A function lets the answer change between requests (refused first, answered later). */
  status?: number | (() => number);
  headers?: Record<string, string>;
  /** Response body (JSON) or a function of the request. */
  body?: unknown | ((req: RecordedRequest) => unknown);
}

export interface RecordedRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
}

const ROLE_PERMS: Record<Role, Permission[]> = {
  viewer: [
    'dashboard:read', 'systems:read', 'agents:read', 'events:read', 'incidents:read', 'rules:read', 'ai:read',
    'integrations:read', 'modules:read', 'reports:read', 'remediation:read',
  ],
  analyst: [],
  operator: [],
  admin: [],
};
ROLE_PERMS.analyst = [...ROLE_PERMS.viewer, 'incidents:write', 'ai:analyze', 'reports:write', 'remediation:propose'];
// crates/ilios-core/src/rbac.rs `Role::permissions`
ROLE_PERMS.operator = [
  ...ROLE_PERMS.analyst, 'systems:write', 'agents:write', 'agents:enroll', 'rules:write', 'ai:write',
  'integrations:write', 'modules:write',
];
ROLE_PERMS.admin = [
  ...ROLE_PERMS.operator, 'updates:manage', 'ai:egress', 'remediation:approve', 'audit:read', 'users:manage',
  'settings:read', 'settings:write', 'pki:manage',
];

/** Permissions of a role (mirror of `ilios-core` `Role::permissions`, used only by tests). */
export function permsOf(role: Role): Permission[] {
  return ROLE_PERMS[role];
}

function meFor(perms: Permission[], role: Role, mfa = false): MeResponse {
  return {
    user: {
      id: '00000000-0000-0000-0000-0000000000aa', username: 'tester', email: null, display_name: 'Tester', role,
      mfa_enabled: mfa, disabled: false, must_change_password: false, last_login_at: null,
      created_at: '2026-12-17T00:00:00Z',
    },
    permissions: perms,
    csrf_token: 'csrf-test',
    mfa_enabled: mfa,
  };
}

/** `/auth/me` of the test user with more fields, for a route of `mockServer`. */
export function meWith(more: Partial<MeResponse>, role: Role = 'admin'): MeResponse {
  return { ...meFor(permsOf(role), role, !!more.second_factors?.length), ...more };
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  if (status === 204 || body === undefined) return new Response(null, { status: status === 200 ? 204 : status });
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

/**
 * Install a fake server. Unmatched routes answer a bare 404 (like the real
 * server for unknown routes). Returns the list of recorded requests.
 */
export function mockServer(routes: MockRoute[], opts: { perms?: Permission[]; role?: Role; mfa?: boolean } = {}) {
  const role = opts.role ?? 'admin';
  const perms = opts.perms ?? permsOf(role);
  const calls: RecordedRequest[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(raw, 'http://localhost');
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const method = (init?.method ?? 'GET').toUpperCase();
    let body: unknown = undefined;
    if (typeof init?.body === 'string') {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    } else if (init?.body instanceof FormData) {
      body = init.body;
    }
    const req: RecordedRequest = { method, path, query: url.searchParams, body };
    const r = routes.find(
      (x) => (x.method ?? 'GET').toUpperCase() === method && (typeof x.path === 'string' ? x.path === path : x.path.test(path)),
    );
    // a session exists unless the test says otherwise
    if (!r && path === '/setup/status') return json(200, { needs_setup: false });
    if (!r && path === '/auth/me') return json(200, meFor(perms, role, opts.mfa));
    if (!r && path === '/auth/ws-ticket') return json(404, undefined);
    calls.push(req);
    if (!r) return new Response('', { status: 404 });
    const status = typeof r.status === 'function' ? r.status() : (r.status ?? 200);
    const b = typeof r.body === 'function' ? (r.body as (q: RecordedRequest) => unknown)(req) : r.body;
    return json(status, b, r.headers);
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock };
}

/** Error envelope as produced by the server. */
export function apiError(code: string, message: string, details?: Record<string, unknown>) {
  return { error: { code, message, ...(details ? { details } : {}) } };
}

function Ready({ children }: { children: ReactNode }) {
  const { me } = useAuth();
  return me ? <>{children}</> : <span>auth-loading</span>;
}

/**
 * Render `ui` at `url`. When `routePath` is given the element is mounted
 * under that route pattern (so `useParams` works).
 */
export function renderPage(ui: ReactNode, opts: { url?: string; routePath?: string } = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity }, mutations: { retry: false } } });
  const url = opts.url ?? '/';
  const content = opts.routePath ? (
    <Routes>
      <Route path={opts.routePath} element={ui} />
      <Route path="*" element={<div data-testid="navigated-away" />} />
    </Routes>
  ) : (
    ui
  );
  // A data router (like the app's), so `useBlocker` and `router.navigate(-1)` work in tests; one
  // catch-all route carries the providers and the page's own <Routes>.
  const router = createMemoryRouter(
    [
      {
        path: '*',
        element: (
          <ToastProvider>
            <AuthProvider>
              <Ready>{content}</Ready>
            </AuthProvider>
          </ToastProvider>
        ),
      },
    ],
    { initialEntries: [url] },
  );
  const result = render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { ...result, qc, router };
}
