// The single fetch wrapper of the UI. Implements the conventions of
// ARCHITECTURE.md §6: relative `/api/v1` base, JSON bodies, the error
// envelope `{error:{code,message,details}}`, `X-CSRF-Token` on mutating
// requests of cookie-authenticated sessions, and a global 401 hook.

import type { ApiErrorBody, ListResponse, Page } from './types';
import { t, tServer } from '../i18n';

export const API_BASE = '/api/v1';

export type QueryParams = Record<string, string | number | boolean | null | undefined | readonly (string | number)[]>;

/** Error raised for every non-2xx response and for network failures. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: Record<string, unknown> | undefined;
  /** True when the body carried the documented error envelope. */
  readonly envelope: boolean;
  /** `Retry-After` of the answer, in seconds. */
  readonly retryAfter: number | null;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>, envelope = false, retryAfter: number | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
    this.envelope = envelope;
    this.retryAfter = retryAfter;
  }

  /** The server refused the request only because it has too much to do: the same request works a moment later. */
  get isBusy(): boolean {
    return this.status === 429;
  }

  /**
   * The server, a proxy in front of it or its database is away. Nothing is wrong with the request: it works again by
   * itself once they are back. (`query_timeout` is a 503 too, but repeating that search does not help.)
   */
  get isOutage(): boolean {
    return this.status === 0 || this.status === 502 || this.status === 504 || (this.status === 503 && (!this.envelope || this.code === 'database_unavailable'));
  }

  /** Milliseconds to wait before asking again: what the server asks for, within reason, otherwise five seconds. */
  get retryDelay(): number {
    return Math.min(60, Math.max(2, this.retryAfter ?? 5)) * 1000;
  }

  /** Network error / server unreachable (status 0). */
  get isNetwork(): boolean {
    return this.status === 0;
  }

  /**
   * The endpoint does not exist on this server (yet): 501, 405, or a 404 that
   * did not come with the API error envelope (i.e. no route matched), or an
   * explicit `not_implemented` code. A 404 *with* the envelope means the
   * requested resource does not exist.
   */
  get isUnavailable(): boolean {
    if (this.status === 501 || this.status === 405) return true;
    if (this.code === 'not_implemented' || this.code === 'route_not_found') return true;
    return this.status === 404 && !this.envelope;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  /** Field-level validation messages if the server supplied them in `details`. */
  fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {};
    const d = this.details;
    if (!d) return out;
    const candidates = [d.fields, d.errors, d];
    for (const c of candidates) {
      if (Array.isArray(c)) {
        for (const e of c) {
          if (e && typeof e === 'object') {
            const o = e as Record<string, unknown>;
            const path = String(o.path ?? o.field ?? o.instance_path ?? o.pointer ?? '').replace(/^\/|^\$\.?/, '').replace(/\//g, '.');
            const msg = String(o.message ?? o.error ?? '');
            if (msg) out[path] = tServer(msg);
          }
        }
        if (Object.keys(out).length) return out;
      } else if (c && typeof c === 'object' && c !== d) {
        for (const [k, v] of Object.entries(c as Record<string, unknown>)) {
          if (typeof v === 'string') out[k] = tServer(v);
          else if (Array.isArray(v) && typeof v[0] === 'string') out[k] = v.map((m) => tServer(String(m))).join('; ');
        }
        if (Object.keys(out).length) return out;
      }
    }
    return out;
  }
}

let csrfToken: string | null = null;
let unauthorizedHandler: ((path: string) => void) | null = null;

export function setCsrfToken(token: string | null | undefined): void {
  csrfToken = token ?? null;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

/** Called when the server says that the session is not valid, except on requests flagged `skipAuthRedirect`. */
export function setUnauthorizedHandler(fn: ((path: string) => void) | null): void {
  unauthorizedHandler = fn;
}

type ReauthHandler = (refusal: ApiError) => Promise<boolean>;
let reauthHandler: ReauthHandler | null = null;
let reauthPending: Promise<boolean> | null = null;

/** Asks the user to confirm the password after an error `reauth_required`; resolves to whether they did. */
export function setReauthHandler(fn: ReauthHandler | null): void {
  reauthHandler = fn;
}

/** Requests refused at the same time share one question. */
function confirmPassword(refusal: ApiError): Promise<boolean> {
  if (!reauthHandler) return Promise.resolve(false);
  reauthPending ??= reauthHandler(refusal).finally(() => {
    reauthPending = null;
  });
  return reauthPending;
}

/**
 * Ask for the password before a large upload when the server is going to: a browser that is still sending does not
 * read the refusal and only reports a broken connection.
 */
export async function confirmFirst(): Promise<void> {
  const me = await api.get<{ confirmed_until?: string | null; mfa_enabled?: boolean }>('/auth/me');
  if (me.confirmed_until && Date.parse(me.confirmed_until) - Date.now() > 60_000) return;
  const refusal = new ApiError(403, 'reauth_required', t('Confirm that it is you first.'), { code_required: me.mfa_enabled === true });
  if (!(await confirmPassword(refusal))) throw refusal;
}

/** Serialize query parameters; empty values are omitted, arrays become comma lists. */
export function buildQuery(params?: QueryParams): string {
  if (!params) return '';
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === '') continue;
    if (Array.isArray(v)) {
      if (v.length === 0) continue;
      sp.set(k, v.join(','));
    } else {
      sp.set(k, String(v));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

export function apiUrl(path: string, query?: QueryParams): string {
  return `${API_BASE}${path.startsWith('/') ? path : `/${path}`}${buildQuery(query)}`;
}

export interface RequestOptions {
  query?: QueryParams;
  body?: unknown;
  form?: FormData;
  signal?: AbortSignal;
  /** Do not trigger the global 401 handler (login, /auth/me probing). */
  skipAuthRedirect?: boolean;
  /** Do not ask for the password again on `reauth_required` (the confirmation itself, and the one retry). */
  skipReauth?: boolean;
  headers?: Record<string, string>;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** What the server says in the words of an API, in the words of this console. */
const PLAIN_MESSAGE: Record<string, string> = {
  rate_limited: t('The server is busy right now. Try again in a moment.'),
  dry_run_busy: t('Another rule test is still running. Try again in a moment.'),
  internal_error: t('The server ran into a problem with this request. Its log says more.'),
  database_unavailable: t('The server works, but it has no connection to its database right now.'),
  session_required: t('Only a person who is signed in can do this, not an API token.'),
  sso_access_lost: t('The login provider no longer gives this account access. Ask an administrator.'),
  managed_by_provider: t('The login provider manages this account. Only an administrator can change that.'),
  sso_required: t('This account signs in through the login provider, not with a password.'),
  sso_unavailable: t('The login provider does not answer. Try again later or use your password.'),
  sso_off: t('Sign-in through a login provider is not set up on this server.'),
  // host actions; `host_action_unavailable` says itself what is missing
  host_actions_disabled: t('Actions of agents on their computers are switched off on this server. An administrator can turn them on in Settings, Remediation.'),
  host_action_not_allowed: t('This computer does not allow this action. Its page in the console says what is missing.'),
  agent_not_active: t('The agent of this computer is disabled or revoked, so it gets no orders.'),
  order_pending: t('The computer has not finished an earlier order of this kind yet. Wait until it has answered; after 15 minutes the order expires.'),
  update_running: t('The agent on this computer is being updated. Try again in a few minutes.'),
  sso_not_linked: t('Your account is not linked with the login provider.'),
};

/** The words for an error code that needs no details of the server; null for others. */
export function plainMessage(code: string | null | undefined): string | null {
  return (code && PLAIN_MESSAGE[code]) || null;
}

async function parseError(res: Response, path: string): Promise<ApiError> {
  let code = `http_${res.status}`;
  let message = res.statusText || t('HTTP {status}', { status: res.status });
  let details: Record<string, unknown> | undefined;
  let envelope = false;
  const text = await res.text().catch(() => '');
  if (text) {
    try {
      const body = JSON.parse(text) as Partial<ApiErrorBody>;
      if (body && typeof body === 'object' && body.error && typeof body.error === 'object') {
        envelope = true;
        code = body.error.code || code;
        message = body.error.message || message;
        details = body.error.details;
      }
    } catch {
      // not JSON: keep the status text, include a short excerpt for context
      if (text.length < 300) message = `${message}: ${text.trim()}`;
    }
  }
  // signing in is limited per address against guessing: that is not a busy server
  const guessing = code === 'rate_limited' && /^\/(auth|setup)\b/.test(path);
  message = guessing ? t('Too many attempts. Wait a moment and try again.') : (plainMessage(code) ?? tServer(message));
  const after = Number.parseInt(res.headers.get('retry-after') ?? '', 10);
  return new ApiError(res.status, code, message, details, envelope, Number.isNaN(after) ? null : after);
}

/**
 * Whether an answer means "you are not signed in". The server also answers 401 inside a valid session when a typed
 * password, code or passkey is wrong (`invalid_credentials`, `invalid_code`, `passkey_rejected`): then the person
 * stays where they are. `http_401` is an answer without a code, for example from a proxy in front of ILIOS.
 */
function sessionOver(e: ApiError): boolean {
  return e.status === 401 && ['unauthenticated', 'mfa_required', 'http_401'].includes(e.code);
}

export async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers };
  let body: BodyInit | undefined;
  if (opts.form) {
    body = opts.form;
  } else if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  if (MUTATING.has(method) && csrfToken) headers['X-CSRF-Token'] = csrfToken;

  let res: Response;
  try {
    res = await fetch(apiUrl(path, opts.query), {
      method,
      headers,
      body,
      credentials: 'same-origin',
      signal: opts.signal,
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') throw e;
    throw new ApiError(0, 'network_error', t('The ILIOS server could not be reached.'));
  }

  if (!res.ok) {
    const err = await parseError(res, path);
    if (err.code === 'reauth_required') {
      // the session is valid, whatever the status says
      if (!opts.skipReauth && (await confirmPassword(err))) return request<T>(method, path, { ...opts, skipReauth: true });
      throw err;
    }
    if (sessionOver(err) && !opts.skipAuthRedirect) unauthorizedHandler?.(path);
    throw err;
  }
  if (res.status === 204 || res.status === 205) return undefined as T;
  const ct = res.headers.get('content-type') ?? '';
  if (ct.includes('application/json')) return (await res.json()) as T;
  const text = await res.text();
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    return text as T;
  }
}

export const api = {
  get: <T>(path: string, query?: QueryParams, opts?: Omit<RequestOptions, 'query'>) =>
    request<T>('GET', path, { ...opts, query }),
  post: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('POST', path, { ...opts, body }),
  put: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('PUT', path, { ...opts, body }),
  patch: <T>(path: string, body?: unknown, opts?: RequestOptions) => request<T>('PATCH', path, { ...opts, body }),
  del: <T = void>(path: string, opts?: RequestOptions) => request<T>('DELETE', path, opts),
  upload: <T>(path: string, form: FormData, opts?: RequestOptions) => request<T>('POST', path, { ...opts, form }),
};

/** Items of a collection response (envelope or plain array). */
export function asItems<T>(r: ListResponse<T> | { items?: T[] } | null | undefined): T[] {
  if (!r) return [];
  if (Array.isArray(r)) return r;
  return Array.isArray(r.items) ? r.items : [];
}

/** Total of a collection response; falls back to the item count. */
export function totalOf<T>(r: ListResponse<T> | null | undefined): number {
  if (!r) return 0;
  if (Array.isArray(r)) return r.length;
  return typeof (r as Page<T>).total === 'number' ? (r as Page<T>).total : asItems(r).length;
}

/** Download a server response as a file (e.g. `GET /reports/{id}?download=1`). */
export async function downloadFile(path: string, query?: QueryParams, fallbackName = 'download'): Promise<void> {
  let res: Response;
  try {
    res = await fetch(apiUrl(path, query), { credentials: 'same-origin' });
  } catch {
    throw new ApiError(0, 'network_error', t('The ILIOS server could not be reached.'));
  }
  if (!res.ok) {
    const err = await parseError(res, path);
    if (sessionOver(err)) unauthorizedHandler?.(path);
    throw err;
  }
  const blob = await res.blob();
  const cd = res.headers.get('content-disposition') ?? '';
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  const name = m?.[1] ? decodeURIComponent(m[1]) : fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Human-readable message for any thrown value. */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
