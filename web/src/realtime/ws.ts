// One WebSocket connection to `/api/v1/ws` with automatic reconnect
// (exponential backoff + jitter). Authentication uses a one-time ticket from
// `POST /auth/ws-ticket`; if that endpoint is unavailable the session cookie
// (same origin) is used.

import { api, ApiError, API_BASE } from '../api/client';
import type { WsFrame } from '../api/types';
import { parseFrame } from './invalidation';

export type WsStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed';

/** Exponential backoff with full jitter: random in [base/2, min(max, base·2^attempt)]. */
export function backoffDelay(attempt: number, baseMs = 1000, maxMs = 30000, rand: () => number = Math.random): number {
  const ceiling = Math.min(maxMs, baseMs * 2 ** Math.max(0, attempt));
  const floor = Math.min(ceiling, baseMs / 2);
  return Math.round(floor + rand() * (ceiling - floor));
}

export function wsUrl(loc: Pick<Location, 'protocol' | 'host'>, ticket?: string): string {
  const proto = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  const q = ticket ? `?ticket=${encodeURIComponent(ticket)}` : '';
  return `${proto}//${loc.host}${API_BASE}/ws${q}`;
}

export interface WsClientOptions {
  onFrame: (f: WsFrame) => void;
  onStatus: (s: WsStatus) => void;
  /** Called after a reconnect so that state missed while offline is refetched. */
  onReconnected?: () => void;
  socketFactory?: (url: string) => WebSocket;
  getTicket?: () => Promise<string | null>;
  /**
   * The ticket request was refused with 401/403: the session is gone. The client stops (no retries);
   * the owner decides what to do (sign the app out).
   */
  onAuthFailure?: (status: 401 | 403) => void;
  location?: Pick<Location, 'protocol' | 'host'>;
}

/** Thrown by a ticket source when the server refuses the session (401/403). */
export class WsAuthError extends Error {
  readonly status: 401 | 403;
  constructor(status: 401 | 403) {
    super(`ws-ticket refused (${status})`);
    this.status = status;
  }
}

async function defaultTicket(): Promise<string | null> {
  try {
    const r = await api.post<{ ticket: string }>('/auth/ws-ticket', undefined, { skipAuthRedirect: true });
    return r?.ticket ?? null;
  } catch (e) {
    if (e instanceof ApiError && (e.status === 401 || e.status === 403)) throw new WsAuthError(e.status);
    return null;
  }
}

export class WsClient {
  private ws: WebSocket | null = null;
  private attempt = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = true;
  private everOpened = false;
  private readonly opts: WsClientOptions;

  constructor(opts: WsClientOptions) {
    this.opts = opts;
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    void this.connect();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      ws.onclose = null;
      ws.onerror = null;
      ws.onmessage = null;
      ws.close();
    }
    this.opts.onStatus('closed');
  }

  private async connect(): Promise<void> {
    if (this.stopped) return;
    this.opts.onStatus(this.attempt === 0 && !this.everOpened ? 'connecting' : 'reconnecting');
    let ticket: string | null;
    try {
      ticket = await (this.opts.getTicket ?? defaultTicket)();
    } catch (e) {
      if (this.stopped) return;
      if (e instanceof WsAuthError) {
        // the session is over: retrying would only add denied anonymous requests to the audit log
        this.stop();
        this.opts.onAuthFailure?.(e.status);
        return;
      }
      this.scheduleReconnect();
      return;
    }
    if (this.stopped) return;
    const url = wsUrl(this.opts.location ?? window.location, ticket ?? undefined);
    let ws: WebSocket;
    try {
      ws = (this.opts.socketFactory ?? ((u) => new WebSocket(u)))(url);
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;
    ws.onopen = () => {
      const wasReconnect = this.everOpened;
      this.attempt = 0;
      this.everOpened = true;
      this.opts.onStatus('open');
      if (wasReconnect) this.opts.onReconnected?.();
    };
    ws.onmessage = (ev: MessageEvent) => {
      const f = parseFrame(ev.data);
      if (f && f.type !== 'ping') this.opts.onFrame(f);
    };
    ws.onclose = () => {
      this.ws = null;
      this.scheduleReconnect();
    };
    ws.onerror = () => {
      // onclose follows; nothing else to do
    };
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    this.opts.onStatus('reconnecting');
    const delay = backoffDelay(this.attempt++);
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.connect();
    }, delay);
  }
}
