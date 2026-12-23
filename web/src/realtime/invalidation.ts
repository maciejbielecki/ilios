// Maps WebSocket frames (ARCHITECTURE.md §6 "WebSocket": snake_case
// DomainEvent names) to the REST path prefixes whose queries must refetch.
// Pure functions + a small coalescing invalidator so bursts of frames (e.g.
// many agents coming back at once) cause at most one refetch per prefix
// per interval.

import { HOST_RESPONSE } from '../api/hostActions';
import type { WsFrame } from '../api/types';

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

/**
 * REST path prefixes affected by a frame (`bus.rs` `DomainEvent`). Unknown
 * types affect nothing. Incident-scoped frames invalidate the whole
 * `/incidents` prefix: detail pages may be keyed by `INC-000042` or the
 * number instead of the UUID carried in the frame.
 */
export function invalidationsForFrame(frame: WsFrame): string[] {
  const d = frame.data ?? {};
  const agentId = str(d.agent_id);
  switch (frame.type) {
    case 'events_ingested':
      // Several a second on a busy server. The dashboard aggregates are expensive: those pages poll at their own
      // pace while they are visible, and the event list offers the new rows instead of refetching.
      return agentId ? [`/agents/${agentId}`] : [];
    case 'agent_online':
    case 'agent_offline':
    case 'agent_enrolled':
    case 'agent_updated':
      return ['/agents', HOST_RESPONSE, '/dashboard', '/systems', '/module-catalog', ...(frame.type === 'agent_enrolled' ? ['/enrollment-tokens'] : [])];
    case 'incident_created':
      return ['/incidents', '/dashboard', '/systems', '/detections'];
    case 'incident_updated':
      return ['/incidents', '/dashboard', '/detections'];
    case 'ai_analysis_completed':
      return ['/ai/analyses', '/ai/status', '/incidents'];
    case 'remediation_proposed':
    case 'remediation_decided':
      return ['/remediations', '/incidents', HOST_RESPONSE];
    case 'notification_delivery':
      return ['/notifications/deliveries', '/notifications/channels'];
    default:
      return [];
  }
}

/** Frames after which every query must be refetched (missed bus events). */
export function requiresFullResync(frame: WsFrame): boolean {
  return frame.type === 'lagged';
}

/** Parse a raw WebSocket message. Returns null for anything that is not a frame. */
export function parseFrame(raw: unknown): WsFrame | null {
  if (typeof raw !== 'string') return null;
  try {
    const v = JSON.parse(raw) as unknown;
    if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
    const o = v as Record<string, unknown>;
    if (typeof o.type !== 'string') return null;
    const data = o.data && typeof o.data === 'object' && !Array.isArray(o.data) ? (o.data as Record<string, unknown>) : undefined;
    return { type: o.type, ts: typeof o.ts === 'string' ? o.ts : undefined, data };
  } catch {
    return null;
  }
}

export interface Clock {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(h: unknown): void;
}

const realClock: Clock = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

/**
 * Coalesces invalidations: a prefix is flushed immediately if it was not
 * flushed within `minIntervalMs`, otherwise once at the end of the interval
 * (trailing edge). `flush` receives the prefixes to invalidate.
 */
export function createCoalescingInvalidator(
  flush: (prefixes: string[]) => void,
  minIntervalMs = 2000,
  clock: Clock = realClock,
) {
  const last = new Map<string, number>();
  const pending = new Set<string>();
  let timer: unknown = null;

  function schedule(delay: number) {
    if (timer !== null) return;
    timer = clock.setTimeout(() => {
      timer = null;
      const due = [...pending];
      pending.clear();
      const t = clock.now();
      due.forEach((p) => last.set(p, t));
      if (due.length) flush(due);
    }, delay);
  }

  return {
    push(prefixes: string[]) {
      const t = clock.now();
      const immediate: string[] = [];
      let wait = Infinity;
      for (const p of prefixes) {
        const l = last.get(p);
        if (l === undefined || t - l >= minIntervalMs) {
          if (!pending.has(p)) {
            immediate.push(p);
            last.set(p, t);
          }
        } else {
          pending.add(p);
          wait = Math.min(wait, minIntervalMs - (t - l));
        }
      }
      if (immediate.length) flush(immediate);
      if (pending.size && wait !== Infinity) schedule(Math.max(0, wait));
    },
    dispose() {
      if (timer !== null) clock.clearTimeout(timer);
      timer = null;
      pending.clear();
    },
  };
}
