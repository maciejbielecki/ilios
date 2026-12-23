import { describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryObserver } from '@tanstack/react-query';
import { invalidatePaths, pathMatches, refreshPaths } from '../api/hooks';
import { createCoalescingInvalidator, invalidationsForFrame, parseFrame, requiresFullResync, type Clock } from './invalidation';
import { backoffDelay, WsAuthError, WsClient, wsUrl } from './ws';

describe('parseFrame', () => {
  it('parses frames and rejects garbage', () => {
    expect(parseFrame('{"type":"incident_created","ts":"2026-01-01T00:00:00Z","data":{"incident_id":"i1"}}')).toEqual({
      type: 'incident_created',
      ts: '2026-01-01T00:00:00Z',
      data: { incident_id: 'i1' },
    });
    expect(parseFrame('{"type":"ping"}')).toEqual({ type: 'ping', ts: undefined, data: undefined });
    expect(parseFrame('not json')).toBeNull();
    expect(parseFrame('[1,2]')).toBeNull();
    expect(parseFrame('{"data":{}}')).toBeNull();
    expect(parseFrame(42)).toBeNull();
  });
});

describe('invalidationsForFrame', () => {
  it('maps incident frames to incident queries', () => {
    expect(invalidationsForFrame({ type: 'incident_created', data: { incident_id: 'a' } })).toEqual(
      expect.arrayContaining(['/incidents', '/dashboard']),
    );
    // detail pages may be keyed by INC-000001, so the whole prefix is invalidated
    expect(invalidationsForFrame({ type: 'incident_updated', data: { incident_id: 'a', change: 'commented' } })).toEqual([
      '/incidents',
      '/dashboard',
      '/detections',
    ]);
  });
  it('requests a full resync after a lagged frame', () => {
    expect(requiresFullResync({ type: 'lagged', data: { missed: 12 } })).toBe(true);
    expect(requiresFullResync({ type: 'incident_created', data: { incident_id: 'a' } })).toBe(false);
  });
  it('maps agent and ingestion frames', () => {
    expect(invalidationsForFrame({ type: 'agent_offline', data: { agent_id: 'x' } })).toEqual(
      expect.arrayContaining(['/agents', '/dashboard', '/systems']),
    );
    expect(invalidationsForFrame({ type: 'agent_enrolled', data: { agent_id: 'x' } })).toContain('/enrollment-tokens');
    expect(invalidationsForFrame({ type: 'events_ingested', data: { agent_id: 'x', count: 5 } })).toEqual(['/agents/x']);
  });
  it('maps AI, remediation and notification frames', () => {
    expect(invalidationsForFrame({ type: 'ai_analysis_completed', data: { incident_id: 'i', analysis_id: 'z' } })).toEqual([
      '/ai/analyses',
      '/ai/status',
      '/incidents',
    ]);
    expect(invalidationsForFrame({ type: 'remediation_proposed', data: { remediation_id: 'r', incident_id: null } })).toEqual([
      '/remediations',
      '/incidents',
      '/host-response',
    ]);
    expect(invalidationsForFrame({ type: 'remediation_decided', data: { remediation_id: 'r' } })).toEqual([
      '/remediations',
      '/incidents',
      '/host-response',
    ]);
    expect(invalidationsForFrame({ type: 'notification_delivery', data: { delivery_id: 'd' } })).toEqual([
      '/notifications/deliveries',
      '/notifications/channels',
    ]);
  });
  it('ignores unknown frames and pings', () => {
    expect(invalidationsForFrame({ type: 'ping' })).toEqual([]);
    expect(invalidationsForFrame({ type: 'something_new' })).toEqual([]);
  });
});

describe('pathMatches / invalidatePaths', () => {
  it('matches on path segments', () => {
    expect(pathMatches('/incidents', '/incidents')).toBe(true);
    expect(pathMatches('/incidents/a/timeline', '/incidents')).toBe(true);
    expect(pathMatches('/incidents-archive', '/incidents')).toBe(false);
    expect(pathMatches('/agent-updates', '/agents')).toBe(false);
    expect(pathMatches('/agents/1/metrics', '/agents/1')).toBe(true);
  });

  it('invalidates only matching queries', async () => {
    const qc = new QueryClient();
    qc.setQueryData(['/incidents', {}], 1);
    qc.setQueryData(['/incidents/a', {}], 2);
    qc.setQueryData(['/agents', {}], 3);
    qc.setQueryData(['auth', 'me'], 4);
    await invalidatePaths(qc, ['/incidents']);
    const state = (k: readonly unknown[]) => qc.getQueryState(k)?.isInvalidated;
    expect(state(['/incidents', {}])).toBe(true);
    expect(state(['/incidents/a', {}])).toBe(true);
    expect(state(['/agents', {}])).toBe(false);
    expect(state(['auth', 'me'])).toBe(false);
  });
});

describe('refreshPaths', () => {
  it('never aborts a running request, and asks once more after it answered', async () => {
    const qc = new QueryClient();
    const answers: (() => void)[] = [];
    let aborted = 0;
    const queryFn = vi.fn(
      ({ signal }: { signal: AbortSignal }) =>
        new Promise<number>((resolve) => {
          signal.addEventListener('abort', () => aborted++);
          answers.push(() => resolve(answers.length));
        }),
    );
    const stop = new QueryObserver(qc, { queryKey: ['/dashboard/overview', {}], queryFn }).subscribe(() => undefined);
    const match = (p: string) => pathMatches(p, '/dashboard');
    const runs = [refreshPaths(qc, match), refreshPaths(qc, match), refreshPaths(qc, match)];
    expect(queryFn).toHaveBeenCalledTimes(1);
    answers[0]!();
    await vi.waitFor(() => expect(queryFn).toHaveBeenCalledTimes(2));
    answers[1]!();
    await Promise.all(runs);
    expect(queryFn).toHaveBeenCalledTimes(2);
    expect(aborted).toBe(0);
    stop();
  });
});

function fakeClock() {
  let t = 0;
  const timers: { at: number; fn: () => void; id: number }[] = [];
  let seq = 0;
  const clock: Clock = {
    now: () => t,
    setTimeout: (fn, ms) => {
      const id = ++seq;
      timers.push({ at: t + ms, fn, id });
      return id;
    },
    clearTimeout: (h) => {
      const i = timers.findIndex((x) => x.id === h);
      if (i >= 0) timers.splice(i, 1);
    },
  };
  return {
    clock,
    advance(ms: number) {
      t += ms;
      for (;;) {
        const due = timers.filter((x) => x.at <= t).sort((a, b) => a.at - b.at)[0];
        if (!due) break;
        timers.splice(timers.indexOf(due), 1);
        due.fn();
      }
    },
  };
}

describe('createCoalescingInvalidator', () => {
  it('flushes immediately, then coalesces bursts to one trailing flush', () => {
    const { clock, advance } = fakeClock();
    const flush = vi.fn();
    const inv = createCoalescingInvalidator(flush, 1000, clock);
    inv.push(['/events', '/dashboard']);
    expect(flush).toHaveBeenCalledTimes(1);
    expect(flush).toHaveBeenLastCalledWith(['/events', '/dashboard']);
    advance(100);
    inv.push(['/events']);
    inv.push(['/events']);
    inv.push(['/events', '/dashboard']);
    expect(flush).toHaveBeenCalledTimes(1);
    advance(899);
    expect(flush).toHaveBeenCalledTimes(1);
    advance(1);
    expect(flush).toHaveBeenCalledTimes(2);
    expect(flush.mock.calls[1]![0].sort()).toEqual(['/dashboard', '/events']);
    advance(5000);
    expect(flush).toHaveBeenCalledTimes(2);
    inv.push(['/incidents']);
    expect(flush).toHaveBeenCalledTimes(3);
  });

  it('dispose cancels the trailing flush', () => {
    const { clock, advance } = fakeClock();
    const flush = vi.fn();
    const inv = createCoalescingInvalidator(flush, 1000, clock);
    inv.push(['/a']);
    inv.push(['/a']);
    inv.dispose();
    advance(2000);
    expect(flush).toHaveBeenCalledTimes(1);
  });
});

describe('WebSocket helpers', () => {
  it('backoff grows exponentially within bounds', () => {
    expect(backoffDelay(0, 1000, 30000, () => 0)).toBe(500);
    expect(backoffDelay(0, 1000, 30000, () => 1)).toBe(1000);
    expect(backoffDelay(3, 1000, 30000, () => 1)).toBe(8000);
    expect(backoffDelay(20, 1000, 30000, () => 1)).toBe(30000);
    for (let i = 0; i < 10; i++) {
      const d = backoffDelay(i);
      expect(d).toBeGreaterThanOrEqual(500);
      expect(d).toBeLessThanOrEqual(30000);
    }
  });
  it('builds ws/wss URLs with an optional ticket', () => {
    expect(wsUrl({ protocol: 'https:', host: 'ilios.lan:8443' })).toBe('wss://ilios.lan:8443/api/v1/ws');
    expect(wsUrl({ protocol: 'http:', host: 'localhost:5173' }, 'a b')).toBe('ws://localhost:5173/api/v1/ws?ticket=a%20b');
  });
});

describe('WsClient ticket refusal', () => {
  it('stops without retrying and reports a 401/403 of the ticket request', async () => {
    vi.useFakeTimers();
    try {
      const getTicket = vi.fn(async () => {
        throw new WsAuthError(401);
      });
      const onAuthFailure = vi.fn();
      const statuses: string[] = [];
      const socketFactory = vi.fn();
      const c = new WsClient({ onFrame: vi.fn(), onStatus: (s) => statuses.push(s), getTicket, onAuthFailure, socketFactory: socketFactory as never });
      c.start();
      await vi.advanceTimersByTimeAsync(120_000);
      expect(getTicket).toHaveBeenCalledTimes(1);
      expect(onAuthFailure).toHaveBeenCalledWith(401);
      expect(socketFactory).not.toHaveBeenCalled();
      expect(statuses.at(-1)).toBe('closed');
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps the backoff for other ticket failures', async () => {
    vi.useFakeTimers();
    try {
      const getTicket = vi.fn(async () => {
        throw new Error('boom');
      });
      const onAuthFailure = vi.fn();
      const c = new WsClient({ onFrame: vi.fn(), onStatus: vi.fn(), getTicket, onAuthFailure });
      c.start();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(getTicket.mock.calls.length).toBeGreaterThan(1);
      expect(onAuthFailure).not.toHaveBeenCalled();
      c.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});
