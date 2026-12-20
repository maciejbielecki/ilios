import { describe, expect, it } from 'vitest';
import { formatNumber } from '../../lib/format';
import type { Detection, TimeSeries } from '../../api/types';
import { detectionsByEvent, incidentsOf } from './eventRelated';
import { busiestBucket, busiestPhrase, buildHeadline, describeFilters, histogramTotal, type FilterWords, type SummaryInput } from './eventSummary';
import { PRESETS, presetActive, presetHref } from './eventPresets';
import { VIEW_CATEGORIES } from './eventFields';
import { actionLabel, eventText, keyFacts } from './eventReadable';
import type { IliosEvent } from '../../api/types';

const N = formatNumber(57200);
const none: FilterWords = { q: '', system: '', agent: '', os: '', severity_min: '', action: '', user: '', host: '', process: '', ip: '', path: '', module: '', range: '24h', from: '', to: '' };
const fmt = (v: string) => v.slice(11, 16);
const input = (o: Partial<SummaryInput> & { f?: Partial<FilterWords> } = {}): SummaryInput => {
  const { f, ...rest } = o;
  return {
    view: 'processes',
    filters: { ...none, ...f },
    total: 57200,
    hostCount: 2,
    hostsCapped: false,
    topAction: { value: 'process_start', count: 40000 },
    detections: { count: 164 },
    ...rest,
  };
};
const text = (i: SummaryInput) => {
  const h = buildHeadline(i, fmt)!;
  return h.lead + h.rest;
};

describe('buildHeadline', () => {
  it.each([
    ['unfiltered: hosts, dominant action, and the detections with their scope', input(), `${N} process events in the last 24 hours from 2 hosts. Across all event types the rules raised 164 detections in the same period.`],
    ['one host, no dominant action, no detections known', input({ hostCount: 1, topAction: { value: 'process_stop', count: 1 }, detections: null, total: 3 }), '3 process events in the last 24 hours from 1 host.'],
    ['a capped host list', input({ hostCount: 10, hostsCapped: true, detections: null, topAction: null }), `${N} process events in the last 24 hours from at least 10 hosts.`],
    ['a plurality, no detections fired', input({ topAction: { value: 'login_failed', count: 20000 }, detections: { count: 0 } }), `${N} process events in the last 24 hours from 2 hosts, most often failed sign-ins. Across all event types no detection rule fired in the same period.`],
    ['one event', input({ total: 1, detections: null, hostCount: 1, topAction: { value: 'process_start', count: 1 } }), '1 process event in the last 24 hours from 1 host.'],
    ['nothing', input({ total: 0 }), 'No process events in the last 24 hours.'],
    ['a filter by action: the filter is the subject, the global detection count and the "mostly" clause are gone', input({ f: { action: 'login_failed' }, total: 12 }), '12 failed sign-ins in the last 24 hours from 2 hosts.'],
    ['a filter by host and user', input({ f: { host: 'DESKTOP-1', user: 'root' }, total: 5, topAction: null }), '5 process events on DESKTOP-1 by user root in the last 24 hours.'],
    ['an empty filtered result names the filter, not the view', input({ view: 'logs', f: { action: 'login_failed' }, total: 0 }), 'No failed sign-ins in the last 24 hours.'],
    ['an empty named-process search says what it looked for', input({ view: 'processes', f: { process: 'powershell.exe', q: '-enc' }, total: 0 }), 'No powershell.exe processes with “-enc” in the command line in the last 24 hours.'],
    ['an empty result with a custom start', input({ view: 'logs', f: { action: 'login_failed', host: 'DESKTOP-1', from: '2026-12-17T09:00:00Z' }, total: 0 }), 'No failed sign-ins on DESKTOP-1 since 09:00.'],
    ['a single match of a filtered action', input({ f: { action: 'login_failed' }, total: 1, hostCount: 1 }), '1 event of the kind failed sign-ins in the last 24 hours from 1 host.'],
    ['an action without a friendly plural reads as words, never as an id', input({ view: 'logs', f: { action: 'some_new_action' }, total: 4, hostCount: null }), '4 some new action events in the last 24 hours.'],
    ['a dominant raw action is named with its label', input({ view: 'logs', topAction: { value: 'log_record', count: 50000 }, detections: null, hostCount: null }), `${N} log events in the last 24 hours.`],
    ['a dominant action that only restates the view is not repeated', input({ view: 'processes', topAction: { value: 'process_start', count: 50000 }, detections: null, hostCount: null }), `${N} process events in the last 24 hours.`],
    ['a quick question is named by its question, not by its action ids', input({ view: 'logs', f: { action: 'user_create,user_delete,user_modify,group_create,group_delete,group_member_add,group_member_remove,password_change' }, total: 0 }), 'No account or group changes in the last 24 hours.'],
    ['the same question with results, in any order of the ids', input({ view: 'logs', f: { action: 'password_change,user_create,user_delete,user_modify,group_create,group_delete,group_member_add,group_member_remove' }, total: 12, hostCount: null }), '12 account or group changes in the last 24 hours.'],
    ['an empty list of actions joins with "or"', input({ view: 'logs', f: { action: 'sudo,privilege_escalation' }, total: 0 }), 'No sudo or privilege-escalation events in the last 24 hours.'],
    ['an empty list of three free actions joins with "or"', input({ view: 'logs', f: { action: 'login_failed,auth_failure,account_locked,x' }, total: 0 }), 'No 4 kinds of events (failed sign-ins, authentication failures…) in the last 24 hours.'],
    ['an empty list of two free actions joins with "or"', input({ view: 'logs', f: { action: 'login_failed,auth_failure' }, total: 0 }), 'No failed sign-ins or authentication failures in the last 24 hours.'],
    ['the selected time range', input({ f: { from: '2026-12-17T09:00:00Z', to: '2026-12-17T11:00:00Z' }, detections: null, hostCount: null, topAction: null }), `${N} process events between 09:00 and 11:00.`],
  ])('%s', (_n, i, expected) => {
    expect(text(i)).toBe(expected);
  });

  it('is always neutral, and says nothing global when a filter or a quick question narrows the list', () => {
    for (const f of [{}, { action: 'login_failed' }, { host: 'x' }, { q: 'ssh' }]) expect(buildHeadline(input({ f }), fmt)!.tone).toBe('neutral');
    for (const f of [{ action: 'login_failed' }, { host: 'x' }, { severity_min: 'high' }]) expect(text(input({ f }))).not.toMatch(/detection/);
  });

  it('is null until the total is known', () => {
    expect(buildHeadline(input({ total: null }), fmt)).toBeNull();
  });

  it('never prints a raw action id', () => {
    for (const a of ['log_record', 'app_error', 'auth_failure', 'unknown_thing']) {
      expect(text(input({ view: 'logs', topAction: { value: a, count: 99 }, total: 100, detections: null }))).not.toContain('_');
    }
  });
});

describe('describeFilters', () => {
  it('is null when only the time range is set', () => {
    expect(describeFilters(none, 'logs', fmt)).toBeNull();
    expect(describeFilters({ ...none, range: '7d' }, 'logs', fmt)).toBeNull();
  });
  it.each([
    [{ action: 'login_failed', host: 'DESKTOP-1', from: '2026-12-17T09:00:00Z' }, 'Showing failed sign-ins on DESKTOP-1 since 09:00.'],
    [{ action: 'login_failed,account_locked', user: 'root', range: '7d' }, 'Showing failed sign-ins and locked accounts by user root in the last 7 days.'],
    [{ process: 'powershell.exe', q: '-enc', severity_min: 'high' }, 'Showing powershell.exe processes of high severity or higher with “-enc” in the command line in the last 24 hours.'],
    [{ os: 'linux', ip: '10.0.0.5', from: '2026-12-17T09:00:00Z', to: '2026-12-17T11:00:00Z' }, 'Showing process events on Linux systems involving 10.0.0.5 between 09:00 and 11:00.'],
  ])('%j', (f, t) => {
    expect(describeFilters({ ...none, ...f }, 'processes', fmt)).toBe(t);
  });
  it('summarises long action lists', () => {
    expect(describeFilters({ ...none, action: 'a,b,c,d' }, 'logs', fmt)!).toContain('4 kinds of events');
  });
  it('writes dates in English whatever the browser language is', () => {
    const s = describeFilters({ ...none, from: '2026-12-17T09:00:00Z' }, 'logs')!;
    expect(s).toMatch(/since \d+ Dec 2026/);
  });
});

describe('histogram helpers', () => {
  it('prints the busiest bucket with an English month name', () => {
    const t = busiestPhrase({ ts: '2026-12-17T19:00:00Z', count: 3 }, '6h')!;
    expect(t).toMatch(/^Busiest 6 hours: \d+ Dec, \d\d:\d\d with 3 events\.$/);
    expect(busiestPhrase({ ts: '2026-12-17T19:00:00Z', count: 1 }, '1d')).toMatch(/^Busiest day: \d+ Dec with 1 event\.$/);
  });
  const h: TimeSeries = {
    buckets: ['2026-12-17T10:00:00Z', '2026-12-17T11:00:00Z', '2026-12-17T12:00:00Z'],
    series: [
      { key: 'process', values: [5, 40, 3] },
      { key: 'file', values: [1, 2, 3] },
    ],
  };
  it('totals and finds the busiest bucket', () => {
    expect(histogramTotal(h)).toBe(54);
    expect(busiestBucket(h)).toEqual({ ts: '2026-12-17T11:00:00Z', count: 42 });
    expect(busiestPhrase(busiestBucket(h), '1h', (v) => v.slice(11, 16))).toBe('Busiest hour: 11:00 with 42 events.');
  });
  it('is null for an empty histogram', () => {
    expect(busiestBucket({ buckets: [], series: [] })).toBeNull();
    expect(histogramTotal(undefined)).toBeNull();
    expect(histogramTotal({ buckets: [], series: [] })).toBe(0);
    expect(busiestBucket({ buckets: ['x'], series: [{ key: 'a', values: [0] }] })).toBeNull();
  });
});

describe('quick questions', () => {
  it('only use filters and views that exist, and action ids from the vocabulary table', () => {
    for (const p of PRESETS) {
      expect(Object.keys(VIEW_CATEGORIES)).toContain(p.view);
      for (const k of Object.keys(p.filters)) expect(['action', 'process', 'q', 'severity_min', 'module', 'user']).toContain(k);
      for (const a of (p.filters.action ?? '').split(',').filter(Boolean)) expect(a).toMatch(/^[a-z0-9._-]{1,64}$/);
      expect((p.filters.action ?? '').split(',').length).toBeLessThanOrEqual(50);
    }
    expect(new Set(PRESETS.map((p) => p.id)).size).toBe(PRESETS.length);
  });
  it('link to the view with the carried filters and the question', () => {
    const p = PRESETS.find((x) => x.id === 'failed-signins')!;
    expect(presetHref(p, '?range=7d&system=s1')).toBe('/logs?range=7d&system=s1&action=login_failed%2Cauth_failure%2Caccount_locked');
    const ps = PRESETS.find((x) => x.id === 'encoded-powershell')!;
    expect(presetHref(ps, '?q=ssh')).toBe('/processes?q=-enc&process=powershell.exe');
  });
  it('knows when it is the current state', () => {
    const p = PRESETS.find((x) => x.id === 'failed-signins')!;
    expect(presetActive(p, 'logs', { action: p.filters.action ?? '' })).toBe(true);
    expect(presetActive(p, 'logs', { action: p.filters.action ?? '', host: 'x' })).toBe(false);
    expect(presetActive(p, 'files', { action: p.filters.action ?? '' })).toBe(false);
  });
});

describe('related detections', () => {
  const det = (id: string, events: string[], incident: string | null, suppressed = false): Detection =>
    ({ id, event_ids: events, incident_id: incident, incident_ref: incident ? `INC-${incident}` : null, suppressed }) as Detection;
  it('indexes detections by event, skipping suppressed ones, and lists distinct incidents', () => {
    const m = detectionsByEvent([det('d1', ['e1', 'e2'], 'i1'), det('d2', ['e1'], 'i1'), det('d3', ['e1'], null), det('d4', ['e9'], 'i9', true)]);
    expect(m.get('e1')?.map((d) => d.id)).toEqual(['d1', 'd2', 'd3']);
    expect(m.has('e9')).toBe(false);
    expect(incidentsOf(m.get('e1')!)).toEqual([{ id: 'i1', ref: 'INC-i1', detections: 2 }]);
    expect(detectionsByEvent(undefined).size).toBe(0);
  });
});

describe('readable event text', () => {
  const ev = {
    id: 'e', ts: '2026-12-17T10:00:00Z', observed_at: '', os: 'windows', host: 'WIN-1', module: 'windows.process', category: 'process', action: 'process_start', outcome: 'failure', severity: 'high',
    message: 'powershell.exe started by winword.exe', actor: { user: 'CORP\\alice' },
    process: { pid: 4812, ppid: 3320, name: 'powershell.exe', parent_name: 'winword.exe', cmdline: 'powershell.exe -enc AAA' },
  } as IliosEvent;
  it('uses the message, else the friendly action name, else a humanised id', () => {
    expect(eventText({ message: ' hello ', action: 'x' })).toBe('hello');
    expect(eventText({ message: '', action: 'shell_stop' })).toBe('Shell ended');
    expect(actionLabel('some_new_action')).toBe('Some new action');
  });
  it('lists the key facts in reading order', () => {
    const facts = keyFacts(ev, { system_name: 'Payroll' });
    expect(facts.map((f) => f.label)).toEqual(['When', 'Where', 'Who', 'Process', 'Started by', 'Command line', 'Outcome', 'Reported by']);
    expect(facts.find((f) => f.label === 'Where')?.value).toBe('WIN-1 · system Payroll');
    expect(facts.find((f) => f.label === 'Started by')?.value).toBe('winword.exe (pid 3320)');
    expect(facts.find((f) => f.label === 'Outcome')?.value).toBe('Failed');
  });
  it('leaves out what the event does not have', () => {
    const f = keyFacts({ ...ev, process: undefined, actor: undefined, outcome: 'unknown', network: { src_ip: '10.0.0.1', dst_ip: '8.8.8.8', dst_port: 443, protocol: 'tcp' } } as IliosEvent);
    expect(f.map((x) => x.label)).toEqual(['When', 'Where', 'Connection', 'Reported by']);
    expect(f.find((x) => x.label === 'Connection')?.value).toBe('10.0.0.1 → 8.8.8.8:443 (tcp)');
  });
});
