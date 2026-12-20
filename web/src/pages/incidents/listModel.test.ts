import { describe, expect, it } from 'vitest';
import { incidentDetail } from '../../test/fixtures/incidents';
import { incidentSentence, incidentTone, listSummary, waitingFor } from './listModel';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const row = (severity: string, assignee: string | null = null, created = '2026-12-19T12:00:00Z', status = 'open') =>
  ({ severity, assignee_id: assignee, created_at: created, status }) as never;

describe('listSummary', () => {
  it.each([
    { name: 'the example from the brief', rows: [row('high', null, '2026-12-17T12:00:00Z'), row('medium'), row('medium'), row('medium')], total: 4, text: '4 open: 1 high without an owner, 3 medium. Oldest waiting 3 days.', tone: 'bad' },
    { name: 'an owned high one', rows: [row('high', 'u'), row('low')], total: 2, text: '2 open: 1 high, 1 low. Oldest waiting 1 day.', tone: 'warn' },
    { name: 'partly owned', rows: [row('critical', 'u'), row('critical')], total: 2, text: '2 open: 2 critical (1 without an owner). Oldest waiting 1 day.', tone: 'bad' },
    { name: 'only mediums', rows: [row('medium')], total: 1, text: '1 open: 1 medium. Oldest waiting 1 day.', tone: 'neutral' },
    { name: 'nothing open', rows: [], total: 0, text: 'Nothing is open. Every incident is resolved or closed.', tone: 'ok' },
    { name: 'only one page of many', rows: [row('low')], total: 120, openNow: 118, text: '118 open. This page shows the first 1; sort by severity or narrow the filter to find what matters.', tone: 'neutral' },
  ])('$name', ({ rows, total, text, tone, openNow }) => {
    const s = listSummary({ rows, total, live: true, openNow, now: NOW });
    expect(s).toEqual({ tone, text });
  });
  it('describes a filtered list without claiming it is the open ones', () => {
    expect(listSummary({ rows: [row('low', null, '2026-12-19T12:00:00Z', 'closed')], total: 1, live: false, now: NOW }).text).toBe('1 in this list: 1 low.');
    expect(listSummary({ rows: [], total: 0, live: false, now: NOW }).text).toBe('No incident matches this filter.');
  });
});

describe('waitingFor', () => {
  it('uses the largest whole unit', () => {
    expect(waitingFor('2026-12-20T11:30:00Z', NOW)).toBe('30 minutes');
    expect(waitingFor('2026-12-20T09:00:00Z', NOW)).toBe('3 hours');
    expect(waitingFor('2026-12-19T11:00:00Z', NOW)).toBe('1 day');
  });
});

describe('incidentSentence and incidentTone', () => {
  const at = { created_at: '2026-12-20T09:00:00Z', resolved_at: '2026-12-19T08:00:00Z', closed_at: '2026-12-19T08:00:00Z' };
  const mk = (o: object) => ({ ...incidentDetail, ...at, ...o }) as typeof incidentDetail;
  const HEAD = 'Medium severity incident on WIN-HOST-01, raised by rule PowerShell with encoded command 3h ago. 8 detections over 8 events.';
  it.each([
    ['open', {}, 'Nobody owns it yet.', 'warn'],
    ['open, owned', { assignee_id: 'u', assignee_name: 'Ola' }, 'Ola owns it and has not started yet.', 'warn'],
    ['investigating', { status: 'investigating', assignee_id: 'u', assignee_name: 'Ola' }, 'Ola is investigating it.', 'warn'],
    ['investigating, nobody', { status: 'investigating' }, 'It is being investigated, but nobody owns it.', 'warn'],
    ['contained', { status: 'contained', assignee_id: 'u', assignee_name: 'Ola' }, 'The threat is contained; Ola is cleaning up.', 'warn'],
    ['contained, nobody', { status: 'contained' }, 'The threat is contained, but nobody owns the clean-up.', 'warn'],
    ['resolved', { status: 'resolved' }, 'It was resolved on 19 Dec.', 'ok'],
    ['false positive', { status: 'false_positive', severity: 'high' }, 'It was closed as a false positive on 19 Dec.', 'neutral'],
    ['closed', { status: 'closed', severity: 'critical' }, 'It was closed on 19 Dec.', 'neutral'],
  ])('%s', (_n, o, state, tone) => {
    const inc = mk(o);
    const s = incidentSentence(inc, NOW);
    expect(s.endsWith(state)).toBe(true);
    expect(incidentTone(inc)).toBe(tone === 'warn' && (o as { severity?: string }).severity ? 'bad' : tone);
  });
  it('starts with the same words for every status', () => {
    expect(incidentSentence(mk({}), NOW)).toBe(`${HEAD} Nobody owns it yet.`);
  });
  it('leaves out "0 detections over 0 events", and says a manual incident was opened by hand', () => {
    const s = incidentSentence(mk({ source: 'manual', rule: null, rule_id: null, detection_count: 0, event_count: 0 }), NOW);
    expect(s).toBe('Medium severity incident on WIN-HOST-01, opened by hand 3h ago. Nobody owns it yet.');
    expect(incidentSentence(mk({ detection_count: 0, event_count: 3 }), NOW)).toContain(' 3 events. ');
    expect(incidentSentence(mk({ detection_count: 1, event_count: 0 }), NOW)).toContain(' 1 detection. ');
  });
  it('a merged incident says where it went', () => {
    expect(incidentSentence(mk({ status: 'closed', resolution: 'Merged into INC-000002' }), NOW)).toMatch(/Merged into INC-000002\.$/);
  });
});
