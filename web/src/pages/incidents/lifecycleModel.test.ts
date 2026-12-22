import { describe, expect, it } from 'vitest';
import type { TimelineEntry } from '../../api/types';
import { incidentDetail } from '../../test/fixtures/incidents';
import { buildLifecycle, type LifecycleAction, type LifecycleIncident } from './lifecycleModel';

const NOW = Date.parse('2026-12-17T21:00:00Z');
let n = 100;
const entry = (kind: string, ts: string, data: Record<string, unknown> = {}, extra: Partial<TimelineEntry> = {}): TimelineEntry => ({
  id: n++,
  ts,
  kind,
  actor_type: 'user',
  actor_id: null,
  actor_name: 'admin',
  summary: '',
  data,
  ...extra,
});
const decision = (d: string, ts = '2026-12-17T20:00:00Z') => entry('decision', ts, { decision: d }, { summary: `Decision: ${d}` });
const statusChange = (from: string, to: string, ts: string) =>
  entry('status_change', ts, { from, to }, { summary: `Status changed from ${from} to ${to}` });

const base: LifecycleIncident = { ...incidentDetail, assignee_id: null, assignee_name: null, ai_status: 'none', latest_analysis: null, status: 'open', resolution: '' };
const act = (status: string, executor: 'server' | 'manual' = 'server'): LifecycleAction => ({ status: status as LifecycleAction['status'], executor });
const analysis = (verdict: string, confidence = 0.8) => ({
  id: 'a1', task: 'investigation', status: 'ok' as const, verdict, severity: null, confidence, provider_name: 'p', model: 'm', summary: null, created_at: '2026-12-17T19:30:00Z',
});

interface Case {
  name: string;
  incident?: Partial<LifecycleIncident>;
  timeline?: TimelineEntry[] | null;
  actions?: LifecycleAction[] | null;
  states: string; // detected analysed decision response resolved
  focus: string | null; // step:kind
  also?: string[];
  text?: RegExp;
}

const cases: Case[] = [
  { name: 'a new incident nobody has looked at', states: 'done skipped current upcoming upcoming', focus: 'decision:decide', text: /Nobody has decided/ },
  {
    name: 'analysed by the AI: needs review',
    incident: { ai_status: 'analyzed', latest_analysis: analysis('needs_review') },
    states: 'done done current upcoming upcoming',
    focus: 'decision:decide',
    text: /The AI thinks this needs review\. Decide what this is\./,
  },
  {
    name: 'analysed by the AI: a real threat with 2 actions waiting for approval',
    incident: { ai_status: 'verified', latest_analysis: analysis('true_positive', 0.9) },
    actions: [act('proposed'), act('proposed')],
    states: 'done done current upcoming upcoming',
    focus: 'decision:decide',
    also: ['approvals'],
    text: /real threat/,
  },
  {
    name: 'the verifier disputes the AI',
    incident: { ai_status: 'disputed', latest_analysis: analysis('benign') },
    states: 'done done current upcoming upcoming',
    focus: 'decision:decide',
    text: /disagree/,
  },
  { name: 'the AI is still running', incident: { ai_status: 'pending' }, states: 'done current upcoming upcoming upcoming', focus: 'analysed:ai-running' },
  {
    name: 'the AI analysis failed and nobody is on it',
    incident: { ai_status: 'failed' },
    states: 'done failed current upcoming upcoming',
    focus: 'analysed:ai-failed',
  },
  {
    name: 'the AI failed but an analyst took over',
    incident: { ai_status: 'failed', status: 'investigating', assignee_id: 'u1', assignee_name: 'Ola' },
    states: 'done done current upcoming upcoming',
    focus: 'decision:decide',
  },
  {
    name: 'decided true positive, 2 actions wait for approval (status still open)',
    incident: { ai_status: 'analyzed', latest_analysis: analysis('true_positive') },
    timeline: [decision('true_positive')],
    actions: [act('proposed'), act('proposed')],
    states: 'done done done current upcoming',
    focus: 'response:approvals',
    text: /^2 actions wait for approval\.$/,
  },
  {
    name: 'a manual task waits for its outcome',
    incident: { ai_status: 'analyzed', latest_analysis: analysis('true_positive') },
    timeline: [decision('true_positive')],
    actions: [act('approved', 'manual')],
    states: 'done done done current upcoming',
    focus: 'response:approvals',
    text: /1 manual task is approved; record its outcome once it is done\./,
  },
  {
    name: 'an action failed while the incident is undecided',
    timeline: [],
    actions: [act('failed'), act('succeeded')],
    states: 'done skipped current failed upcoming',
    focus: 'decision:decide',
    also: ['actions-failed'],
  },
  {
    name: 'an action failed after the decision',
    incident: { ai_status: 'analyzed', latest_analysis: analysis('true_positive') },
    timeline: [decision('true_positive')],
    actions: [act('failed')],
    states: 'done done done failed upcoming',
    focus: 'response:actions-failed',
  },
  {
    name: 'resolved with executed actions',
    incident: { status: 'resolved', resolved_at: '2026-12-17T20:30:00Z', ai_status: 'analyzed', latest_analysis: analysis('true_positive') },
    timeline: [decision('true_positive')],
    actions: [act('succeeded'), act('rejected')],
    states: 'done done done done done',
    focus: null,
  },
  {
    name: 'closed as benign without actions',
    incident: { status: 'closed', closed_at: '2026-12-17T20:30:00Z', resolution: 'Expected admin work' },
    timeline: [decision('benign')],
    actions: [],
    states: 'done skipped done skipped done',
    focus: null,
  },
  {
    name: 'resolved with an action still waiting: the closed incident says so',
    incident: { status: 'resolved', resolved_at: '2026-12-17T20:30:00Z' },
    timeline: [decision('true_positive')],
    actions: [act('proposed')],
    states: 'done skipped done current done',
    focus: 'response:approvals',
  },
  {
    name: 'reopened after a resolution: the old decision no longer stands',
    incident: { status: 'investigating', resolution: 'Rotated the key.', assignee_id: 'u1', assignee_name: 'Ola' },
    timeline: [decision('true_positive', '2026-12-17T19:30:00Z'), statusChange('open', 'resolved', '2026-12-17T19:31:00Z'), statusChange('resolved', 'investigating', '2026-12-17T20:10:00Z')],
    actions: [],
    states: 'done done current upcoming upcoming',
    focus: 'decision:redecide',
    text: /Reopened by admin/,
  },
  {
    name: 'escalated: still needs a decision',
    timeline: [decision('escalate')],
    states: 'done skipped current upcoming upcoming',
    focus: 'decision:escalated',
    text: /Marked for review by admin/,
  },
  {
    name: 'merged into another incident',
    incident: { status: 'closed', resolution: 'Merged into INC-000002', closed_at: '2026-12-17T20:30:00Z' },
    timeline: [],
    actions: [],
    states: 'done skipped skipped skipped done',
    focus: null,
  },
  { name: 'no timeline loaded yet', timeline: null, actions: null, states: 'done skipped current upcoming upcoming', focus: 'decision:decide' },
];

describe('buildLifecycle', () => {
  it.each(cases)('$name', (c) => {
    const m = buildLifecycle({ incident: { ...base, ...c.incident }, timeline: c.timeline === undefined ? [] : c.timeline, actions: c.actions === undefined ? [] : c.actions, now: NOW });
    expect(m.steps.map((s) => s.state).join(' ')).toBe(c.states);
    expect(m.steps.map((s) => s.id)).toEqual(['detected', 'analysed', 'decision', 'response', 'resolved']);
    expect(m.focus ? `${m.focus.step}:${m.focus.kind}` : null).toBe(c.focus);
    expect(m.alsoNeeds.map((a) => a.kind)).toEqual(c.also ?? []);
    if (c.text) expect(m.focus?.text).toMatch(c.text);
    // never more than one current step
    expect(m.steps.filter((s) => s.state === 'current').length).toBeLessThanOrEqual(1);
  });

  it('writes who, when and what in a few words', () => {
    const m = buildLifecycle({
      incident: { ...base, ai_status: 'analyzed', latest_analysis: analysis('needs_review', 0.75) },
      timeline: [decision('benign', '2026-12-17T20:00:00Z')],
      actions: [],
      now: NOW,
    });
    expect(m.steps[0]!.caption).toBe('Rule PowerShell with encoded command · 1h ago');
    expect(m.steps[1]!.caption).toBe('AI: needs review (75%)');
    expect(m.steps[2]!.caption).toBe('Benign (expected activity) · admin, 1h ago');
  });

  it('uses the counters when the actions are not known', () => {
    const m = buildLifecycle({
      incident: { ...base, counters: { ...base.counters, remediations: 3, remediations_open: 2 } },
      timeline: [decision('true_positive')],
      actions: null,
      now: NOW,
    });
    expect(m.steps[3]!.caption).toBe('2 to approve');
    expect(m.focus?.kind).toBe('approvals');
  });

  it('a manual incident says it was opened by hand', () => {
    const m = buildLifecycle({ incident: { ...base, source: 'manual', rule: null, rule_id: null }, timeline: [], actions: [], now: NOW });
    expect(m.steps[0]!.caption).toMatch(/^Opened by hand/);
  });
});
