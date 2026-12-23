import { describe, expect, it } from 'vitest';
import { healthyAi, overviewPayload, channels, policies } from '../../test/fixtures/overview';
import type { Agent } from '../../api/types';
import { buildPipeline, hostCounts, buildSummary, highestSeverity, NO_ACCESS, remainingAttention, type Access, type OverviewFacts } from './model';

const ADMIN: Access = { agents: true, enroll: true, events: true, rules: true, incidents: true, ai: true, aiWrite: true, integrations: true, integrationsWrite: true, remediation: true };

const facts = (over: Partial<OverviewFacts> = {}): OverviewFacts => ({
  overview: overviewPayload({ total: 2, online: 2 }),
  range: '24h',
  agents: null,
  stats: null,
  ai: { ...healthyAi, enabled: false },
  channels: [],
  policies: [],
  failedDeliveries: 0,
  unassignedSevere: 0,
  approvals: { proposed: 0, tasks: 0 },
  actionsDone: 3,
  access: ADMIN,
  ...over,
});
const quiet = (agents = { total: 2, online: 2 }, open = 0) => {
  const o = overviewPayload(agents);
  return { ...o, incidents: { open, by_severity: {}, by_status: {} } };
};

describe('buildSummary', () => {
  const ch = channels[0]!;
  const cases: { name: string; f: OverviewFacts; tone: string; text: string | RegExp; covered?: string[] }[] = [
    { name: 'calm', f: facts({ overview: quiet() }), tone: 'ok', text: 'Nothing needs you right now: 2 agents reporting, no open incidents.' },
    { name: 'open incidents, all owned', f: facts({ overview: { ...quiet({ total: 2, online: 2 }, 3), incidents: { open: 3, by_severity: { high: 1 }, by_status: {} } } }), tone: 'neutral', text: '3 incidents are open and every high or critical one has an owner. Nothing else needs you right now: 2 agents reporting.' },
    { name: 'the brief example', f: facts({ overview: quiet({ total: 2, online: 1 }, 4), unassignedSevere: 1 }), tone: 'bad', text: '4 incidents are open; 1 high or critical incident has no owner. 1 of 2 agents is not reporting.', covered: ['incidents', 'agents'] },
    { name: 'no agents', f: facts({ overview: quiet({ total: 0, online: 0 }) }), tone: 'warn', text: 'No agents are enrolled yet, so ILIOS has nothing to watch.', covered: ['noagents'] },
    { name: 'none reporting', f: facts({ overview: quiet({ total: 1, online: 0 }) }), tone: 'bad', text: 'Your only agent is not reporting.' },
    { name: 'approvals only', f: facts({ overview: quiet(), approvals: { proposed: 2, tasks: 0 } }), tone: 'warn', text: '2 response actions awaiting approval.', covered: ['approvals'] },
    { name: 'only two problems are spoken', f: facts({ overview: quiet({ total: 2, online: 1 }), approvals: { proposed: 1, tasks: 0 }, failedDeliveries: 2 }), tone: 'warn', text: /^1 of 2 agents is not reporting\. 1 response action awaiting approval\.$/, covered: ['agents', 'approvals'] },
    { name: 'delivery failures', f: facts({ overview: quiet(), failedDeliveries: 3, channels: [ch], policies: [] }), tone: 'warn', text: '3 notifications could not be delivered in the last 24 hours.' },
  ];
  it.each(cases)('$name', ({ f, tone, text, covered }) => {
    const s = buildSummary(f)!;
    expect(s.tone).toBe(tone);
    if (typeof text === 'string') expect(s.text).toBe(text);
    else expect(s.text).toMatch(text);
    if (covered) expect(s.covered).toEqual(covered);
  });
  it('is null until the dashboard has loaded', () => expect(buildSummary(facts({ overview: undefined }))).toBeNull());
  it('leaves what it did not say to the list', () => {
    const f = facts({ overview: quiet({ total: 2, online: 1 }), approvals: { proposed: 1, tasks: 0 }, failedDeliveries: 2 });
    const s = buildSummary(f)!;
    expect(remainingAttention(f, s.covered).map((r) => r.key)).toEqual(['deliveries']);
  });
  it('offers "Add computer" only to those who may enrol', () => {
    expect(buildSummary(facts({ overview: quiet({ total: 0, online: 0 }) }))!.actions).toEqual([{ label: 'Add computer', to: '/agents/enroll' }]);
    expect(buildSummary(facts({ overview: quiet({ total: 0, online: 0 }), access: NO_ACCESS }))!.actions).toEqual([]);
  });
});

describe('buildPipeline', () => {
  const byId = (f: OverviewFacts) => Object.fromEntries(buildPipeline(f).nodes.map((n) => [n.id, n]));
  it('has the seven stages in order', () => {
    expect(buildPipeline(facts()).nodes.map((n) => n.id)).toEqual(['hosts', 'events', 'rules', 'incidents', 'ai', 'response', 'notify']);
  });
  it('puts the action on stages that are not set up', () => {
    const n = byId(facts({ overview: quiet({ total: 0, online: 0 }) }));
    expect(n.hosts!.action).toEqual({ label: 'Add computer', to: '/agents/enroll' });
    expect(n.hosts!.tone).toBe('off');
    expect(n.ai!.action?.label).toBe('Turn on AI analysis');
    expect(n.notify!.action?.label).toBe('Set up notifications');
  });
  it('withholds the action from users who cannot do it', () => {
    const n = byId(facts({ access: { ...ADMIN, enroll: false, aiWrite: false, integrationsWrite: false }, overview: quiet({ total: 0, online: 0 }) }));
    expect([n.hosts!.action, n.ai!.action, n.notify!.action]).toEqual([undefined, undefined, undefined]);
  });
  it('shows unknown stages as neutral without a number', () => {
    const n = byId(facts({ ai: null, approvals: null, channels: null, policies: null, stats: null }));
    for (const id of ['ai', 'response', 'notify', 'rules']) {
      expect(n[id]!.tone).toBe('neutral');
      expect(n[id]!.value).toBeUndefined();
    }
  });
  it('is healthy when everything is set up', () => {
    const c = { ...channels[0]!, enabled: true };
    const n = byId(facts({ channels: [c], policies: [{ ...policies[0]!, enabled: true, channel_ids: [c.id] }], ai: healthyAi }));
    expect(n.notify!.tone).toBe('ok');
    expect(n.hosts!.tone).toBe('ok');
    expect(n.hosts!.value).toBe('2 / 2');
    expect(n.ai!.value).toBe('On');
  });
  it('warns on failed deliveries and on waiting actions; labels the volume on the edges', () => {
    const c = { ...channels[0]!, enabled: true };
    const m = buildPipeline(facts({ channels: [c], policies: [{ ...policies[0]!, enabled: true, channel_ids: [c.id] }], failedDeliveries: 2, approvals: { proposed: 1, tasks: 1 } }));
    const n = Object.fromEntries(m.nodes.map((x) => [x.id, x]));
    expect(n.notify!.tone).toBe('warn');
    expect(n.response!.value).toBe('2');
    expect(m.edges[0]!.label).toBe('629 events');
    expect(m.edges[1]!.label).toBe('5 detections');
  });
  it('marks an incident stage bad for high severity and counts rules from the engine', () => {
    const o = overviewPayload({ total: 1, online: 1 });
    const n = byId(facts({ overview: o, stats: { rules: { loaded: 48, rejected: [] } } as never }));
    expect(n.incidents!.tone).toBe('bad');
    expect(n.incidents!.sublabel).toBe('highest: High');
    expect(n.rules!.value).toBe('48');
    expect(highestSeverity({ low: 2 })).toBe('low');
    expect(highestSeverity({})).toBeNull();
  });
});

describe('AI analyses that failed', () => {
  const aiWith = (error: number, ok = 0) => ({ ...healthyAi, enabled: true, analyses_24h: { ...healthyAi.analyses_24h, ok, error } });
  it.each([
    [0, 4, 'ok', '4 analysed in 24h'],
    [2, 0, 'warn', '2 failed in 24h'],
    [1, 5, 'warn', '1 failed in 24h'],
  ])('%i failed, %i ok -> %s', (error, ok, tone, sub) => {
    const n = buildPipeline(facts({ ai: aiWith(error, ok) })).nodes.find((x) => x.id === 'ai')!;
    expect(n.tone).toBe(tone);
    expect(n.sublabel).toBe(sub);
  });
  it('reaches the sentence when nothing more important is there', () => {
    const s = buildSummary(facts({ overview: quiet(), ai: aiWith(2) }))!;
    expect(s.tone).toBe('warn');
    expect(s.text).toBe('2 AI analyses failed in the last 24 hours.');
  });
});

describe('one definition of "host"', () => {
  const ag = (id: string, over: Partial<Agent> = {}) => ({ id, name: 'DESKTOP-1', hostname: 'DESKTOP-1', system_id: 's', machine_id: 'm1', os_family: 'windows', status: 'active', online: true, last_seen_at: '2026-12-20T10:00:00Z', enrolled_at: '2026-12-01T10:00:00Z', created_at: '2026-12-01T10:00:00Z', ...over }) as Agent;
  // the server aggregate counts identities (2 agents, none online); the list proves it is one computer that reports
  const f = facts({ overview: quiet({ total: 2, online: 0 }), agents: [ag('a1', { online: true }), ag('a2', { online: false, last_seen_at: '2026-12-10T10:00:00Z' })] });
  it('counts a computer enrolled twice once, by its current identity', () => {
    expect(hostCounts(f)).toMatchObject({ total: 1, online: 1, offline: 0, windows: 1 });
    expect(buildPipeline(f).nodes[0]).toMatchObject({ value: '1 / 1', tone: 'ok' });
    expect(buildSummary(f)!.text).toBe('Nothing needs you right now: 1 agent reporting, no open incidents.');
  });
  it('does not ask for attention because a computer that is often switched off is off', () => {
    const laptop = ag('l', { machine_id: 'm2', online: false, often_off: true });
    const f = facts({ overview: quiet({ total: 2, online: 1 }), agents: [ag('a'), laptop] });
    expect(hostCounts(f)).toMatchObject({ total: 2, online: 1, offline: 1, away: 1 });
    expect(buildSummary(f)?.text).toContain('Nothing needs you right now');
    expect(remainingAttention(f, [])).toEqual([]);
    expect(buildPipeline(f).nodes[0]).toMatchObject({ tone: 'ok', sublabel: 'the others are often switched off' });
    const other = facts({ overview: quiet({ total: 3, online: 1 }), agents: [ag('a'), laptop, ag('s', { machine_id: 'm3', online: false })] });
    expect(buildSummary(other)?.text).toContain('1 of 3 agents is not reporting.');
  });
  it('falls back to the server aggregate without the list', () => {
    expect(hostCounts({ ...f, agents: null })).toMatchObject({ total: 2, online: 0 });
  });
  it('ignores revoked identities and respects the system filter', () => {
    const g = facts({ agents: [ag('a1'), ag('b1', { machine_id: 'm2', system_id: 'other' }), ag('r1', { machine_id: 'm3', status: 'revoked' })], systemId: 's' });
    expect(hostCounts(g)!.total).toBe(1);
  });
});
