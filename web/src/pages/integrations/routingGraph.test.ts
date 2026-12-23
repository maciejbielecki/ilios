import { describe, expect, it } from 'vitest';
import type { NotificationChannel, NotificationPolicy } from '../../api/types';
import channelsJson from '../../test/fixtures/integrations/channels.json';
import policiesJson from '../../test/fixtures/integrations/policies.json';
import { buildRoutingGraph, channelState, MAX_POLICIES, routingSummary, severityWords } from './routingGraph';

const channels = channelsJson as unknown as NotificationChannel[];
const policies = policiesJson as unknown as NotificationPolicy[];
const opts = { sysName: (id: string) => `sys-${id}`, kindLabel: (k: string) => k.toUpperCase() };

const ch = (over: Partial<NotificationChannel>): NotificationChannel => ({ ...channels[0]!, ...over });
const pol = (over: Partial<NotificationPolicy>): NotificationPolicy => ({ ...policies[0]!, ...over });

const node = (g: ReturnType<typeof buildRoutingGraph>, id: string) => g.nodes.find((n) => n.id === id)!;
const edge = (g: ReturnType<typeof buildRoutingGraph>, from: string, to: string) => g.edges.find((e) => e.from === from && e.to === to);

describe('buildRoutingGraph', () => {
  it('with nothing configured still lists every trigger, all of them "nobody is told", and has no edges', () => {
    const g = buildRoutingGraph([], [], opts);
    expect(g.nodes.filter((n) => n.column === 0)).toHaveLength(8);
    expect(g.nodes.every((n) => n.column === 0 && n.sublabel === 'nobody is told')).toBe(true);
    expect(g.edges).toEqual([]);
    expect(g.hidden).toEqual({ policies: 0, channels: 0 });
  });

  it('draws the real fixtures: an active policy to its channel, a disabled one dashed and muted', () => {
    const g = buildRoutingGraph(policies, channels, opts);
    const active = policies.find((p) => p.enabled)!;
    const off = policies.find((p) => !p.enabled)!;
    expect(node(g, `p:${active.id}`).tone).toBeUndefined();
    expect(node(g, `p:${off.id}`).tone).toBe('off');
    expect(node(g, `p:${off.id}`).value).toBe('Off');
    const live = edge(g, `p:${active.id}`, `c:${active.channel_ids[0]}`)!;
    expect(live.dashed).toBeFalsy();
    for (const id of off.channel_ids) expect(edge(g, `p:${off.id}`, `c:${id}`)).toMatchObject({ dashed: true, muted: true });
    expect(edge(g, 't:incident_created', `p:${off.id}`)).toMatchObject({ dashed: true });
    // the channels only the disabled policy points at have no active policy
    expect(node(g, `c:${off.channel_ids[0]}`).sublabel).toContain('no active policy sends here');
  });

  it('a policy with several triggers and several channels fans out one edge each', () => {
    const p = pol({ id: 'p1', name: 'multi', enabled: true, triggers: ['incident_created', 'agent_offline', 'incident_escalated'], channel_ids: ['c1', 'c2'] });
    const g = buildRoutingGraph([p], [ch({ id: 'c1', name: 'mail' }), ch({ id: 'c2', name: 'hook' })], opts);
    expect(g.edges.filter((e) => e.to === 'p:p1').map((e) => e.from).sort()).toEqual(['t:agent_offline', 't:incident_created', 't:incident_escalated']);
    expect(g.edges.filter((e) => e.from === 'p:p1').map((e) => e.to).sort()).toEqual(['c:c1', 'c:c2']);
    // a trigger no policy listens to has no edge
    expect(g.edges.some((e) => e.from === 't:agent_online')).toBe(false);
  });

  it('a scoped policy says so in its sublabel and title', () => {
    const p = pol({ id: 'p1', system_ids: ['s1', 's2'], categories: ['credential_access', 'execution'], min_severity: 'high', channel_ids: [] });
    const n = node(buildRoutingGraph([p], [], opts), 'p:p1');
    expect(n.sublabel).toContain('High and above');
    expect(n.sublabel).toContain('2 systems · Credential access +1');
    expect(n.title).toContain('sys-s1, sys-s2');
  });

  it('an unscoped policy is said to cover all systems on its triggers', () => {
    const p = pol({ id: 'p1', system_ids: [], categories: [], min_severity: 'critical', triggers: ['incident_created'], channel_ids: [] });
    expect(node(buildRoutingGraph([p], [], opts), 't:incident_created').sublabel).toBe('Critical only, all systems');
    const scoped = pol({ id: 'p2', system_ids: ['s1'], min_severity: 'low', triggers: ['incident_created'], channel_ids: [] });
    expect(node(buildRoutingGraph([scoped], [], opts), 't:incident_created').sublabel).toBe('Low and above, some systems only');
  });

  it('an active policy with no channel is flagged and has no outgoing edge', () => {
    const g = buildRoutingGraph([pol({ id: 'p1', enabled: true, channel_ids: [] })], [ch({ id: 'c1' })], opts);
    expect(node(g, 'p:p1').tone).toBe('warn');
    expect(node(g, 'p:p1').sublabel).toContain('Sends nowhere: no channel chosen');
    expect(g.edges.some((e) => e.from === 'p:p1')).toBe(false);
  });

  it('a channel no policy uses has no edge (the kit marks it as not connected) and says so', () => {
    const g = buildRoutingGraph([pol({ id: 'p1', channel_ids: ['c1'] })], [ch({ id: 'c1', name: 'a' }), ch({ id: 'c2', name: 'b' })], opts);
    expect(g.edges.some((e) => e.to === 'c:c2')).toBe(false);
    expect(node(g, 'c:c2').sublabel).toContain('no active policy sends here');
    expect(node(g, 'c:c2').title).toBe('No policy points at this channel');
  });

  it('a failing channel is bad and the edge into it is bad when the policy is active', () => {
    const failing = ch({ id: 'c1', name: 'ops webhook', last_delivery_status: 'failed', last_test_ok: true });
    const g = buildRoutingGraph([pol({ id: 'p1', enabled: true, channel_ids: ['c1'] })], [failing], opts);
    expect(node(g, 'c:c1').tone).toBe('bad');
    expect(node(g, 'c:c1').sublabel).toContain('last delivery failed');
    expect(edge(g, 'p:p1', 'c:c1')!.tone).toBe('bad');
  });

  it('channel states: ok, failed (delivery or test), never used, off', () => {
    expect(channelState(ch({ last_delivery_status: 'sent' }))).toBe('ok');
    expect(channelState(ch({ last_delivery_status: 'failed' }))).toBe('failed');
    expect(channelState(ch({ last_delivery_status: null, last_test_ok: false }))).toBe('failed');
    expect(channelState(ch({ last_delivery_status: 'sent', last_test_ok: false }))).toBe('ok');
    expect(channelState(ch({ last_delivery_status: null, last_test_ok: null }))).toBe('never');
    expect(channelState(ch({ enabled: false, last_delivery_status: 'failed' }))).toBe('off');
  });

  it('caps the policies and says how many are left out; channels of drawn policies are never cut', () => {
    const many = Array.from({ length: MAX_POLICIES + 6 }, (_, i) => pol({ id: `p${i}`, name: `policy ${String(i).padStart(2, '0')}`, enabled: true, channel_ids: [`c${i}`] }));
    const chans = many.map((_, i) => ch({ id: `c${i}`, name: `chan ${i}` }));
    const g = buildRoutingGraph(many, chans, opts);
    expect(g.nodes.filter((n) => n.column === 1)).toHaveLength(MAX_POLICIES);
    expect(g.hidden.policies).toBe(6);
    for (const e of g.edges) {
      expect(g.nodes.some((n) => n.id === e.from)).toBe(true);
      expect(g.nodes.some((n) => n.id === e.to)).toBe(true);
    }
  });

  it('links policy and channel nodes through the href callback', () => {
    const g = buildRoutingGraph([pol({ id: 'p1', channel_ids: ['c1'] })], [ch({ id: 'c1' })], { ...opts, href: (k, id) => `?sel=${k}:${id}` });
    expect(node(g, 'p:p1').to).toBe('?sel=policy:p1');
    expect(node(g, 'c:c1').to).toBe('?sel=channel:c1');
    expect(node(g, 't:incident_created').to).toBeUndefined();
  });
});

describe('severityWords', () => {
  it.each([
    ['info', 'Every severity'],
    ['low', 'Low and above'],
    ['high', 'High and above'],
    ['critical', 'Critical only'],
    [4, 'Critical only'],
  ])('%s -> %s', (v, text) => expect(severityWords(v)).toBe(text));
});

describe('routingSummary', () => {
  it('empty system: tells what to do first', () => {
    const s = routingSummary([], []);
    expect(s.tone).toBe('warn');
    expect(s.text).toMatch(/Add a channel .* then a policy/);
  });

  it('no active policy', () => {
    const s = routingSummary([pol({ enabled: false })], [ch({})]);
    expect(s.tone).toBe('warn');
    expect(s.text).toContain('no policy is turned on');
  });

  it('names what goes where, then the unused channel and the failed delivery', () => {
    const p = pol({ id: 'p1', name: 'On-call', enabled: true, min_severity: 'high', triggers: ['incident_created', 'incident_escalated'], channel_ids: ['c1', 'c2'] });
    const s = routingSummary(
      [p],
      [ch({ id: 'c1', name: 'e-mail', last_delivery_status: 'sent' }), ch({ id: 'c2', name: 'ops webhook', last_delivery_status: 'failed' }), ch({ id: 'c3', name: 'spare' })],
    );
    expect(s.text).toBe(
      "Policy 'On-call': new incidents and incidents that become more severe go to 'e-mail' and 'ops webhook'. Incidents count from High severity up. 1 channel is not used by any active policy. The last delivery to 'ops webhook' failed. Nobody is told when ILIOS itself has a problem.",
    );
    expect(s.tone).toBe('bad');
  });

  it('everything fine is ok; every kind of event is summed up', () => {
    const all = pol({ id: 'p1', name: 'All', enabled: true, min_severity: 'info', channel_ids: ['c1'], triggers: ['incident_created', 'incident_escalated', 'incident_status_changed', 'incident_ai_analyzed', 'agent_offline', 'agent_online', 'remediation_pending', 'system_health'] });
    const s = routingSummary([all], [ch({ id: 'c1', name: 'mail', last_delivery_status: 'sent' })]);
    expect(s).toEqual({ tone: 'ok', text: "Policy 'All': everything ILIOS can report goes to 'mail'." });
  });

  it('the severity belongs to the incidents, not to the computers', () => {
    const one = (over: Partial<NotificationPolicy>) => routingSummary([pol({ id: 'p1', name: 'all', enabled: true, min_severity: 'low', channel_ids: ['c1'], triggers: ['incident_created', 'agent_offline'], ...over })], [ch({ id: 'c1', name: 'hook', last_delivery_status: 'sent' })]).text;
    expect(one({})).toContain("Policy 'all': new incidents from Low severity up and computers that stop reporting go to 'hook'.");
    expect(one({ min_severity: 'critical' })).toContain("new incidents of Critical severity and computers that stop reporting go to 'hook'.");
    expect(one({ min_severity: 'info' })).toContain("Policy 'all': new incidents and computers that stop reporting go to 'hook'.");
    // named in the policy, but never sent with this severity
    expect(one({ triggers: ['incident_created', 'agent_online'], min_severity: 'high' })).toContain("Policy 'all': new incidents from High severity up go to 'hook'.");
  });

  it('says calmly that nobody hears about ILIOS itself, and names the policy that could', () => {
    const hook = ch({ id: 'c1', name: 'hook', last_delivery_status: 'sent' });
    const p = pol({ id: 'p1', name: 'all', enabled: true, channel_ids: ['c1'], triggers: ['incident_created'] });
    const limited = pol({ id: 'p0', name: 'limited', enabled: true, channel_ids: ['c1'], triggers: ['incident_created'], categories: ['malware'] });
    const s = routingSummary([limited, p], [hook]);
    expect(s).toMatchObject({ tone: 'neutral', addHealth: { id: 'p1' } });
    expect(s.text).toMatch(/Nobody is told when ILIOS itself has a problem\.$/);
    expect(routingSummary([limited], [hook]).addHealth).toBeNull();
    // a policy that names the trigger in vain does not count
    expect(routingSummary([{ ...limited, triggers: ['system_health', 'incident_created'] }], [hook]).addHealth).toBeNull();
    expect(routingSummary([{ ...p, triggers: ['incident_created', 'system_health'] }], [hook])).not.toHaveProperty('addHealth');
  });

  it('an active policy whose channels are all off sends nothing', () => {
    const s = routingSummary([pol({ id: 'p1', enabled: true, channel_ids: ['c1'] })], [ch({ id: 'c1', enabled: false })]);
    expect(s.text).toContain('1 active policy has no working channel, so it sends nothing.');
    expect(s.tone).toBe('warn');
  });

  it('several failing channels are counted', () => {
    const s = routingSummary(
      [pol({ id: 'p1', enabled: true, channel_ids: ['c1', 'c2'] })],
      [ch({ id: 'c1', name: 'a', last_delivery_status: 'failed' }), ch({ id: 'c2', name: 'b', last_delivery_status: 'failed' })],
    );
    expect(s.text).toContain("The last delivery to 2 channels failed ('a' and 'b').");
  });
});

describe('trigger captions say only what applies', () => {
  const only = (t: string, over: Partial<NotificationPolicy>) => buildRoutingGraph([pol({ id: 'p1', enabled: true, triggers: [t], channel_ids: [], ...over })], [], opts);

  it.each([
    ['incident_created', { min_severity: 'high' }, 'High and above, all systems'],
    ['remediation_pending', { min_severity: 'low' }, 'Low and above, all systems'],
    // the minimum severity does not apply to these two
    ['agent_offline', { min_severity: 'high' }, 'all systems'],
    ['agent_offline', { min_severity: 'critical', system_ids: ['s1'] }, 'some systems only'],
    ['agent_offline', { categories: ['malware'] }, 'never sent: the policy is limited to something else'],
    ['system_health', { min_severity: 'critical' }, 'or works again'],
    ['system_health', { system_ids: ['s1'] }, 'never sent: the policy is limited to something else'],
    ['agent_online', { min_severity: 'low' }, 'all systems'],
    ['agent_online', { min_severity: 'info', system_ids: ['s1'] }, 'some systems only'],
  ])('%s %j', (t, over, text) => {
    expect(node(only(t, over as Partial<NotificationPolicy>), `t:${t}`).sublabel).toBe(text);
  });

  it('"came back online" never fires for a policy that needs more than Low, and its edge is dashed', () => {
    const g = only('agent_online', { min_severity: 'high' });
    expect(node(g, 't:agent_online').sublabel).toContain('never sent');
    expect(node(g, 't:agent_online').tone).toBe('warn');
    expect(edge(g, 't:agent_online', 'p:p1')).toMatchObject({ dashed: true, muted: true });
  });
});
