import { describe, expect, it } from 'vitest';
import type { Agent, DetectionRuleSummary } from '../../api/types';
import { rulesOverview, ruleReach } from './rulesOverview';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const hoursAgo = (h: number) => new Date(NOW - h * 3_600_000).toISOString();
const rule = (o: Partial<DetectionRuleSummary>): DetectionRuleSummary => ({ id: 'r', name: 'R', description: '', severity: 'low', category: 'x', enabled: true, source: 'builtin', os: null, mitre: [], tags: [], kind: 'match', version: 1, hit_count: 0, last_hit_at: null, overridden: false, created_by: null, created_at: '', updated_at: '', load_errors: null, ...o });
const agent = (os: 'windows' | 'linux', status: Agent['status'] = 'active') => ({ id: Math.random().toString(), os_family: os, status }) as Agent;

describe('ruleReach', () => {
  const agents = [agent('windows'), agent('windows'), agent('linux', 'revoked')];
  it.each([
    [rule({}), 'yes', 'Yes, 2 hosts'],
    [rule({ os: 'windows' }), 'yes', 'Yes, 2 hosts'],
    [rule({ os: 'linux' }), 'no-host', 'No Linux host'],
    [rule({ enabled: false }), 'off', 'Turned off'],
    [rule({ load_errors: [{ message: 'bad' }] }), 'rejected', 'Rejected by the engine'],
  ])('%#', (r, state, text) => {
    expect(ruleReach(r, agents)).toMatchObject({ state, text });
  });
  it('is unknown without agents and has no host with an empty fleet', () => {
    expect(ruleReach(rule({}), undefined).state).toBe('unknown');
    expect(ruleReach(rule({}), [])).toMatchObject({ state: 'no-host', text: 'No host enrolled' });
    expect(ruleReach(rule({}), [agent('linux')]).text).toBe('Yes, 1 host');
  });
});

describe('rulesOverview', () => {
  const agents = [agent('windows')];
  it('writes the sentence of the brief', () => {
    const rules = [
      rule({ id: 'a', last_hit_at: hoursAgo(2) }),
      rule({ id: 'b', last_hit_at: hoursAgo(30) }),
      rule({ id: 'c', os: 'linux' }),
      rule({ id: 'd', enabled: false, last_hit_at: hoursAgo(1) }),
      rule({ id: 'e', load_errors: [{ message: 'x' }] }),
    ];
    const o = rulesOverview(rules, agents, NOW);
    expect(o.sentence).toBe('4 rules are on; 2 cannot fire (1 rejected by the engine, 1 limited to an OS with no enrolled host); 2 fired in the last 24 hours.');
    expect(o).toMatchObject({ on: 4, firedLast24h: 2, tone: 'bad' });
  });
  it('is calm when everything can fire', () => {
    const o = rulesOverview([rule({ id: 'a' })], agents, NOW);
    expect(o.sentence).toBe('1 rule is on; none fired in the last 24 hours.');
    expect(o.tone).toBe('ok');
  });
  it('copes with an empty list and unknown agents', () => {
    expect(rulesOverview([], agents, NOW)).toMatchObject({ on: 0, tone: 'neutral' });
    expect(rulesOverview([rule({})], undefined, NOW).cannotFire).toEqual({ rejected: 0, noHost: 0 });
  });
});
