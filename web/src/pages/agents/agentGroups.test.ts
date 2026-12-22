import { describe, expect, it } from 'vitest';
import type { Agent } from '../../api/types';
import { agentsOverview, computerCounts, groupComputers, hostAgents, identitiesText, silentFor } from './agentGroups';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const ago = (h: number) => new Date(NOW - h * 3_600_000).toISOString();
const a = (o: Partial<Agent>): Agent => ({ id: 'x', name: 'DESKTOP-1', hostname: 'DESKTOP-1', system_id: 's', machine_id: 'm1', status: 'active', online: true, last_seen_at: ago(0), enrolled_at: ago(100), created_at: ago(100), ...o }) as Agent;

describe('groupComputers', () => {
  it('folds re-enrolled identities into one computer with the active agent as current', () => {
    const list = [a({ id: 'old1', status: 'revoked', last_seen_at: ago(50) }), a({ id: 'cur' }), a({ id: 'old2', status: 'revoked', last_seen_at: ago(20) })];
    const g = groupComputers(list);
    expect(g).toHaveLength(1);
    expect(g[0]?.current.id).toBe('cur');
    expect(g[0]?.retired.map((x) => x.id)).toEqual(['old2', 'old1']);
    expect(identitiesText(g[0]!)).toBe('current agent + 2 revoked or disabled identities');
  });
  it('an identity without a machine id is its own computer', () => {
    expect(groupComputers([a({ id: '1', machine_id: null }), a({ id: '2', machine_id: null }), a({ id: '3', machine_id: null })])).toHaveLength(3);
  });
  it('one computer enrolled twice (both active) is one host in the state of the identity seen last', () => {
    const list = [a({ id: 'x', status: 'active', online: false, last_seen_at: ago(9) }), a({ id: 'y', status: 'active', online: true, last_seen_at: ago(0) })];
    expect(computerCounts(list)).toEqual({ total: 1, reporting: 1, away: 0 });
    expect(hostAgents(list).map((x) => x.id)).toEqual(['y']);
    expect(identitiesText(groupComputers(list)[0]!)).toBe('current agent + 1 older identity of the same computer');
    expect(computerCounts([a({ status: 'revoked' })])).toEqual({ total: 0, reporting: 0, away: 0 });
  });
  it('a computer with only retired identities shows the newest one', () => {
    const g = groupComputers([a({ id: '1', status: 'revoked', last_seen_at: ago(9) }), a({ id: '2', status: 'disabled', last_seen_at: ago(3) })]);
    expect(g[0]?.current.id).toBe('2');
    expect(identitiesText(g[0]!)).toBe('no active agent + 1 revoked or disabled identity');
  });
  it('says nothing for a single agent', () => expect(identitiesText(groupComputers([a({})])[0]!)).toBe(''));
});

describe('agentsOverview', () => {
  it('writes the sentence of the brief and ignores retired identities', () => {
    const list = [a({ id: '1', machine_id: 'm1', name: 'DESKTOP-1', online: false, last_seen_at: ago(3) }), a({ id: '2', machine_id: 'm2', name: 'SRV', hostname: 'SRV' }), a({ id: '3', machine_id: 'm2', status: 'revoked' })];
    const o = agentsOverview(list, NOW);
    expect(o.sentence).toBe('1 of 2 agents is reporting. DESKTOP-1 has been silent for 3 hours.');
    expect(o).toMatchObject({ reporting: 1, total: 2, tone: 'warn' });
  });
  it('handles all reporting, none, and an empty fleet', () => {
    expect(agentsOverview([a({})], NOW)).toMatchObject({ sentence: '1 of 1 agent is reporting.', tone: 'ok' });
    expect(agentsOverview([a({ online: false, last_seen_at: null })], NOW).sentence).toBe('0 of 1 agent is reporting. DESKTOP-1 has never reported.');
    expect(agentsOverview([], NOW).tone).toBe('neutral');
  });
  it('does not worry about a computer that is often switched off', () => {
    const laptop = a({ id: 'l', machine_id: 'l', name: 'LAPTOP', online: false, often_off: true, last_seen_at: ago(3) });
    expect(agentsOverview([a({}), laptop], NOW)).toMatchObject({
      sentence: '1 of 2 agents is reporting. 1 computer that is often switched off is not connected now.', tone: 'ok', reporting: 1, total: 2, away: 1,
    });
    // the others still count
    expect(agentsOverview([a({ online: false, last_seen_at: ago(1) }), laptop], NOW)).toMatchObject({ tone: 'bad', away: 1 });
  });
  it('silentFor', () => {
    expect(silentFor(ago(0.2), NOW)).toBe('12 minutes');
    expect(silentFor(ago(72), NOW)).toBe('3 days');
    expect(silentFor(null, NOW)).toBeNull();
  });
});
