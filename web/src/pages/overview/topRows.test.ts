import { describe, expect, it } from 'vitest';
import type { Agent } from '../../api/types';
import { buildHostRows, buildRuleRows, duplicateNote, stateWord } from './topRows';

const host = (agent_id: string, events: number) => ({ agent_id, host: 'DESKTOP-F7HPTJJ', os_family: 'windows' as const, events, incidents: 0 });
const agent = (id: string, status: Agent['status'], online = false) => ({ id, name: 'DESKTOP-F7HPTJJ', status, online, enrolled_at: '2026-12-10T10:00:00Z', last_seen_at: null }) as unknown as Agent;

describe('buildHostRows', () => {
  const top = [host('a1', 900), host('a2', 40), host('a3', 7)];
  const agents = [agent('a1', 'active', true), agent('a2', 'revoked'), agent('a3', 'revoked')];
  it('marks repeated host names and takes each agent state from /agents', () => {
    const rows = buildHostRows(top, agents);
    expect(rows.map((r) => r.ambiguous)).toEqual([true, true, true]);
    expect(rows.map((r) => stateWord(r))).toEqual(['', 'revoked', 'revoked']);
  });
  it('explains the repetition in words', () => {
    expect(duplicateNote(buildHostRows(top, agents))).toBe('DESKTOP-F7HPTJJ appears 3 times: 3 agents report under that name (1 active, 2 revoked).');
  });
  it('stays honest without the agent list', () => {
    const rows = buildHostRows(top, null);
    expect(rows.every((r) => r.state === 'unknown')).toBe(true);
    expect(duplicateNote(rows)).toContain('3 state unknown');
  });
  it('says nothing for distinct hosts', () => {
    const rows = buildHostRows([host('a1', 1), { ...host('a2', 1), host: 'other' }], null);
    expect(duplicateNote(rows)).toBeNull();
    expect(rows[0]!.ambiguous).toBe(false);
  });
  it('flags an offline active agent', () => {
    expect(stateWord({ state: 'active', online: false })).toBe('offline');
    expect(stateWord({ state: 'disabled', online: false })).toBe('disabled');
  });
});

describe('buildRuleRows', () => {
  it('shows the rule id only when two rules share a title', () => {
    const rows = buildRuleRows([
      { rule_id: 'a.one', rule_name: 'Suspicious login', count: 3 },
      { rule_id: 'b.two', rule_name: 'suspicious login', count: 2 },
      { rule_id: 'c', rule_name: '', count: 1 },
    ]);
    expect(rows.map((r) => r.ambiguous)).toEqual([true, true, false]);
    expect(rows[2]!.name).toBe('c');
  });
});
