import { describe, expect, it } from 'vitest';
import type { Agent, ModuleReport, SystemRecord } from '../../api/types';
import { countsBySystem, healthBar, systemSentence, systemsSentence } from './systemSummary';
import { systemTree } from './systemTree';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const ag = (o: Partial<Agent>): Agent => ({ id: 'a1', name: 'DESKTOP-1', hostname: 'DESKTOP-1', os_family: 'windows', status: 'active', online: true, last_seen_at: new Date(NOW).toISOString(), ...o }) as Agent;
const mod = (id: string, enabled: boolean, state: ModuleReport['health']['state'] = 'healthy'): ModuleReport => ({ manifest: { id, name: id }, enabled, capabilities: [], health: { state } }) as unknown as ModuleReport;
const sys = (o: Partial<SystemRecord>): SystemRecord => ({ id: 's', name: 'Web shop', agent_count: 2, online_count: 1, open_incidents: 0, ...o }) as SystemRecord;

describe('systemTree', () => {
  it('system → agents → data sources, problems first and counted', () => {
    const a = ag({ online: false, last_seen_at: new Date(NOW - 3 * 3_600_000).toISOString() });
    const detail = { ...a, modules: [mod('windows.registry', true), mod('windows.eventlog', true, 'failed'), mod('windows.process', false)] };
    const [root] = systemTree({ id: 's', name: 'Web shop' }, [a], new Map([['a1', detail]]), NOW);
    expect(root).toMatchObject({ label: 'Web shop', meta: '1 host', tone: 'warn' });
    const agent = root!.children![0]!;
    expect(agent).toMatchObject({ label: 'DESKTOP-1', tone: 'warn', badge: 1 });
    expect(JSON.stringify(root)).not.toContain('highlight');
    expect(agent.meta).toBe('Windows · offline, silent for 3 hours');
    expect(agent.children!.map((c) => [c.label, c.meta])).toEqual([['windows.eventlog', 'failing'], ['windows.process', 'off'], ['windows.registry', 'collecting']]);
    expect(agent.children![0]?.to).toContain('scope_type=agent&scope_id=a1');
  });
  it('an agent without a loaded detail has no sources drawn; retired agents are off', () => {
    const [root] = systemTree({ id: 's', name: 'S' }, [ag({}), ag({ id: 'a2', status: 'revoked' })], new Map(), NOW);
    expect(root?.children?.map((c) => [c.tone, c.children?.length])).toEqual([['ok', 0], ['off', 0]]);
    expect(root?.meta).toBe('1 host');
  });
});

describe('system sentences', () => {
  it('health bar never exceeds the total', () => expect(healthBar({ total: 2, reporting: 5 })).toEqual({ online: 2, offline: 0, total: 2 }));
  it('one system', () => {
    expect(systemSentence(sys({}))).toEqual({ sentence: 'In Web shop, 1 of 2 hosts is reporting. No open incidents.', tone: 'warn' });
    expect(systemSentence(sys({ online_count: 2, open_incidents: 3 })).sentence).toBe('In Web shop, all 2 hosts are reporting. 3 incidents are open.');
    expect(systemSentence(sys({ agent_count: 0, online_count: 0 })).tone).toBe('neutral');
  });
  it('counts computers, not identities: one computer enrolled twice is one host', () => {
    const agents = [ag({ id: 'x', system_id: 's', machine_id: 'm', online: false, last_seen_at: '2026-12-20T10:00:00Z' }), ag({ id: 'y', system_id: 's', machine_id: 'm', online: true, last_seen_at: '2026-12-20T11:00:00Z' })];
    const by = countsBySystem(agents);
    expect(by.get('s')).toEqual({ total: 1, reporting: 1, away: 0 });
    expect(systemSentence(sys({ agent_count: 2, online_count: 1 }), by).sentence).toBe('In Web shop, its host is reporting. No open incidents.');
  });
  it('the list', () => {
    expect(systemsSentence([sys({}), sys({ id: 't', online_count: 2 }), sys({ id: 'u', agent_count: 0, online_count: 0 })]).sentence).toBe('3 systems: 1 fully reporting, 1 with hosts that are silent, 1 without any host.');
    expect(systemsSentence([]).tone).toBe('neutral');
  });
});
