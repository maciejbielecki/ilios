import { describe, expect, it } from 'vitest';
import type { ModuleReport } from '../../api/types';
import { collectsGraph, moduleTone } from './collects';

const mod = (id: string, enabled: boolean, state: ModuleReport['health']['state'] = 'healthy'): ModuleReport =>
  ({ manifest: { id, name: id.toUpperCase() }, enabled, capabilities: [], health: { state, detail: '', events_emitted: 0, events_dropped: 0, errors: 0, restarts: 0 } }) as unknown as ModuleReport;

describe('moduleTone', () => {
  it.each([[mod('a', false), 'off'], [mod('a', true, 'disabled'), 'off'], [mod('a', true, 'failed'), 'bad'], [mod('a', true, 'degraded'), 'warn'], [mod('a', true), 'ok']] as const)('%#', (m, t) => expect(moduleTone(m)).toBe(t));
  it('prefers the live health map', () => expect(moduleTone(mod('a', true), { ...mod('a', true).health, state: 'failed' })).toBe('bad'));
});

describe('collectsGraph', () => {
  it('connects modules to the kinds of events they produce, with state', () => {
    const g = collectsGraph([mod('windows.process', true), mod('agent.fim', false), mod('core.thing', true)]);
    expect(g.skipped).toBe(1);
    expect(g.nodes.filter((n) => n.column === 0).map((n) => [n.id, n.tone])).toEqual([['m:agent.fim', 'off'], ['m:windows.process', 'ok']]);
    const file = g.nodes.find((n) => n.id === 'c:file');
    expect(file).toMatchObject({ label: 'file events', tone: 'off', sublabel: 'no source on' });
    expect(g.nodes.find((n) => n.id === 'c:process')).toMatchObject({ tone: 'ok', sublabel: '1 of 1 source on' });
    expect(g.edges).toContainEqual({ from: 'm:windows.process', to: 'c:process', muted: false, dashed: false });
  });
  it('caps the modules drawn and counts the rest', () => {
    const g = collectsGraph([mod('windows.process', true), mod('windows.registry', true), mod('windows.network', true)], {}, { max: 2 });
    expect(g.more).toBe(1);
    expect(g.nodes.filter((n) => n.column === 0)).toHaveLength(2);
  });
  it('is empty for no modules', () => expect(collectsGraph([])).toMatchObject({ nodes: [], edges: [], skipped: 0 }));
});

describe('collectsGraph of an agent that is not reporting', () => {
  it('never shows OK: neutral tone and "when last reported"', () => {
    const g = collectsGraph([mod('windows.process', true), mod('agent.fim', false)], {}, { stale: true });
    expect(g.nodes.find((n) => n.id === 'm:windows.process')).toMatchObject({ tone: 'neutral', sublabel: 'collecting when last reported' });
    expect(g.nodes.find((n) => n.id === 'm:agent.fim')).toMatchObject({ tone: 'off', sublabel: 'off' });
    expect(g.nodes.find((n) => n.id === 'c:process')?.tone).toBe('neutral');
  });
});

import { agentSentence } from './collects';
describe('agentSentence', () => {
  const NOW = Date.parse('2026-12-20T12:00:00Z');
  const base = { name: 'DESKTOP-1', hostname: 'DESKTOP-1', status: 'active', online: true, last_seen_at: '2026-12-20T11:59:00Z' };
  it.each([
    [base, [mod('a', true), mod('b', true)], 'ok', 'DESKTOP-1 is reporting. All 2 modules work.'],
    [base, [mod('a', true), mod('b', true, 'failed')], 'warn', 'DESKTOP-1 is reporting. 1 of 2 modules need a look.'],
    [base, [mod('a', true), mod('b', false)], 'ok', 'DESKTOP-1 is reporting. All modules that are on work; 1 is off.'],
    [{ ...base, online: false, last_seen_at: '2026-12-20T09:00:00Z' }, [], 'warn', 'DESKTOP-1 has been silent for 3 hours. Check that the computer is on and the agent service is running. It has not reported its modules yet.'],
    [{ ...base, status: 'revoked' }, [], 'off', 'DESKTOP-1’s identity is revoked: it can no longer connect.'],
  ] as const)('%#', (a, mods, tone, text) => {
    expect(agentSentence(a, mods as never, {}, NOW)).toEqual({ tone, text });
  });
});
