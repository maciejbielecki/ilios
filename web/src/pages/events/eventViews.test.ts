import { describe, expect, it } from 'vitest';
import type { ModuleCatalogEntry, ModuleConfig } from '../../api/types';
import { fx } from '../../test/fixtures/events';
import { collectorVerdict, offSentence } from './eventCollectors';
import { carryCommonFilters, filterChipText, rangePhrase, VIEW_CATEGORIES, VIEW_MODULES, VIEW_ORDER, VIEW_PATH } from './eventFields';

describe('view tabs', () => {
  it('orders the views by how often an administrator needs them', () => {
    expect(VIEW_ORDER).toEqual(['logs', 'processes', 'network', 'files', 'databases', 'applications']);
    expect(Object.keys(VIEW_PATH).sort()).toEqual(Object.keys(VIEW_CATEGORIES).sort());
  });

  it('carries only the filters that apply to every view', () => {
    const q = carryCommonFilters('?range=7d&system=s1&agent=a1&os=linux&severity_min=high&q=ssh&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z');
    const p = new URLSearchParams(q);
    expect(Object.fromEntries(p)).toEqual({
      range: '7d', system: 's1', agent: 'a1', os: 'linux', severity_min: 'high', q: 'ssh', from: '2026-12-01T00:00:00Z', to: '2026-12-02T00:00:00Z',
    });
  });

  it('drops view-specific filters and returns nothing when none are set', () => {
    expect(carryCommonFilters('?action=process_start&user=root&host=h&process=bash&ip=1.2.3.4&path=/tmp&module=agent.fim&range=1h')).toBe('?range=1h');
    expect(carryCommonFilters('?action=process_start&user=root')).toBe('');
    expect(carryCommonFilters('')).toBe('');
  });
});

describe('labels', () => {
  it('writes facet chips as "Label: value"', () => {
    expect(filterChipText('process', 'powershell')).toBe('Process: powershell');
    expect(filterChipText('ip', '10.0.0.1')).toBe('IP address: 10.0.0.1');
    expect(filterChipText('action', 'process_start')).toBe('Action: process_start');
  });

  it('describes the time range in words', () => {
    expect(rangePhrase('24h')).toBe('in the last 24 hours');
    expect(rangePhrase('1h')).toBe('in the last hour');
    expect(rangePhrase('15m')).toBe('in the last 15 minutes');
    expect(rangePhrase('7d')).toBe('in the last 7 days');
    expect(rangePhrase('24h', '2026-12-01T00:00:00Z')).toBe('in the selected time range');
  });
});

describe('collector verdict', () => {
  const catalog = fx.moduleCatalog as { items: ModuleCatalogEntry[] };
  const configs = fx.moduleConfigsDatabaseOff as { items: ModuleConfig[] };
  const cfg = (over: Partial<ModuleConfig>): ModuleConfig => ({ ...(configs.items[0] as ModuleConfig), ...over });

  it('maps every view to the modules that feed it', () => {
    expect(VIEW_MODULES.databases).toEqual(['agent.database']);
    expect(VIEW_MODULES.files).toContain('agent.fim');
    for (const v of VIEW_ORDER) expect(VIEW_MODULES[v].length).toBeGreaterThan(0);
  });

  it('reports a collector that is switched off globally', () => {
    const v = collectorVerdict('databases', catalog.items, configs.items);
    expect(v.kind).toBe('off');
    if (v.kind === 'off') {
      expect(v.collectors).toEqual([{ id: 'agent.database', name: 'Database security', state: 'off' }]);
      expect(offSentence(v.collectors)).toBe('The Database security collector (agent.database) is turned off for all agents.');
    }
  });

  it('uses enabled_by_default when there is no configuration', () => {
    expect(collectorVerdict('databases', catalog.items, []).kind).toBe('off');
    expect(collectorVerdict('files', catalog.items, []).kind).toBe('on');
  });

  it('counts an override that enables the module for one agent', () => {
    const v = collectorVerdict('databases', catalog.items, [...configs.items, cfg({ id: 'x', scope_type: 'agent', scope_id: 'a1', enabled: true })]);
    expect(v.kind).toBe('on');
  });

  it('is unknown when nothing is known about the modules of the view', () => {
    expect(collectorVerdict('network', catalog.items, configs.items).kind).toBe('unknown');
    expect(collectorVerdict('databases', [], []).kind).toBe('unknown');
  });

  it('names every collector when several are off', () => {
    const text = offSentence([
      { id: 'linux.network', name: 'Network', state: 'off' },
      { id: 'windows.network', name: 'Windows network', state: 'off' },
    ]);
    expect(text).toContain('Network (linux.network), Windows network (windows.network)');
    expect(text).toContain('are turned off for all agents');
  });
});
