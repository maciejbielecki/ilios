import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, ModuleCatalogEntry, ModuleReport } from '../../api/types';
import { CoverageMap } from './CoverageMap';
import { cellState, coverageSummary } from './coverage';
import { dependencyLines } from './ModuleConfigEditor';
import { buildCoverage, catalogHealth, HOST_COLUMNS_MAX } from './health';

const manifest = (id: string, name: string, platforms: ('windows' | 'linux')[]) => ({ id, name, version: '1', description: '', kind: 'windows' as const, platforms, dependencies: [], config_schema: {}, default_settings: {}, enabled_by_default: true, capabilities: [], permissions: [], docs: '' });
const entry = (id: string, name: string, platforms: ('windows' | 'linux')[] = ['windows']): ModuleCatalogEntry => ({ manifest: manifest(id, name, platforms), agents_reporting: 1 });
const agent = (id: string, name: string, os: 'windows' | 'linux' = 'windows'): Agent => ({ id, name, hostname: name, os_family: os, status: 'active', system_id: 's' }) as Agent;
const report = (id: string, state: 'healthy' | 'failed', caps: { status: 'supported' | 'unavailable'; detail?: string }[]): ModuleReport => ({
  manifest: manifest(id, id, ['windows']),
  enabled: true,
  capabilities: caps.map((c, i) => ({ id: `cap${i}`, status: c.status, mechanism: 'm', detail: c.detail ?? '', requires_privilege: false })),
  health: { state, detail: state === 'failed' ? 'boom' : '', events_emitted: 0, events_dropped: 0, errors: 0, restarts: 0 },
});

describe('cellState names the stage 1 verdict', () => {
  it.each([
    [{ tone: 'good', text: 'Works on 2 of 2 agents' }, 'working'],
    [{ tone: 'warn', text: 'Needs attention on 1 agent' }, 'attention'],
    [{ tone: 'muted', text: 'Turned off' }, 'off'],
    [{ tone: 'muted', text: 'Works, with limits' }, 'limited'],
    [{ tone: 'muted', text: 'Not available on this OS' }, 'na'],
    [{ tone: 'muted', text: 'Not reported by these agents' }, 'unknown'],
  ] as const)('%j', (h, state) => expect(cellState(h)).toBe(state));
  it('agrees with catalogHealth for a failing and a healthy report', () => {
    const e = entry('windows.eventlog', 'Windows Event Log');
    const bad = catalogHealth(e, 'windows', { enabled: true, scoped: { agents: 1, reports: [report('windows.eventlog', 'failed', [{ status: 'unavailable' }])] } });
    expect(cellState(bad)).toBe('attention');
    const ok = catalogHealth(e, 'windows', { enabled: true, scoped: { agents: 1, reports: [report('windows.eventlog', 'healthy', [{ status: 'supported' }])] } });
    expect(cellState(ok)).toBe('working');
  });
});

describe('buildCoverage + coverageSummary', () => {
  const entries = [entry('windows.eventlog', 'Windows Event Log'), entry('windows.process', 'Processes'), entry('linux.process', 'Linux processes', ['linux'])];
  const hosts = [agent('a', 'DESKTOP-1'), agent('b', 'DESKTOP-2')];
  const ok = (id: string) => report(id, 'healthy', [{ status: 'supported' }]);
  const reports = new Map<string, ModuleReport[] | undefined>([
    ['a', [report('windows.eventlog', 'failed', [{ status: 'unavailable' }]), ok('windows.process')]],
    ['b', [ok('windows.eventlog'), ok('windows.process')]],
  ]);

  it('one column per host, one state per cell, with the brief’s sentence', () => {
    const { columns, rows } = buildCoverage(entries, hosts, reports, []);
    expect(columns.map((c) => c.label)).toEqual(['DESKTOP-1', 'DESKTOP-2']);
    expect(rows[0]?.cells.a?.state).toBe('attention');
    expect(rows[0]?.cells.b?.state).toBe('working');
    expect(rows[2]?.cells.a?.state).toBe('na');
    const s = coverageSummary(rows, columns);
    expect(s.sentence).toBe('1 of 2 data sources is collecting on both hosts. Windows Event Log needs attention on 1 host.');
    expect(s.tone).toBe('warn');
  });

  it('a host whose report has not loaded is unknown, not guessed', () => {
    const { rows } = buildCoverage(entries, hosts, new Map(), []);
    expect(rows[0]?.cells.a?.state).toBe('unknown');
  });

  it('turned off by configuration reads off', () => {
    const cfg = [{ id: 'c', scope_type: 'global' as const, scope_id: null, module_id: 'windows.process', enabled: false, settings: {}, updated_at: '' }];
    const { rows, columns } = buildCoverage(entries, hosts, reports, cfg);
    expect(rows[1]?.cells.a?.state).toBe('off');
    expect(coverageSummary(rows, columns).sentence).toContain('turned off');
  });

  it('switches to one column per OS above the host limit, from health_summary', () => {
    const many = Array.from({ length: HOST_COLUMNS_MAX + 1 }, (_, i) => agent(`h${i}`, `H${i}`));
    const withCounts: ModuleCatalogEntry = { ...entries[0]!, health_summary: { windows: { agents: 17, off: 0, working: 15, limited: 0, needs_attention: 2, not_available: 0 } } };
    const { columns, rows } = buildCoverage([withCounts], many, new Map(), []);
    expect(columns).toEqual([expect.objectContaining({ key: 'windows', kind: 'os', hosts: 17 })]);
    expect(rows[0]?.cells.windows?.state).toBe('attention');
    expect(coverageSummary(rows, columns).sentence).toContain('needs attention on 17 hosts');
  });

  it('ignores revoked agents and says so when nothing reported', () => {
    const { columns, rows } = buildCoverage(entries, [{ ...hosts[0]!, status: 'revoked' }], new Map(), []);
    expect(columns).toEqual([]);
    expect(coverageSummary(rows, columns).sentence).toBe('No data source has reported yet.');
  });
});

describe('dependencyLines', () => {
  it('names what stops when a source is off or failing, and stays silent when fine', () => {
    expect(dependencyLines('windows.process', { enabled: false, audience: 'all agents' }, []).warning).toMatch(/Turned off for all agents: detection rules that read process events cannot fire there/);
    expect(dependencyLines('windows.process', { enabled: true, audience: 'x' }, ['DESKTOP-1']).warning).toMatch(/Not working on DESKTOP-1/);
    expect(dependencyLines('windows.process', { enabled: true, audience: 'x' }, []).warning).toBeNull();
    expect(dependencyLines('core.server', { enabled: false, audience: 'x' }, [])).toEqual({ feeds: [], warning: null });
  });
});

describe('CoverageMap', () => {
  it('gives every cell a text alternative and opens the module for the host', async () => {
    const entries = [entry('windows.eventlog', 'Windows Event Log')];
    const hosts = [agent('a', 'DESKTOP-1')];
    const { rows, columns } = buildCoverage(entries, hosts, new Map([['a', [report('windows.eventlog', 'failed', [{ status: 'unavailable' }])]]]), []);
    const onOpen = vi.fn();
    render(<CoverageMap rows={rows} columns={columns} onOpen={onOpen} />);
    const btn = screen.getByRole('button', { name: /Windows Event Log on DESKTOP-1: Needs attention/ });
    await userEvent.click(btn);
    expect(onOpen).toHaveBeenCalledWith(rows[0], columns[0]);
    expect(screen.getByRole('list', { name: 'Legend' })).toHaveTextContent('Not available on this OS');
  });
});
