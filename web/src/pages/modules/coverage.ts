// The coverage map's data: one state per data source (row) and host or OS group (column), and the sentence above it.
// The verdict itself comes from stage 1's `catalogHealth` (health.ts); this file only names it and counts.

import type { CatalogHealth } from './health';
import { t, tc, tn } from '../../i18n';

export type CellState = 'working' | 'limited' | 'attention' | 'off' | 'na' | 'unknown';

/**
 * The texts of a health line that name a state by themselves; `health.ts` writes them, so `cellState` can tell the
 * states apart in every language.
 */
export const HEALTH_TEXT = {
  off: t('Turned off'),
  limited: t('Works, with limits'),
  na: t('Not available on this OS'),
};

export const CELL_WORD: Record<CellState, string> = {
  working: tc('module', 'Working'),
  limited: t('Works with limits'),
  attention: t('Needs attention'),
  off: tc('module', 'Off'),
  na: HEALTH_TEXT.na,
  unknown: t('No report yet'),
};

/** Name a stage 1 health line as one of the map's states. */
export function cellState(h: CatalogHealth): CellState {
  if (h.tone === 'good') return 'working';
  if (h.tone === 'warn') return 'attention';
  if (h.text === HEALTH_TEXT.off) return 'off';
  if (h.text === HEALTH_TEXT.limited) return 'limited';
  if (h.text === HEALTH_TEXT.na) return 'na';
  return 'unknown';
}

export interface CoverageColumn {
  key: string;
  label: string;
  kind: 'host' | 'os';
  agentId?: string;
  os?: 'windows' | 'linux';
  /** Hosts behind an OS column. */
  hosts?: number;
}

export interface CoverageCell {
  state: CellState;
  /** The stage 1 line ("Works on 2 of 2 agents"), for the text alternative. */
  text: string;
  detail?: string;
}

export interface CoverageRow {
  id: string;
  name: string;
  cells: Record<string, CoverageCell>;
}

export interface CoverageSummary {
  tone: 'ok' | 'warn' | 'neutral';
  sentence: string;
  collecting: number;
  applicable: number;
  attention: { id: string; name: string; hosts: number; detail?: string }[];
}

/** The first sentence of the summary. In English the noun follows the total and the verb the number that collects. */
function collectingSentence(collecting: number, total: number, hosts: number, host: string): string {
  const one = collecting === 1;
  if (hosts === 1) {
    return one
      ? tn(total, '{collecting} of {n} data source is collecting on {host}.', '{collecting} of {n} data sources is collecting on {host}.', { collecting, host })
      : tn(total, '{collecting} of {n} data source are collecting on {host}.', '{collecting} of {n} data sources are collecting on {host}.', { collecting, host });
  }
  if (hosts === 2) {
    return one
      ? tn(total, '{collecting} of {n} data source is collecting on both hosts.', '{collecting} of {n} data sources is collecting on both hosts.', { collecting })
      : tn(total, '{collecting} of {n} data source are collecting on both hosts.', '{collecting} of {n} data sources are collecting on both hosts.', { collecting });
  }
  return one
    ? tn(total, '{collecting} of {n} data source is collecting on all {hosts} hosts.', '{collecting} of {n} data sources is collecting on all {hosts} hosts.', { collecting, hosts })
    : tn(total, '{collecting} of {n} data source are collecting on all {hosts} hosts.', '{collecting} of {n} data sources are collecting on all {hosts} hosts.', { collecting, hosts });
}

/** "8 of 12 data sources are collecting on both hosts. Windows Event Log needs attention on 2 hosts." */
export function coverageSummary(rows: readonly CoverageRow[], columns: readonly CoverageColumn[]): CoverageSummary {
  const hostCount = columns.reduce((n, c) => n + (c.kind === 'host' ? 1 : (c.hosts ?? 0)), 0);
  let collecting = 0;
  let applicable = 0;
  let off = 0;
  const attention: CoverageSummary['attention'] = [];
  for (const r of rows) {
    const cells = columns.map((c) => r.cells[c.key]).filter((x): x is CoverageCell => !!x);
    const real = cells.filter((c) => c.state !== 'na' && c.state !== 'unknown');
    if (real.length === 0) continue;
    applicable += 1;
    if (real.every((c) => c.state === 'working' || c.state === 'limited')) collecting += 1;
    if (real.every((c) => c.state === 'off')) off += 1;
    const bad = columns.filter((c) => r.cells[c.key]?.state === 'attention');
    if (bad.length) {
      const hosts = bad.reduce((n, c) => n + (c.kind === 'host' ? 1 : (c.hosts ?? 1)), 0);
      attention.push({ id: r.id, name: r.name, hosts, detail: r.cells[bad[0]?.key as string]?.detail });
    }
  }
  if (applicable === 0) return { tone: 'neutral', sentence: t('No data source has reported yet.'), collecting, applicable, attention };
  const parts = [collectingSentence(collecting, applicable, hostCount, columns[0]?.label ?? '')];
  for (const a of attention.slice(0, 2)) parts.push(tn(a.hosts, '{name} needs attention on {n} host.', '{name} needs attention on {n} hosts.', { name: a.name }));
  if (attention.length > 2) parts.push(tn(attention.length - 2, '{n} more needs attention.', '{n} more need attention.'));
  if (off > 0) parts.push(tn(off, '{n} data source is turned off.', '{n} data sources are turned off.'));
  return { tone: attention.length ? 'warn' : 'ok', sentence: parts.join(' '), collecting, applicable, attention };
}
