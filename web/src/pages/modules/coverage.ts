// The coverage map's data: one state per data source (row) and host or OS group (column), and the sentence above it.
// The verdict itself comes from stage 1's `catalogHealth` (ModulesPage.tsx); this file only names it and counts.

import type { CatalogHealth } from './ModulesPage';

export type CellState = 'working' | 'limited' | 'attention' | 'off' | 'na' | 'unknown';

export const CELL_WORD: Record<CellState, string> = {
  working: 'Working',
  limited: 'Works with limits',
  attention: 'Needs attention',
  off: 'Off',
  na: 'Not available on this OS',
  unknown: 'No report yet',
};

/** Name a stage 1 health line as one of the map's states. */
export function cellState(h: CatalogHealth): CellState {
  if (h.tone === 'good') return 'working';
  if (h.tone === 'warn') return 'attention';
  if (/^Turned off/.test(h.text)) return 'off';
  if (/^Works, with limits/.test(h.text)) return 'limited';
  if (/^Not available/.test(h.text)) return 'na';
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

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** "8 of 12 data sources are collecting on both hosts. Windows Event Log needs attention on 2 hosts." */
export function coverageSummary(rows: readonly CoverageRow[], columns: readonly CoverageColumn[]): CoverageSummary {
  const hostCount = columns.reduce((n, c) => n + (c.kind === 'host' ? 1 : (c.hosts ?? 0)), 0);
  const where = hostCount === 1 ? (columns[0]?.kind === 'host' ? columns[0].label : 'the host') : hostCount === 2 ? 'both hosts' : `all ${hostCount} hosts`;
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
  if (applicable === 0) return { tone: 'neutral', sentence: 'No data source has reported yet.', collecting, applicable, attention };
  const parts = [`${collecting} of ${plural(applicable, 'data source')} ${collecting === 1 ? 'is' : 'are'} collecting on ${where}.`];
  for (const a of attention.slice(0, 2)) parts.push(`${a.name} needs attention on ${plural(a.hosts, 'host')}.`);
  if (attention.length > 2) parts.push(`${attention.length - 2} more need attention.`);
  if (off > 0) parts.push(`${plural(off, 'data source')} ${off === 1 ? 'is' : 'are'} turned off.`);
  return { tone: attention.length ? 'warn' : 'ok', sentence: parts.join(' '), collecting, applicable, attention };
}
