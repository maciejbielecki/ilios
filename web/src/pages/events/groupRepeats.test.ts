import { describe, expect, it } from 'vitest';
import type { EventRow } from '../../api/types';
import { flattenGroups, groupRepeats, plainRows, repeatKey } from './groupRepeats';

let n = 0;
function row(over: Partial<EventRow> & { cmdline?: string; at: string }): EventRow {
  const { at, cmdline, ...rest } = over;
  const id = `r${++n}`;
  return {
    id,
    ts: `2026-12-17T10:${at}Z`,
    agent_id: 'a',
    system_id: 's',
    os: 'windows',
    host: 'DESKTOP-1',
    module: 'windows.process',
    category: 'process',
    action: 'process_start',
    outcome: 'success',
    severity: 'info',
    message: 'conhost.exe started',
    process_name: 'conhost.exe',
    process_pid: 10,
    data: cmdline
      ? { id, ts: at, observed_at: at, os: 'windows', host: 'DESKTOP-1', module: 'm', category: 'process', action: 'process_start', outcome: 'success', severity: 'info', message: '', process: { cmdline } }
      : undefined,
    ...rest,
  };
}

describe('groupRepeats', () => {
  it('collapses consecutive identical events within a minute into one group, newest first', () => {
    const rows = [row({ at: '05:50' }), row({ at: '05:30' }), row({ at: '05:10' }), row({ at: '03:00', message: 'something else' })];
    const g = groupRepeats(rows);
    expect(g.map((x) => x.rows.length)).toEqual([3, 1]);
    expect(g[0]!.head).toBe(rows[0]);
  });

  it.each([
    ['another host', { host: 'DESKTOP-2' }],
    ['another action', { action: 'process_stop' }],
    ['another process', { process_name: 'cmd.exe' }],
    ['another message', { message: 'conhost.exe started with a flag' }],
  ])('does not join %s', (_label, over) => {
    const g = groupRepeats([row({ at: '05:30' }), row({ at: '05:20', ...over })]);
    expect(g).toHaveLength(2);
  });

  it('splits when two neighbours are more than the window apart, and keeps a steady stream together', () => {
    const rows = [row({ at: '10:00' }), row({ at: '09:00' }), row({ at: '08:20' }), row({ at: '07:40' }), row({ at: '06:59' })]; // gaps: 60s, 40s, 40s, 41s
    expect(groupRepeats(rows).map((x) => x.rows.length)).toEqual([5]);
    expect(groupRepeats([row({ at: '10:00' }), row({ at: '08:59' })]).map((x) => x.rows.length)).toEqual([1, 1]);
  });

  it('only groups neighbours: A B A stays three rows', () => {
    const a1 = row({ at: '05:30' });
    const b = row({ at: '05:20', message: 'b' });
    const a2 = row({ at: '05:10' });
    expect(groupRepeats([a1, b, a2])).toHaveLength(3);
  });

  it('compares the command line when there is one', () => {
    const g = groupRepeats([row({ at: '05:30', cmdline: 'a.exe /x' }), row({ at: '05:20', cmdline: 'a.exe /x' }), row({ at: '05:10', cmdline: 'a.exe /y' })]);
    expect(g.map((x) => x.rows.length)).toEqual([2, 1]);
  });

  it('never groups rows with an unreadable timestamp', () => {
    expect(groupRepeats([row({ at: '05:30', ts: 'nonsense' }), row({ at: '05:20', ts: 'nonsense' })])).toHaveLength(2);
  });

  it('returns nothing for nothing', () => {
    expect(groupRepeats([])).toEqual([]);
    expect(repeatKey(row({ at: '00:00' }))).toContain('DESKTOP-1');
  });
});

describe('flattenGroups', () => {
  const rows = [row({ at: '05:50' }), row({ at: '05:40' }), row({ at: '05:30' }), row({ at: '01:00', message: 'x' })];
  const groups = groupRepeats(rows);

  it('shows one row per group with its count while collapsed', () => {
    const flat = flattenGroups(groups, new Set());
    expect(flat.map((d) => [d.row.id, d.count, d.child, d.expanded])).toEqual([
      [rows[0]!.id, 3, false, false],
      [rows[3]!.id, 1, false, false],
    ]);
  });

  it('expands in place: the other members follow their head', () => {
    const flat = flattenGroups(groups, new Set([rows[0]!.id]));
    expect(flat.map((d) => [d.row.id, d.child, d.expanded])).toEqual([
      [rows[0]!.id, false, true],
      [rows[1]!.id, true, false],
      [rows[2]!.id, true, false],
      [rows[3]!.id, false, false],
    ]);
    expect(flat.every((d) => d.groupId === rows[0]!.id || d.row.id === rows[3]!.id)).toBe(true);
  });

  it('plainRows keeps every row (grouping off)', () => {
    expect(plainRows(rows).map((d) => d.row.id)).toEqual(rows.map((r) => r.id));
  });
});
