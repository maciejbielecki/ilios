// "Group repeats": consecutive identical events from the same host and process collapse into one row
// with a ×N count. Pure, and only over the rows that are already loaded (newest first, as the API returns them).
//
// Two neighbours belong to one group when they have the same host, action, process name and key text
// (command line, file path, destination or message) and their timestamps are at most `windowMs` apart.
// The window is measured to the previous member of the group, so a steady stream of one event every
// 20 seconds stays one group however long it runs.

import type { EventRow } from '../../api/types';

export const REPEAT_WINDOW_MS = 60_000;

export interface RepeatGroup {
  /** The newest row; the one that is shown while the group is collapsed. */
  head: EventRow;
  /** All members, newest first (the head included). */
  rows: EventRow[];
}

/** What makes two events "the same": host, action, process and the key text. */
export function repeatKey(r: EventRow): string {
  const p = r.data?.process;
  const net = r.data?.network;
  const text =
    p?.cmdline ??
    r.data?.file?.path ??
    r.file_path ??
    (net?.dst_ip || r.dst_ip ? `${net?.dst_ip ?? r.dst_ip}:${net?.dst_port ?? r.dst_port ?? ''}` : null) ??
    r.message ??
    '';
  return [r.host, r.action, p?.name ?? r.process_name ?? '', text].join('\u0000');
}

export function groupRepeats(rows: readonly EventRow[], windowMs: number = REPEAT_WINDOW_MS): RepeatGroup[] {
  const groups: RepeatGroup[] = [];
  let cur: RepeatGroup | null = null;
  let curKey = '';
  let lastMs = NaN;
  for (const row of rows) {
    const key = repeatKey(row);
    const ms = Date.parse(row.ts);
    if (cur && key === curKey && Number.isFinite(ms) && Number.isFinite(lastMs) && Math.abs(lastMs - ms) <= windowMs) {
      cur.rows.push(row);
    } else {
      cur = { head: row, rows: [row] };
      curKey = key;
      groups.push(cur);
    }
    lastMs = ms;
  }
  return groups;
}

/** A row of the table: a plain event, the head of a group, or (when the group is expanded) one of its other members. */
export interface DisplayRow {
  row: EventRow;
  /** Members in the group this row heads (1 = not a group). */
  count: number;
  /** Id of the group's head row. */
  groupId: string;
  /** A member shown under an expanded head. */
  child: boolean;
  expanded: boolean;
}

/** The table rows: one per group, plus the other members of every expanded group right after its head. */
export function flattenGroups(groups: readonly RepeatGroup[], expanded: ReadonlySet<string>): DisplayRow[] {
  const out: DisplayRow[] = [];
  for (const g of groups) {
    const open = g.rows.length > 1 && expanded.has(g.head.id);
    out.push({ row: g.head, count: g.rows.length, groupId: g.head.id, child: false, expanded: open });
    if (open) for (const r of g.rows.slice(1)) out.push({ row: r, count: 1, groupId: g.head.id, child: true, expanded: false });
  }
  return out;
}

/** Rows as plain table rows (grouping switched off). */
export function plainRows(rows: readonly EventRow[]): DisplayRow[] {
  return rows.map((row) => ({ row, count: 1, groupId: row.id, child: false, expanded: false }));
}
