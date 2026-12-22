// Process trees from the loaded `process_start` events: pid / ppid / parent name read from `row.data.process`
// (GET /events returns the full event in `data`; a row without it has no ppid and cannot be placed).
//
// Rules
//  - one tree per host; a process is identified by its event id, never by its pid alone;
//  - the parent of a process P (pid, ppid, start s) is the process with pid == ppid on the same host that
//    started last at or before s: so a pid that was reused later does not steal the children of its earlier owner;
//  - a process whose parent is not among the loaded rows hangs under a virtual "parent not in view" node
//    (one per host + ppid + parent name), so nothing disappears and nothing is invented;
//  - bad data cannot loop: a parent link that closes a cycle is cut and the node becomes a root.
//
// Pure: no React, no fetching. `toTreeNodes` adapts a host's roots to the TreeDiagram node shape.

import type { TreeNode } from '../../components/TreeDiagram';
import type { EventRow, OsFamily } from '../../api/types';
import { formatTime } from '../../lib/format';
import { rowProcess } from './eventFields';
import { t, tn } from '../../i18n';

export interface ProcNode {
  /** Event id for a real process, `v:host:ppid:name` for the virtual "parent not in view" node. */
  id: string;
  host: string;
  os: OsFamily | null;
  pid: number | null;
  ppid: number | null;
  name: string;
  parentName: string | null;
  /** Start (ms since epoch): `process.start_time`, else the event time. */
  start: number;
  ts: string;
  virtual: boolean;
  /** Set when a parent link of bad data was cut to break a cycle. */
  cycleCut: boolean;
  parent: string | null;
  children: string[];
  row: EventRow | null;
}

export interface HostTree {
  host: string;
  os: OsFamily | null;
  roots: string[];
  /** Real processes on the host. */
  count: number;
  /** Processes hanging under a "parent not in view" node. */
  orphans: number;
}

export interface ProcGraph {
  nodes: Map<string, ProcNode>;
  hosts: HostTree[];
  /** Process starts that carry no pid and so cannot be placed. */
  skipped: number;
}

function startMs(row: EventRow): number {
  const st = row.data?.process?.start_time;
  const a = st ? Date.parse(st) : NaN;
  if (Number.isFinite(a)) return a;
  const b = Date.parse(row.ts);
  return Number.isFinite(b) ? b : 0;
}

export function isProcessStart(row: EventRow): boolean {
  return row.action === 'process_start';
}

export function buildProcessGraph(rows: readonly EventRow[]): ProcGraph {
  const nodes = new Map<string, ProcNode>();
  const byHostPid = new Map<string, ProcNode[]>();
  let skipped = 0;
  for (const row of rows) {
    if (!isProcessStart(row) || nodes.has(row.id)) continue;
    const p = rowProcess(row);
    if (p.pid == null) {
      skipped++;
      continue;
    }
    const n: ProcNode = {
      id: row.id,
      host: row.host || '—',
      os: row.os ?? null,
      pid: p.pid,
      ppid: p.ppid,
      name: p.name ?? t('pid {pid}', { pid: p.pid }),
      parentName: p.parent,
      start: startMs(row),
      ts: row.ts,
      virtual: false,
      cycleCut: false,
      parent: null,
      children: [],
      row,
    };
    nodes.set(n.id, n);
    const k = `${n.host}\u0000${n.pid}`;
    const list = byHostPid.get(k);
    if (list) list.push(n);
    else byHostPid.set(k, [n]);
  }
  for (const list of byHostPid.values()) list.sort((a, b) => a.start - b.start || (a.id < b.id ? -1 : 1));

  const real = [...nodes.values()].sort((a, b) => a.start - b.start || (a.id < b.id ? -1 : 1));

  // 1. parent = the latest process with pid == ppid that started at or before this one (never itself)
  for (const n of real) {
    if (n.ppid == null) continue;
    const cands = byHostPid.get(`${n.host}\u0000${n.ppid}`) ?? [];
    let best: ProcNode | null = null;
    for (const c of cands) if (c.id !== n.id && c.start <= n.start) best = c;
    if (best) n.parent = best.id;
  }

  // 2. cut cycles (equal timestamps, pid reuse inside one second, plain bad data)
  for (const n of real) {
    const seen = new Set<string>([n.id]);
    let prev = n;
    let cur = n.parent ? nodes.get(n.parent) : undefined;
    while (cur) {
      if (seen.has(cur.id)) {
        // `prev` points back into the path: cut that link (it is the one that closes the loop)
        prev.parent = null;
        prev.cycleCut = true;
        break;
      }
      seen.add(cur.id);
      prev = cur;
      cur = cur.parent ? nodes.get(cur.parent) : undefined;
    }
  }

  // 3. orphans: a known ppid or parent name but no parent among the loaded rows
  for (const n of real) {
    if (n.parent || n.cycleCut || (n.ppid == null && !n.parentName)) continue;
    const vid = `v:${n.host}:${n.ppid ?? '?'}:${n.parentName ?? ''}`;
    let v = nodes.get(vid);
    if (!v) {
      v = {
        id: vid,
        host: n.host,
        os: n.os,
        pid: n.ppid,
        ppid: null,
        name: n.parentName ?? (n.ppid != null ? t('pid {pid}', { pid: n.ppid }) : t('unknown')),
        parentName: null,
        start: n.start,
        ts: n.ts,
        virtual: true,
        cycleCut: false,
        parent: null,
        children: [],
        row: null,
      };
      nodes.set(vid, v);
    }
    v.start = Math.min(v.start, n.start);
    n.parent = vid;
  }

  // 4. children lists in start order, host summaries
  for (const n of real) {
    if (n.parent) nodes.get(n.parent)?.children.push(n.id);
  }
  const hosts = new Map<string, HostTree>();
  const all = [...nodes.values()].sort((a, b) => a.start - b.start || (a.id < b.id ? -1 : 1));
  for (const n of all) {
    let h = hosts.get(n.host);
    if (!h) {
      h = { host: n.host, os: n.os, roots: [], count: 0, orphans: 0 };
      hosts.set(n.host, h);
    }
    if (!n.virtual) {
      h.count++;
      if (n.parent && nodes.get(n.parent)?.virtual) h.orphans++;
    }
    if (!n.parent) h.roots.push(n.id);
  }
  return { nodes, hosts: [...hosts.values()].sort((a, b) => b.count - a.count || a.host.localeCompare(b.host)), skipped };
}

/** The node of an event: its own, or (for a stop / other event of a known process) the latest start of that pid before it. */
export function findProcNode(graph: ProcGraph, row: EventRow): ProcNode | null {
  const own = graph.nodes.get(row.id);
  if (own) return own;
  const pid = rowProcess(row).pid;
  if (pid == null) return null;
  const ms = Date.parse(row.ts);
  let best: ProcNode | null = null;
  for (const n of graph.nodes.values()) {
    if (n.virtual || n.host !== (row.host || '—') || n.pid !== pid) continue;
    if (Number.isFinite(ms) && n.start > ms) continue;
    if (!best || n.start > best.start) best = n;
  }
  return best;
}

export interface Ancestry {
  node: ProcNode;
  /** Ancestors, the topmost first (the "parent not in view" node comes first when there is one). */
  chain: ProcNode[];
  children: ProcNode[];
}

export function ancestryOf(graph: ProcGraph, node: ProcNode, maxUp = 8): Ancestry {
  const chain: ProcNode[] = [];
  const seen = new Set<string>([node.id]);
  let cur = node.parent ? graph.nodes.get(node.parent) : undefined;
  while (cur && chain.length < maxUp && !seen.has(cur.id)) {
    chain.unshift(cur);
    seen.add(cur.id);
    cur = cur.parent ? graph.nodes.get(cur.parent) : undefined;
  }
  return { node, chain, children: node.children.map((c) => graph.nodes.get(c)).filter((c): c is ProcNode => !!c) };
}

export interface TreeOptions {
  /** Link target for a real process (the event). */
  href?: (eventId: string) => string;
  /** Detections per event id (badge). */
  detections?: ReadonlyMap<string, number>;
  /** The node the page is about. */
  highlight?: string;
  /** Hard stop against runaway recursion on bad data. */
  maxDepth?: number;
}

export function toTreeNode(graph: ProcGraph, id: string, opts: TreeOptions, depth = 0): TreeNode | null {
  const n = graph.nodes.get(id);
  if (!n) return null;
  const det = opts.detections?.get(n.id) ?? 0;
  const kids: TreeNode[] = [];
  if (depth < (opts.maxDepth ?? 40)) {
    for (const c of n.children) {
      const k = toTreeNode(graph, c, opts, depth + 1);
      if (k) kids.push(k);
    }
  }
  const meta = n.virtual
    ? n.pid != null
      ? t('pid {pid}', { pid: n.pid })
      : undefined
    : [n.pid != null ? t('pid {pid}', { pid: n.pid }) : null, formatTime(n.ts)].filter(Boolean).join(' · ');
  return {
    id: n.id,
    label: n.virtual ? t('parent not in view ({name})', { name: n.name }) : n.name,
    meta,
    tone: !n.virtual && det > 0 ? 'warn' : undefined,
    badge: det > 0 ? tn(det, '{n} detection', '{n} detections') : undefined,
    to: !n.virtual && opts.href ? opts.href(n.id) : undefined,
    highlight: opts.highlight === n.id,
    children: kids.length ? kids : undefined,
  };
}

/** The roots of one host as TreeDiagram nodes. */
export function hostTreeNodes(graph: ProcGraph, host: HostTree, opts: TreeOptions = {}): TreeNode[] {
  return host.roots.map((r) => toTreeNode(graph, r, opts)).filter((n): n is TreeNode => !!n);
}

/**
 * Parent → this → children as a TreeDiagram: the ancestors nested above the process, the process highlighted,
 * its direct children below it (grandchildren are not shown).
 */
export function ancestryTreeNodes(a: Ancestry, opts: TreeOptions = {}): TreeNode[] {
  const make = (n: ProcNode, children?: TreeNode[]): TreeNode => {
    const det = opts.detections?.get(n.id) ?? 0;
    return {
      id: n.id,
      label: n.virtual ? t('parent not in view ({name})', { name: n.name }) : n.name,
      meta: n.pid != null ? t('pid {pid}', { pid: n.pid }) : undefined,
      tone: !n.virtual && det > 0 ? 'warn' : undefined,
      badge: det > 0 ? tn(det, '{n} detection', '{n} detections') : undefined,
      to: !n.virtual && n.id !== a.node.id && opts.href ? opts.href(n.id) : undefined,
      highlight: n.id === a.node.id,
      children,
    };
  };
  let node = make(
    a.node,
    a.children.length ? a.children.map((c) => make(c)) : undefined,
  );
  for (let i = a.chain.length - 1; i >= 0; i--) node = make(a.chain[i] as ProcNode, [node]);
  return [node];
}
