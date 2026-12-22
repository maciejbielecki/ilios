// "What happened" as data: the evidence of an incident (its events and detections) turned into a layered
// graph (where and who → what ran → what it touched → what noticed it) and a process tree. Pure functions of
// what the API returned; nothing is guessed. Every list is capped, so an incident with thousands of events
// still produces a picture a person can read, and the cut-off is reported in words.

import type { Detection, IncidentEventRow } from '../../api/types';
import { normalizeSeverity } from '../../lib/severity';
import { humanize } from '../../lib/format';
import { listAnd, t } from '../../i18n';

export type StoryKind = 'host' | 'user' | 'process' | 'file' | 'network' | 'registry' | 'service' | 'rule';
export type StoryTone = 'ok' | 'warn' | 'bad' | 'off' | 'neutral';

export interface StoryNode {
  id: string;
  kind: StoryKind;
  label: string;
  sublabel?: string;
  /** Number of events (or detections) behind the node. */
  value?: number;
  column: 0 | 1 | 2 | 3;
  to?: string;
  title?: string;
  tone?: StoryTone;
}

export interface StoryEdge {
  from: string;
  to: string;
  label?: string;
}

export interface StoryOverflow {
  column: number;
  /** "processes", "files and network destinations"… */
  noun: string;
  hidden: number;
}

export interface StoryGraph {
  columns: string[];
  nodes: StoryNode[];
  edges: StoryEdge[];
  overflow: StoryOverflow[];
  /** Columns with nothing in them are not drawn; this says what the evidence does not record. */
  omitted: string[];
  /** Events the picture was built from. */
  events: number;
}

export const STORY_COLUMNS = [t('Where and who'), t('What ran'), t('What it touched'), t('What noticed it')] as const;
const COLUMN_NOUN = [t('hosts and users'), t('processes'), t('files, connections and settings'), t('detections')];
const COLUMN_ABSENT = [t('hosts or users'), t('processes'), t('files, connections or registry keys'), t('rule detections')];

/** Nodes shown per column; the rest is counted in `overflow`. */
export const MAX_PER_COLUMN = 8;

export interface StoryContext {
  /** Time window of the evidence, for the links into the events explorer. */
  from?: string | null;
  to?: string | null;
}

export function basename(path: string): string {
  const trimmed = path.replace(/[\\/]+$/, '');
  const i = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  return i >= 0 ? trimmed.slice(i + 1) || trimmed : trimmed;
}

export function truncate(s: string, max: number): string {
  const txt = s.replace(/\s+/g, ' ').trim();
  return txt.length > max ? `${txt.slice(0, max - 1)}…` : txt;
}

function link(path: string, params: Record<string, string | null | undefined>, ctx: StoryContext): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  // an incident is usually older than the explorer's default 24 hours: pin the window of the evidence
  if (ctx.from) q.set('from', new Date(Date.parse(ctx.from) - 60_000).toISOString());
  if (ctx.to) q.set('to', new Date(Date.parse(ctx.to) + 60_000).toISOString());
  return `${path}?${q.toString()}`;
}

/** First and last event time of the evidence (ISO), for `StoryContext`. */
export function evidenceWindow(events: readonly IncidentEventRow[]): StoryContext {
  let lo = Infinity;
  let hi = -Infinity;
  for (const e of events) {
    const ms = Date.parse(e.ts);
    if (Number.isFinite(ms)) {
      lo = Math.min(lo, ms);
      hi = Math.max(hi, ms);
    }
  }
  return Number.isFinite(lo) ? { from: new Date(lo).toISOString(), to: new Date(hi).toISOString() } : {};
}

interface Acc {
  node: StoryNode;
  count: number;
  involved: boolean;
}

function processName(e: IncidentEventRow): string | null {
  const p = e.data?.process;
  if (!p) return null;
  return p.name || (p.exe ? basename(p.exe) : null) || null;
}

function userOf(e: IncidentEventRow): string | null {
  const d = e.data;
  const a = d?.actor;
  const name = a?.user ?? d?.process?.user ?? d?.auth?.user ?? null;
  if (!name) return null;
  return a?.domain && !name.includes('\\') && a.user ? `${a.domain}\\${name}` : name;
}

function severityTone(sev: unknown): StoryTone {
  const s = normalizeSeverity(sev);
  return s === 'critical' || s === 'high' ? 'bad' : s === 'medium' ? 'warn' : 'neutral';
}

/** The picture of an incident, or `null` when the evidence is too thin to draw one (a single event, no entities). */
export function buildStory(events: readonly IncidentEventRow[], detections: readonly Detection[], ctx: StoryContext = {}): StoryGraph | null {
  if (events.length < 2) return null;
  const acc = new Map<string, Acc>();
  const edges = new Map<string, StoryEdge & { n: number }>();
  const byId = new Map(events.map((e) => [e.id, e]));

  const touch = (id: string, make: () => StoryNode): Acc => {
    let a = acc.get(id);
    if (!a) {
      a = { node: make(), count: 0, involved: false };
      acc.set(id, a);
    }
    a.count++;
    return a;
  };
  const edge = (from: string | null, to: string | null, label?: string) => {
    if (!from || !to || from === to) return;
    const k = `${from}\u0000${to}`;
    const e = edges.get(k);
    if (e) e.n++;
    else edges.set(k, { from, to, label, n: 1 });
  };

  // the node each event is "about": its process, else the thing it touched, else its host
  const subject = new Map<string, string>();

  for (const e of events) {
    const d = e.data;
    const host = e.host || d?.host || null;
    const hostId = host ? `host:${host.toLowerCase()}` : null;
    if (host && hostId) touch(hostId, () => ({ id: hostId, kind: 'host', label: host, column: 0, to: link('/logs', { host }, ctx) }));
    const user = userOf(e);
    const userId = user ? `user:${user.toLowerCase()}` : null;
    if (user && userId) touch(userId, () => ({ id: userId, kind: 'user', label: user, column: 0, to: link('/logs', { user: user.split('\\').pop() }, ctx) }));
    const pname = processName(e);
    const procId = pname ? `process:${pname.toLowerCase()}` : null;
    if (pname && procId) {
      touch(procId, () => ({ id: procId, kind: 'process', label: pname, column: 1, to: link('/processes', { process: pname }, ctx), title: d?.process?.exe ?? undefined }));
      edge(hostId, procId, t('ran on'));
      edge(userId, procId, t('ran as'));
    }
    // what the event touched (a process event touches nothing: it is the process)
    const touched: string[] = [];
    if (d?.file?.path) {
      const path = d.file.path;
      const id = `file:${path.toLowerCase()}`;
      touch(id, () => ({ id, kind: 'file', label: basename(path), sublabel: humanize(e.action ?? ''), column: 2, title: path, to: link('/files', { path }, ctx) }));
      touched.push(id);
    }
    const net = d?.network;
    if (net && (net.dst_host || net.dst_ip || net.dns_query)) {
      const dest = net.dns_query && !net.dst_ip ? net.dns_query : (net.dst_host || net.dst_ip)!;
      const label = net.dst_port && !net.dns_query ? `${dest}:${net.dst_port}` : dest;
      const id = `net:${label.toLowerCase()}`;
      touch(id, () => ({
        id,
        kind: 'network',
        label,
        sublabel: net.dns_query && !net.dst_ip ? t('DNS lookup') : net.protocol ? net.protocol.toUpperCase() : t('Connection'),
        column: 2,
        to: net.dst_ip ? link('/network', { ip: net.dst_ip }, ctx) : link('/network', { q: dest }, ctx),
      }));
      touched.push(id);
    }
    if (d?.registry?.key) {
      const key = d.registry.key;
      const id = `reg:${key.toLowerCase()}`;
      touch(id, () => ({ id, kind: 'registry', label: basename(key), sublabel: t('Registry'), column: 2, title: key, to: link('/logs', { q: key }, ctx) }));
      touched.push(id);
    }
    if (d?.service?.name) {
      const name = d.service.name;
      const id = `svc:${name.toLowerCase()}`;
      touch(id, () => ({ id, kind: 'service', label: d.service?.display_name || name, sublabel: t('Service'), column: 2, title: name, to: link('/logs', { q: name }, ctx) }));
      touched.push(id);
    }
    for (const txt of touched) edge(procId ?? hostId, txt);
    const subj = procId ?? touched[0] ?? hostId;
    if (subj) subject.set(e.id, subj);
  }

  // detections: which rule fired on what
  for (const det of detections) {
    const rid = `rule:${det.rule_id}`;
    touch(rid, () => ({
      id: rid,
      kind: 'rule',
      label: det.rule_name || det.rule_id,
      sublabel: humanize(normalizeSeverity(det.severity)),
      column: 3,
      tone: severityTone(det.severity),
      to: det.source === 'rule' && det.rule_id ? `/rules/${encodeURIComponent(det.rule_id)}` : undefined,
    }));
    let connected = false;
    for (const eid of det.event_ids ?? []) {
      const s = subject.get(eid);
      if (!s) continue;
      acc.get(s)!.involved = true;
      edge(s, rid, t('fired on'));
      connected = true;
    }
    if (!connected && byId.size > 0) {
      // the events behind it are not part of the evidence we have: tie it to its host at least
      const h = det.host ? `host:${det.host.toLowerCase()}` : null;
      if (h && acc.has(h)) edge(h, rid, t('fired on'));
    }
  }

  // cap every column: the nodes behind detections first, then the most frequent
  const overflow: StoryOverflow[] = [];
  const kept = new Set<string>();
  for (let col = 0; col < 4; col++) {
    const inCol = [...acc.values()].filter((a) => a.node.column === col);
    inCol.sort((a, b) => Number(b.involved) - Number(a.involved) || b.count - a.count || a.node.label.localeCompare(b.node.label));
    inCol.slice(0, MAX_PER_COLUMN).forEach((a) => kept.add(a.node.id));
    if (inCol.length > MAX_PER_COLUMN) overflow.push({ column: col, noun: COLUMN_NOUN[col]!, hidden: inCol.length - MAX_PER_COLUMN });
  }

  const nodes: StoryNode[] = [...acc.values()]
    .filter((a) => kept.has(a.node.id))
    .sort((a, b) => a.node.column - b.node.column || Number(b.involved) - Number(a.involved) || b.count - a.count || a.node.label.localeCompare(b.node.label))
    .map((a) => ({
      ...a.node,
      value: a.count > 1 ? a.count : undefined,
      tone: a.node.tone ?? (a.involved && a.node.kind !== 'host' ? 'warn' : undefined),
      sublabel: a.node.sublabel ?? (a.involved ? t('where a rule fired') : undefined),
    }));
  const keptEdges = [...edges.values()].filter((e) => kept.has(e.from) && kept.has(e.to)).map(({ from, to, label }) => ({ from, to, label }));

  // a picture needs something to show: several things, joined
  if (nodes.length < 3 || keptEdges.length < 2) return null;
  // a column without nodes is not drawn: the others are renumbered, and the gap is explained in words
  const used = [0, 1, 2, 3].filter((c) => nodes.some((n) => n.column === c));
  const omitted = [0, 1, 2, 3].filter((c) => !used.includes(c)).map((c) => COLUMN_ABSENT[c]!);
  const renumbered = nodes.map((n) => ({ ...n, column: used.indexOf(n.column) as StoryNode['column'] }));
  return { columns: used.map((c) => STORY_COLUMNS[c]!), nodes: renumbered, edges: keptEdges, overflow, omitted, events: events.length };
}

/** "and 14 more processes, 3 more detections" for the cut-off columns, '' when nothing was cut. */
export function overflowSentence(o: readonly StoryOverflow[]): string {
  if (!o.length) return '';
  return t('and {list} not drawn', { list: o.map((x) => t('{hidden} more {noun}', { hidden: x.hidden, noun: x.noun })).join(', ') });
}

// ---------------------------------------------------------------------------------------------------
// process tree

export interface ProcTreeNode {
  id: string;
  label: string;
  meta?: string;
  highlight?: boolean;
  tone?: StoryTone;
  badge?: string;
  to?: string;
  children?: ProcTreeNode[];
}

export interface ProcessTree {
  roots: ProcTreeNode[];
  /** Processes in the tree / processes left out because of the caps. */
  shown: number;
  hidden: number;
}

const MAX_ROOTS = 6;
const CMD_MAX = 110;

interface PNode {
  key: string;
  pid: number;
  name: string;
  /** False while only the pid is known, from the event of a child. */
  named: boolean;
  cmdline?: string;
  ts: number;
  parent: PNode | null;
  children: PNode[];
  detected: boolean;
  /** Time of the earliest detection that fired on this process. */
  detectedAt: number;
}

/** The ancestry of the processes in the evidence, `null` when no event says who started whom. */
export function buildProcessTree(events: readonly IncidentEventRow[], detections: readonly Detection[], ctx: StoryContext = {}): ProcessTree | null {
  if (events.length < 2) return null; // one event is not a story
  const detectedEvents = new Set(detections.flatMap((d) => d.event_ids ?? []));
  const nodes = new Map<string, PNode>();
  const get = (host: string, pid: number, name: string | null, ts: number, cmdline?: string): PNode => {
    const key = `${host}|${pid}`;
    let n = nodes.get(key);
    if (!n) {
      n = { key, pid, name: name ?? t('pid {pid}', { pid }), named: name !== null, cmdline, ts, parent: null, children: [], detected: false, detectedAt: Infinity };
      nodes.set(key, n);
    } else {
      // the event that says most wins: a real name over a placeholder, a command line over none
      if (!n.cmdline && cmdline) n.cmdline = cmdline;
      if (!n.named && name !== null) {
        n.name = name;
        n.named = true;
      }
      n.ts = Math.min(n.ts, ts);
    }
    return n;
  };
  const ordered = [...events].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
  for (const e of ordered) {
    const p = e.data?.process;
    const name = processName(e);
    if (!p || typeof p.pid !== 'number' || !name) continue;
    const host = (e.host || e.data.host || '').toLowerCase();
    const ts = Date.parse(e.ts);
    const node = get(host, p.pid, name, ts, p.cmdline);
    if (detectedEvents.has(e.id)) {
      node.detected = true;
      node.detectedAt = Math.min(node.detectedAt, ts);
    }
    if (typeof p.ppid === 'number' && p.ppid > 0 && p.ppid !== p.pid) {
      const pname = p.parent_name || (p.parent_exe ? basename(p.parent_exe) : null);
      const parent = get(host, p.ppid, pname, ts - 1, p.parent_cmdline);
      if (!node.parent) {
        // never make a process its own ancestor (pid reuse in a long evidence window)
        let up: PNode | null = parent;
        let cycle = false;
        while (up) {
          if (up === node) cycle = true;
          up = up.parent;
        }
        if (!cycle) {
          node.parent = parent;
          parent.children.push(node);
        }
      }
    }
  }
  const roots = [...nodes.values()].filter((n) => !n.parent && n.children.length > 0);
  if (roots.length === 0) return null;

  const size = (n: PNode): number => 1 + n.children.reduce((s, c) => s + size(c), 0);
  const holdsDetected = (n: PNode): boolean => n.detected || n.children.some(holdsDetected);
  roots.sort((a, b) => Number(holdsDetected(b)) - Number(holdsDetected(a)) || size(b) - size(a) || a.ts - b.ts);
  const total = [...nodes.values()].length;
  const taken = roots.slice(0, MAX_ROOTS);

  // the page is about ONE process: the first one a rule fired on; the other detected ones carry a badge only
  const focus = [...nodes.values()].filter((n) => n.detected).sort((a, b) => a.detectedAt - b.detectedAt || a.ts - b.ts)[0] ?? null;
  let shown = 0;
  const convert = (n: PNode): ProcTreeNode => {
    shown++;
    return {
      id: n.key,
      label: n.name,
      meta: [t('pid {pid}', { pid: n.pid }), n.cmdline ? truncate(n.cmdline, CMD_MAX) : null].filter(Boolean).join(' · '),
      highlight: n === focus || undefined,
      tone: n.detected ? 'warn' : undefined,
      badge: n === focus ? t('first detection') : n.detected ? t('detected') : undefined,
      to: n.named ? link('/processes', { process: n.name }, ctx) : undefined,
      children: n.children.sort((a, b) => a.ts - b.ts).map(convert),
    };
  };
  const out = taken.map(convert);
  return { roots: out, shown, hidden: Math.max(0, total - shown) };
}

/** What each column shows, inside a sentence; in the order of `STORY_COLUMNS`. */
const COLUMN_PHRASE = [t('where it happened'), t('what ran'), t('what that touched'), t('which rule noticed it')];

/** "Read it from left to right: where it happened, what ran and which rule noticed it." follows the columns drawn. */
export function storyIntro(columns: readonly string[]): string {
  const list = listAnd(STORY_COLUMNS.flatMap((title, i) => (columns.includes(title) ? [COLUMN_PHRASE[i]!] : [])));
  return t('Read it from left to right: {list}. Hover or focus a box to follow its connections; a box opens the matching events.', { list });
}
