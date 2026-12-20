// Words for the page: the sentence that opens the Events page, what the active filters mean in plain language,
// and the busiest bucket of the histogram. Pure. Everything is computed from data the page already loaded
// (the histogram, GET /events/top, the detections of the period); nothing is estimated.

import type { TimeSeries } from '../../api/types';
import { formatNumber } from '../../lib/format';
import { actionPlural } from './eventReadable';
import { presetForActions } from './eventPresets';
import { rangePhrase, VIEW_NOUN, type ExplorerView } from './eventFields';

/** Events in the histogram: the sum of every bucket of every series (the histogram takes the same filters as the table). */
export function histogramTotal(h: TimeSeries | undefined): number | null {
  if (!h || !Array.isArray(h.series)) return null;
  let t = 0;
  for (const s of h.series) for (const v of Array.isArray(s.values) ? s.values : []) t += Number(v) || 0;
  return t;
}

// Dates inside English sentences are always English ("17 Dec, 19:00"), whatever the browser's language is.
const enShort = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
const enDay = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });
const enFull = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
const ok = (v: string) => !Number.isNaN(Date.parse(v));
export const formatEnShort = (v: string) => (ok(v) ? enShort.format(new Date(v)) : v);
export const formatEnDay = (v: string) => (ok(v) ? enDay.format(new Date(v)) : v);
export const formatEnFull = (v: string) => (ok(v) ? enFull.format(new Date(v)) : v);

export interface Busiest {
  ts: string;
  count: number;
}

/** The bucket with the most events, or null when the histogram is empty (ties: the earliest). */
export function busiestBucket(h: TimeSeries | undefined): Busiest | null {
  if (!h || !Array.isArray(h.buckets) || h.buckets.length === 0) return null;
  let best: Busiest | null = null;
  h.buckets.forEach((ts, i) => {
    let c = 0;
    for (const s of h.series ?? []) c += Number(s.values?.[i]) || 0;
    if (c > 0 && (!best || c > best.count)) best = { ts, count: c };
  });
  return best;
}

const BUCKET_UNIT: Record<string, string> = { '1m': 'minute', '5m': '5 minutes', '1h': 'hour', '6h': '6 hours', '1d': 'day' };

/** "Busiest hour: 20 Dec, 14:00 with 3,120 events." */
export function busiestPhrase(b: Busiest | null, bucket: string, fmt: (v: string) => string = formatEnShort): string | null {
  if (!b) return null;
  const unit = BUCKET_UNIT[bucket] ?? 'period';
  const at = bucket === '1d' ? formatEnDay(b.ts) : fmt(b.ts);
  return `Busiest ${unit}: ${at} with ${formatNumber(b.count)} ${b.count === 1 ? 'event' : 'events'}.`;
}

export interface FilterWords {
  q: string;
  system: string;
  agent: string;
  os: string;
  severity_min: string;
  action: string;
  user: string;
  host: string;
  process: string;
  ip: string;
  path: string;
  module: string;
  range: string;
  from: string;
  to: string;
}

const SEVERITY_WORD: Record<string, string> = { info: 'informational', low: 'low', medium: 'medium', high: 'high', critical: 'critical' };

export interface FilterParts {
  /** Something besides the time range narrows the list. */
  narrowing: boolean;
  /** What the events are: "failed sign-ins", "process events". */
  what: string;
  /** The same with "or" between a list (after "No"): "sudo commands or privilege escalation events". */
  whatOr: string;
  /** "on DESKTOP-1", "by user root", … */
  ctx: string[];
  /** "in the last 24 hours" / "since 09:00". */
  when: string;
  hasActions: boolean;
}

export function filterParts(f: FilterWords, view: ExplorerView, fmt: (v: string) => string = formatEnFull): FilterParts {
  const narrowing = [f.q, f.system, f.agent, f.os, f.severity_min, f.action, f.user, f.host, f.process, f.ip, f.path, f.module, f.from].some(Boolean);
  const actions = f.action ? f.action.split(',').map((a) => a.trim()).filter(Boolean) : [];
  let what = `${VIEW_NOUN[view]} events`;
  let whatOr = what;
  const preset = presetForActions(actions);
  if (preset) {
    what = preset.subject;
    whatOr = what;
  } else if (actions.length) {
    what = actions.length <= 3 ? joinList(actions.map(actionPlural)) : `${actions.length} kinds of events (${actions.slice(0, 2).map((a) => actionPlural(a)).join(', ')}…)`;
    whatOr = actions.length <= 3 ? joinList(actions.map(actionPlural), 'or') : what;
  }
  // "powershell.exe processes with “-enc” in the command line" reads better than "process events from the process …"
  const named = view === 'processes' && !!f.process && actions.length === 0;
  if (named) {
    what = `${f.process} processes`;
    whatOr = what;
  }
  const ctx: string[] = [];
  if (f.host) ctx.push(`on ${f.host}`);
  if (f.os) ctx.push(`on ${f.os === 'windows' ? 'Windows' : f.os === 'linux' ? 'Linux' : f.os} systems`);
  if (f.system) ctx.push('in the selected system');
  if (f.agent) ctx.push('from the selected agent');
  if (f.user) ctx.push(`by user ${f.user}`);
  if (f.process && !named) ctx.push(`from the process ${f.process}`);
  if (f.ip) ctx.push(`involving ${f.ip}`);
  if (f.path) ctx.push(`on paths containing “${f.path}”`);
  if (f.module) ctx.push(`reported by ${f.module}`);
  if (f.severity_min) ctx.push(`of ${SEVERITY_WORD[f.severity_min] ?? f.severity_min} severity or higher`);
  if (f.q) ctx.push(named ? `with “${f.q}” in the command line` : `matching “${f.q}”`);
  const when = f.from ? (f.to ? `between ${fmt(f.from)} and ${fmt(f.to)}` : `since ${fmt(f.from)}`) : `in ${rangePhrase(f.range)}`;
  return { narrowing, what, whatOr, ctx, when, hasActions: actions.length > 0 };
}

/** "Showing failed sign-ins on DESKTOP-1 since 09:00." Null when nothing narrows the list beyond the time range. */
export function describeFilters(f: FilterWords, view: ExplorerView, fmt: (v: string) => string = formatEnFull): string | null {
  const p = filterParts(f, view, fmt);
  return p.narrowing ? `Showing ${[p.what, ...p.ctx, p.when].join(' ')}.` : null;
}

export interface SummaryInput {
  view: ExplorerView;
  filters: FilterWords;
  /** Events matching the filters in the period; null while unknown. */
  total: number | null;
  /** Distinct hosts among the top-10 hosts; null while unknown. */
  hostCount: number | null;
  /** The top-hosts list was full, so there may be more hosts. */
  hostsCapped: boolean;
  topAction: { value: string; count: number } | null;
  /** Detections raised in the period (all event types, all hosts); null when unknown or not allowed to read. */
  detections: { count: number } | null;
}

export interface Headline {
  lead: string;
  rest: string;
  tone: 'neutral';
}

/**
 * The sentence that opens the page. It says only what is true of the events shown: with a filter it names the
 * filter in words and leaves out the figures that are about something wider (the detection count is global,
 * so it appears only when nothing narrows the list, and then names its scope). The tone is always neutral.
 */
export function buildHeadline(i: SummaryInput, fmt?: (v: string) => string): Headline | null {
  if (i.total === null) return null;
  const p = filterParts(i.filters, i.view, fmt);
  const tail = [...p.ctx, p.when].join(' ');
  if (i.total === 0) return { lead: `No ${p.whatOr}`, rest: ` ${tail}.`, tone: 'neutral' };
  const n = formatNumber(i.total);
  const lead = p.hasActions ? (i.total === 1 ? '1 event' : `${n} ${p.what}`) : `${n} ${i.total === 1 ? p.what.replace(/ events$/, ' event') : p.what}`;
  let sentence = ` ${p.hasActions && i.total === 1 ? `of the kind ${p.what} ` : ''}${tail}`.replace(/\s+/g, ' ').replace(/ $/, '');
  if (i.hostCount !== null && i.hostCount > 0 && !i.filters.host) {
    sentence += ` from ${i.hostsCapped ? `at least ${i.hostCount} hosts` : i.hostCount === 1 ? '1 host' : `${i.hostCount} hosts`}`;
  }
  const top = i.topAction;
  if (top && !p.hasActions && i.total > 1) {
    const share = top.count / i.total;
    // "mostly log records" on the Logs view only repeats the view's name
    if (actionPlural(top.value).toLowerCase().includes(VIEW_NOUN[i.view])) {
      /* nothing to add */
    } else if (share >= 0.5) sentence += `, mostly ${actionPlural(top.value)}`;
    else if (share >= 0.3 && i.total > 3) sentence += `, most often ${actionPlural(top.value)}`;
  }
  sentence += '.';
  if (i.detections && !p.narrowing) {
    const c = i.detections.count;
    sentence += c === 0 ? ' Across all event types no detection rule fired in the same period.' : ` Across all event types the rules raised ${formatNumber(c)} ${c === 1 ? 'detection' : 'detections'} in the same period.`;
  }
  return { lead, rest: sentence, tone: 'neutral' };
}

function joinList(items: readonly string[], word: 'and' | 'or' = 'and'): string {
  if (items.length <= 1) return items[0] ?? '';
  return `${items.slice(0, -1).join(', ')} ${word} ${items[items.length - 1]}`;
}
