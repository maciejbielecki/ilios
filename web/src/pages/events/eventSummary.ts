// Words for the page: the sentence that opens the Events page, what the active filters mean in plain language,
// and the busiest bucket of the histogram. Pure. Everything is computed from data the page already loaded
// (the histogram, GET /events/top, the detections of the period); nothing is estimated.

import type { TimeSeries } from '../../api/types';
import { actionPlural } from './eventReadable';
import { presetForActions } from './eventPresets';
import { rangePhrase, VIEW_WORDS, type ExplorerView } from './eventFields';
import { language, listAnd, listOr, t, tn } from '../../i18n';

/** Events in the histogram: the sum of every bucket of every series (the histogram takes the same filters as the table). */
export function histogramTotal(h: TimeSeries | undefined): number | null {
  if (!h || !Array.isArray(h.series)) return null;
  let sum = 0;
  for (const s of h.series) for (const v of Array.isArray(s.values) ? s.values : []) sum += Number(v) || 0;
  return sum;
}

// Dates inside sentences follow the language of the console, not the region of the browser: "17 Dec, 19:00" / "17 gru, 19:00".
const dates = language() === 'pl' ? 'pl-PL' : 'en-GB';
const shortDate = new Intl.DateTimeFormat(dates, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
const dayDate = new Intl.DateTimeFormat(dates, { day: 'numeric', month: 'short' });
const fullDate = new Intl.DateTimeFormat(dates, { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
const ok = (v: string) => !Number.isNaN(Date.parse(v));
const formatShort = (v: string) => (ok(v) ? shortDate.format(new Date(v)) : v);
const formatDay = (v: string) => (ok(v) ? dayDate.format(new Date(v)) : v);
const formatFull = (v: string) => (ok(v) ? fullDate.format(new Date(v)) : v);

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

/** "Busiest hour: 20 Dec, 14:00 with 3,120 events." */
export function busiestPhrase(b: Busiest | null, bucket: string, fmt: (v: string) => string = formatShort): string | null {
  if (!b) return null;
  const at = { time: bucket === '1d' ? formatDay(b.ts) : fmt(b.ts) };
  switch (bucket) {
    case '1m':
      return tn(b.count, 'Busiest minute: {time} with {n} event.', 'Busiest minute: {time} with {n} events.', at);
    case '5m':
      return tn(b.count, 'Busiest 5 minutes: {time} with {n} event.', 'Busiest 5 minutes: {time} with {n} events.', at);
    case '1h':
      return tn(b.count, 'Busiest hour: {time} with {n} event.', 'Busiest hour: {time} with {n} events.', at);
    case '6h':
      return tn(b.count, 'Busiest 6 hours: {time} with {n} event.', 'Busiest 6 hours: {time} with {n} events.', at);
    case '1d':
      return tn(b.count, 'Busiest day: {time} with {n} event.', 'Busiest day: {time} with {n} events.', at);
    default:
      return tn(b.count, 'Busiest period: {time} with {n} event.', 'Busiest period: {time} with {n} events.', at);
  }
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

const SEVERITY_PHRASE: Record<string, string> = {
  info: t('of informational severity or higher'),
  low: t('of low severity or higher'),
  medium: t('of medium severity or higher'),
  high: t('of high severity or higher'),
  critical: t('of critical severity or higher'),
};

export interface FilterParts {
  /** Something besides the time range narrows the list. */
  narrowing: boolean;
  /** What the events are: "failed sign-ins", "process events". */
  what: string;
  /** "12 failed sign-ins", "1 process event", "No sudo commands or new users". */
  count: (total: number) => string;
  /** "on DESKTOP-1", "by user root", … */
  ctx: string[];
  /** "in the last 24 hours" / "since 09:00". */
  when: string;
  hasActions: boolean;
}

/** In Polish the names of actions come first ("Nieudane logowania: 12"), so they may open the sentence. */
const opening = (s: string) => (language() === 'pl' ? s.charAt(0).toLocaleUpperCase('pl') + s.slice(1) : s);

function subject(f: FilterWords, view: ExplorerView, actions: readonly string[]): Pick<FilterParts, 'what' | 'count'> {
  const counted = (what: string, whatOr: string = what) => ({
    what,
    count: (total: number) =>
      total === 0 ? t('No {events}', { events: whatOr }) : opening(tn(total, '{n} event of the kind {events}', '{n} {events}', { events: what })),
  });
  const preset = presetForActions(actions);
  if (preset) return counted(preset.subject);
  if (actions.length > 3) {
    const examples = actions.slice(0, 2).map(actionPlural).join(', ');
    return counted(tn(actions.length, '{n} kind of events ({examples}…)', '{n} kinds of events ({examples}…)', { examples }));
  }
  if (actions.length) return counted(listAnd(actions.map(actionPlural)), listOr(actions.map(actionPlural)));
  // "powershell.exe processes with “-enc” in the command line" reads better than "process events from the process …"
  if (namesProcess(f, view, actions)) {
    const process = f.process;
    return {
      what: t('{process} processes', { process }),
      count: (total) => (total === 0 ? t('No {process} processes', { process }) : tn(total, '{n} {process} process', '{n} {process} processes', { process })),
    };
  }
  const words = VIEW_WORDS[view];
  return { what: words.events, count: (total) => (total === 0 ? words.none : words.count(total)) };
}

const namesProcess = (f: FilterWords, view: ExplorerView, actions: readonly string[]) => view === 'processes' && !!f.process && actions.length === 0;

export function filterParts(f: FilterWords, view: ExplorerView, fmt: (v: string) => string = formatFull): FilterParts {
  const narrowing = [f.q, f.system, f.agent, f.os, f.severity_min, f.action, f.user, f.host, f.process, f.ip, f.path, f.module, f.from].some(Boolean);
  const actions = f.action ? f.action.split(',').map((a) => a.trim()).filter(Boolean) : [];
  const named = namesProcess(f, view, actions);
  const ctx: string[] = [];
  if (f.host) ctx.push(t('on {host}', { host: f.host }));
  if (f.os) ctx.push(f.os === 'windows' ? t('on Windows systems') : f.os === 'linux' ? t('on Linux systems') : t('on {os} systems', { os: f.os }));
  if (f.system) ctx.push(t('in the selected system'));
  if (f.agent) ctx.push(t('from the selected agent'));
  if (f.user) ctx.push(t('by user {user}', { user: f.user }));
  if (f.process && !named) ctx.push(t('from the process {process}', { process: f.process }));
  if (f.ip) ctx.push(t('involving {ip}', { ip: f.ip }));
  if (f.path) ctx.push(t('on paths containing “{path}”', { path: f.path }));
  if (f.module) ctx.push(t('reported by {module}', { module: f.module }));
  if (f.severity_min) ctx.push(SEVERITY_PHRASE[f.severity_min] ?? t('of {severity} severity or higher', { severity: f.severity_min }));
  if (f.q) ctx.push(named ? t('with “{q}” in the command line', { q: f.q }) : t('matching “{q}”', { q: f.q }));
  const when = f.from ? (f.to ? t('between {from} and {to}', { from: fmt(f.from), to: fmt(f.to) }) : t('since {from}', { from: fmt(f.from) })) : rangePhrase(f.range);
  return { narrowing, ...subject(f, view, actions), ctx, when, hasActions: actions.length > 0 };
}

/**
 * The rest of a sentence that starts with what is shown. English puts the filters into the sentence ("… on DESKTOP-1
 * by user root in the last 24 hours."). Polish would have to decline every name, so the filters follow as a list:
 * "… w ostatnich 24 godzinach. Filtry: komputer DESKTOP-1, użytkownik root."
 */
function rest(p: FilterParts, { hosts = '', mostly = '' }: { hosts?: string; mostly?: string } = {}): string {
  const figures = (hosts && ` ${hosts}`) + (mostly && `, ${mostly}`);
  if (language() !== 'pl') return ` ${[...p.ctx, p.when].join(' ')}${figures}.`;
  return ` ${p.when}${figures}.${p.ctx.length ? ` ${t('Filters: {filters}.', { filters: p.ctx.join(', ') })}` : ''}`;
}

/** "Showing failed sign-ins on DESKTOP-1 since 09:00." Null when nothing narrows the list beyond the time range. */
export function describeFilters(f: FilterWords, view: ExplorerView, fmt: (v: string) => string = formatFull): string | null {
  const p = filterParts(f, view, fmt);
  return p.narrowing ? t('Showing {events}', { events: p.what }) + rest(p) : null;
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
  const lead = p.count(i.total);
  if (i.total === 0) return { lead, rest: rest(p), tone: 'neutral' };
  const hosts =
    i.hostCount === null || i.hostCount <= 0 || i.filters.host
      ? ''
      : i.hostsCapped
        ? tn(i.hostCount, 'from at least {n} host', 'from at least {n} hosts')
        : tn(i.hostCount, 'from {n} host', 'from {n} hosts');
  let mostly = '';
  const top = i.topAction;
  // "mostly log records" on the Logs view only repeats the view's name
  if (top && !p.hasActions && i.total > 1 && !VIEW_WORDS[i.view].saidBy.includes(top.value)) {
    const share = top.count / i.total;
    if (share >= 0.5) mostly = t('mostly {events}', { events: actionPlural(top.value) });
    else if (share >= 0.3 && i.total > 3) mostly = t('most often {events}', { events: actionPlural(top.value) });
  }
  let detections = '';
  if (i.detections && !p.narrowing) {
    const c = i.detections.count;
    detections =
      c === 0
        ? t('Across all event types no detection rule fired in the same period.')
        : tn(c, 'Across all event types the rules raised {n} detection in the same period.', 'Across all event types the rules raised {n} detections in the same period.');
  }
  return { lead, rest: rest(p, { hosts, mostly }) + (detections && ` ${detections}`), tone: 'neutral' };
}
