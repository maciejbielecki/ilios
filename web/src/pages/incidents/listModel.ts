// Sentences for the incident list and for the docked pane: pure functions of rows the list already loaded.

import type { Incident, IncidentListItem } from '../../api/types';
import { SEVERITIES } from '../../api/types';
import { humanize } from '../../lib/format';
import { dateEn, relativeEn as formatRelative } from './dates';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { isMerged, TERMINAL_STATUSES } from './labels';

export type SummaryTone = 'ok' | 'warn' | 'bad' | 'neutral';

/** "3 days", "5 hours", "20 minutes": how long something has waited. */
export function waitingFor(from: string, now: number): string {
  const secs = Math.max(0, Math.round((now - Date.parse(from)) / 1000));
  const d = Math.floor(secs / 86400);
  if (d >= 1) return `${d} ${d === 1 ? 'day' : 'days'}`;
  const h = Math.floor(secs / 3600);
  if (h >= 1) return `${h} ${h === 1 ? 'hour' : 'hours'}`;
  const m = Math.max(1, Math.floor(secs / 60));
  return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
}

export interface ListSummaryInput {
  rows: readonly Pick<IncidentListItem, 'severity' | 'status' | 'assignee_id' | 'created_at'>[];
  /** Total in the filter (the rows may be one page of it). */
  total: number;
  /** The list shows the default filter: everything not yet resolved or closed. */
  live: boolean;
  /** `open_now` of /incidents/stats, for when the rows are only a page. */
  openNow?: number | null;
  now?: number;
}

export interface ListSummary {
  tone: SummaryTone;
  text: string;
}

/** "4 open: 1 high without an owner, 3 medium. Oldest waiting 3 days." */
export function listSummary({ rows, total, live, openNow, now = Date.now() }: ListSummaryInput): ListSummary {
  const noun = live ? 'open' : 'in this list';
  if (total === 0) return { tone: 'ok', text: live ? 'Nothing is open. Every incident is resolved or closed.' : 'No incident matches this filter.' };
  if (rows.length < total) {
    const n = live && typeof openNow === 'number' ? openNow : total;
    return { tone: 'neutral', text: `${n} ${noun}. This page shows the first ${rows.length}; sort by severity or narrow the filter to find what matters.` };
  }
  const bySev = new Map<string, typeof rows[number][]>();
  for (const r of rows) {
    const k = normalizeSeverity(r.severity);
    bySev.set(k, [...(bySev.get(k) ?? []), r]);
  }
  const parts: string[] = [];
  let unownedSerious = 0;
  let critical = 0;
  for (const sev of [...SEVERITIES].reverse()) {
    const list = bySev.get(sev);
    if (!list) continue;
    const label = SEVERITY_LABEL[sev].toLowerCase();
    const unowned = list.filter((r) => !r.assignee_id && !TERMINAL_STATUSES.includes(r.status)).length;
    if (sev === 'critical' || sev === 'high') {
      unownedSerious += unowned;
      if (sev === 'critical') critical = list.length;
      parts.push(unowned === list.length ? `${list.length} ${label} without an owner` : unowned > 0 ? `${list.length} ${label} (${unowned} without an owner)` : `${list.length} ${label}`);
    } else parts.push(`${list.length} ${label}`);
  }
  const oldest = rows.reduce((a, r) => (Date.parse(r.created_at) < Date.parse(a.created_at) ? r : a));
  const tail = live ? ` Oldest waiting ${waitingFor(oldest.created_at, now)}.` : '';
  const tone: SummaryTone = critical > 0 || unownedSerious > 0 ? 'bad' : bySev.has('high') ? 'warn' : 'neutral';
  return { tone, text: `${rows.length} ${noun}: ${parts.join(', ')}.${tail}` };
}

type SentenceIncident = Pick<
  Incident,
  'severity' | 'status' | 'host' | 'source' | 'rule' | 'rule_id' | 'created_at' | 'detection_count' | 'event_count' | 'assignee_name' | 'assignee_id' | 'resolution'
> &
  Partial<Pick<Incident, 'resolved_at' | 'closed_at'>>;

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The state of the incident in a real sentence per status (past tense once it is finished). */
function stateSentence(inc: SentenceIncident, now: number): string {
  const who = inc.assignee_name ?? (inc.assignee_id ? 'Someone' : null);
  const when = dateEn(inc.resolved_at ?? inc.closed_at, now);
  switch (inc.status) {
    case 'resolved':
      return `It was resolved on ${when}.`;
    case 'false_positive':
      return `It was closed as a false positive on ${when}.`;
    case 'closed':
      return `It was closed on ${when}.`;
    case 'investigating':
      return who ? `${who} is investigating it.` : 'It is being investigated, but nobody owns it.';
    case 'contained':
      return who ? `The threat is contained; ${who} is cleaning up.` : 'The threat is contained, but nobody owns the clean-up.';
    default:
      return who ? `${who} owns it and has not started yet.` : 'Nobody owns it yet.';
  }
}

/** One or two sentences about an incident, for the top of the page and of the docked pane. */
export function incidentSentence(inc: SentenceIncident, now = Date.now()): string {
  const sev = SEVERITY_LABEL[normalizeSeverity(inc.severity)];
  const where = inc.host ? ` on ${inc.host}` : '';
  const how = inc.source === 'manual' ? 'opened by hand' : inc.source === 'rule' ? `raised by rule ${inc.rule?.name ?? inc.rule_id ?? ''}`.trim() : `raised by ${humanize(inc.source).toLowerCase()}`;
  const head = `${sev} severity incident${where}, ${how} ${formatRelative(inc.created_at, now)}.`;
  if (isMerged(inc as Pick<Incident, 'status' | 'resolution'>)) return `${head} ${inc.resolution}.`;
  // nothing is said about evidence an incident does not have (a manual incident starts empty)
  const evidence =
    inc.detection_count > 0 && inc.event_count > 0
      ? `${count(inc.detection_count, 'detection', 'detections')} over ${count(inc.event_count, 'event', 'events')}.`
      : inc.detection_count > 0
        ? `${count(inc.detection_count, 'detection', 'detections')}.`
        : inc.event_count > 0
          ? `${count(inc.event_count, 'event', 'events')}.`
          : '';
  return [head, evidence, stateSentence(inc, now)].filter(Boolean).join(' ');
}

/** Tone of the sentence: a finished incident is calm whatever its severity; an open one follows the severity. */
export function incidentTone(inc: Pick<Incident, 'severity' | 'status'>): 'ok' | 'neutral' | 'warn' | 'bad' {
  if (inc.status === 'resolved') return 'ok';
  if (TERMINAL_STATUSES.includes(inc.status)) return 'neutral';
  const sev = normalizeSeverity(inc.severity);
  return sev === 'critical' || sev === 'high' ? 'bad' : sev === 'medium' ? 'warn' : 'neutral';
}

export interface ListOverview {
  /** Severity (highest first) and how many open incidents have it. */
  bySeverity: { severity: string; label: string; count: number }[];
  unowned: number;
  /** "3 days", or null when the list is empty. */
  oldest: string | null;
}

/** The figures of the placeholder pane: open by severity, without an owner, oldest waiting. */
export function overviewOf(rows: readonly Pick<IncidentListItem, 'severity' | 'status' | 'assignee_id' | 'created_at'>[], now = Date.now()): ListOverview {
  const open = rows.filter((r) => !TERMINAL_STATUSES.includes(r.status));
  const bySeverity = [...SEVERITIES]
    .reverse()
    .map((sev) => ({ severity: sev, label: SEVERITY_LABEL[sev], count: open.filter((r) => normalizeSeverity(r.severity) === sev).length }))
    .filter((x) => x.count > 0);
  const oldest = open.length ? waitingFor(open.reduce((a, r) => (Date.parse(r.created_at) < Date.parse(a.created_at) ? r : a)).created_at, now) : null;
  return { bySeverity, unowned: open.filter((r) => !r.assignee_id).length, oldest };
}
