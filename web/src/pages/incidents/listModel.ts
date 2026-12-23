// Sentences for the incident list and for the docked pane: pure functions of rows the list already loaded.

import type { Incident, IncidentListItem } from '../../api/types';
import { SEVERITIES } from '../../api/types';
import { humanize } from '../../lib/format';
import { sentenceDate, sentenceRelative } from './dates';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { isMerged, lowerWord, TERMINAL_STATUSES } from './labels';
import { t, tn, tServer } from '../../i18n';

export type SummaryTone = 'ok' | 'warn' | 'bad' | 'neutral';

/** "3 days", "5 hours", "20 minutes": how long something has waited. */
export function waitingFor(from: string, now: number): string {
  const secs = Math.max(0, Math.round((now - Date.parse(from)) / 1000));
  const d = Math.floor(secs / 86400);
  if (d >= 1) return tn(d, '{n} day', '{n} days');
  const h = Math.floor(secs / 3600);
  if (h >= 1) return tn(h, '{n} hour', '{n} hours');
  return tn(Math.max(1, Math.floor(secs / 60)), '{n} minute', '{n} minutes');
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
  if (total === 0) return { tone: 'ok', text: live ? t('Nothing is open. Every incident is resolved or closed.') : t('No incident matches this filter.') };
  if (rows.length < total) {
    const v = { n: live && typeof openNow === 'number' ? openNow : total, shown: rows.length };
    return {
      tone: 'neutral',
      text: live
        ? t('{n} open. This page shows the first {shown}; sort by severity or narrow the filter to find what matters.', v)
        : t('{n} in this list. This page shows the first {shown}; sort by severity or narrow the filter to find what matters.', v),
    };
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
    const v = { n: list.length, severity: SEVERITY_LABEL[sev].toLowerCase() };
    const unowned = list.filter((r) => !r.assignee_id && !TERMINAL_STATUSES.includes(r.status)).length;
    const serious = sev === 'critical' || sev === 'high';
    if (serious) unownedSerious += unowned;
    if (sev === 'critical') critical = list.length;
    if (serious && unowned === list.length) parts.push(t('{n} {severity} without an owner', v));
    else if (serious && unowned > 0) parts.push(t('{n} {severity} ({unowned} without an owner)', { ...v, unowned }));
    else parts.push(t('{n} {severity}', v));
  }
  const oldest = rows.reduce((a, r) => (Date.parse(r.created_at) < Date.parse(a.created_at) ? r : a));
  const tone: SummaryTone = critical > 0 || unownedSerious > 0 ? 'bad' : bySev.has('high') ? 'warn' : 'neutral';
  const v = { n: rows.length, severities: parts.join(', ') };
  return { tone, text: live ? t('{n} open: {severities}. Oldest waiting {time}.', { ...v, time: waitingFor(oldest.created_at, now) }) : t('{n} in this list: {severities}.', v) };
}

type SentenceIncident = Pick<
  Incident,
  'severity' | 'status' | 'host' | 'source' | 'rule' | 'rule_id' | 'created_at' | 'detection_count' | 'event_count' | 'assignee_name' | 'assignee_id' | 'resolution'
> &
  Partial<Pick<Incident, 'resolved_at' | 'closed_at'>>;

/** The state of the incident in a real sentence per status (past tense once it is finished). */
function stateSentence(inc: SentenceIncident, now: number): string {
  const who = inc.assignee_name ?? (inc.assignee_id ? t('Someone') : null);
  const when = sentenceDate(inc.resolved_at ?? inc.closed_at, now);
  switch (inc.status) {
    case 'resolved':
      return t('It was resolved on {when}.', { when });
    case 'false_positive':
      return t('It was closed as a false positive on {when}.', { when });
    case 'closed':
      return t('It was closed on {when}.', { when });
    case 'investigating':
      return who ? t('{who} is investigating it.', { who }) : t('It is being investigated, but nobody owns it.');
    case 'contained':
      return who ? t('The threat is contained; {who} is cleaning up.', { who }) : t('The threat is contained, but nobody owns the clean-up.');
    default:
      return who ? t('{who} owns it and has not started yet.', { who }) : t('Nobody owns it yet.');
  }
}

/** "Medium severity incident on WIN-1, raised by rule X 3h ago.": one sentence per combination of what is known. */
function headSentence(inc: SentenceIncident, now: number): string {
  const v = { severity: SEVERITY_LABEL[normalizeSeverity(inc.severity)], when: sentenceRelative(inc.created_at, now) };
  const host = inc.host;
  if (inc.source === 'manual') return host ? t('{severity} severity incident on {host}, opened by hand {when}.', { ...v, host }) : t('{severity} severity incident, opened by hand {when}.', v);
  const rule = inc.source === 'rule' ? (inc.rule?.name ?? inc.rule_id) : null;
  if (rule) return host ? t('{severity} severity incident on {host}, raised by rule {rule} {when}.', { ...v, host, rule }) : t('{severity} severity incident, raised by rule {rule} {when}.', { ...v, rule });
  const source = lowerWord(humanize(inc.source));
  return host ? t('{severity} severity incident on {host}, raised by {source} {when}.', { ...v, host, source }) : t('{severity} severity incident, raised by {source} {when}.', { ...v, source });
}

/** What the incident consists of; nothing is said about evidence it does not have (a manual incident starts empty). */
function evidenceSentence(detections: number, events: number): string {
  if (detections > 0 && events > 0) return tn(detections, '{n} detection over {events}.', '{n} detections over {events}.', { events: tn(events, '{n} event', '{n} events') });
  if (detections > 0) return tn(detections, '{n} detection.', '{n} detections.');
  return events > 0 ? tn(events, '{n} event.', '{n} events.') : '';
}

/** One or two sentences about an incident, for the top of the page and of the docked pane. */
export function incidentSentence(inc: SentenceIncident, now = Date.now()): string {
  const head = headSentence(inc, now);
  if (isMerged(inc as Pick<Incident, 'status' | 'resolution'>)) return `${head} ${tServer(inc.resolution)}.`;
  return [head, evidenceSentence(inc.detection_count, inc.event_count), stateSentence(inc, now)].filter(Boolean).join(' ');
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
