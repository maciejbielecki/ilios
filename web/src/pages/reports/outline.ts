// Pure helpers for the Reports pages: the sentence above the list and the outline of a Markdown report.

import type { Report } from '../../api/types';
import { formatRelative } from '../../lib/format';
import { REPORT_KIND_LABEL } from './kinds';
import { t, tid, tn } from '../../i18n';

export interface Heading {
  level: number;
  text: string;
}

/** Headings of a Markdown report, in order, ignoring `#` lines inside fenced code (same rule as `Markdown`). */
export function reportHeadings(source: string): Heading[] {
  const out: Heading[] = [];
  let fenced = false;
  for (const line of source.replace(/\r\n/g, '\n').split('\n')) {
    if (line.startsWith('```')) {
      fenced = !fenced;
      continue;
    }
    if (fenced) continue;
    const m = /^(#{1,6})\s+(.*)$/.exec(line);
    if (m) out.push({ level: m[1]!.length, text: m[2]!.replace(/[`*_]/g, '').trim() });
  }
  return out;
}

export function reportsSummary(reports: readonly Report[], total: number, now = Date.now()): string {
  if (reports.length === 0) return t('No report has been generated yet. Generate one to get a readable summary of incidents, a system or compliance.');
  const newest = [...reports].sort((a, b) => b.created_at.localeCompare(a.created_at))[0]!;
  const withAi = reports.filter((r) => r.ai_generated).length;
  const n = total > reports.length ? total : reports.length;
  return [
    tn(n, '{n} report.', '{n} reports.'),
    t('The newest is “{title}” ({kind}, {time}).', { title: newest.title, kind: REPORT_KIND_LABEL[newest.kind] ?? newest.kind, time: formatRelative(newest.created_at, now) }),
    withAi === 0 ? t('None has an AI-written narrative.') : tn(withAi, '{n} has an AI-written narrative.', '{n} have an AI-written narrative.'),
  ].join(' ');
}

/** `| Key | Value |` rows of a Markdown report as a map (first occurrence wins). */
export function tableFacts(source: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of source.replace(/\r\n/g, '\n').split('\n')) {
    const m = /^\|\s*([^|]+?)\s*\|\s*([^|]*?)\s*\|\s*$/.exec(line);
    if (m && !/^:?-{2,}:?$/.test(m[1]!) && !out.has(m[1]!)) out.set(m[1]!, m[2]!);
  }
  return out;
}

/** One sentence at the top of a report: what it covers and, if the data has one, its headline finding. */
export function reportLead(r: Report, now = Date.now()): string {
  const p = r.params ?? {};
  const kind = REPORT_KIND_LABEL[r.kind] ?? r.kind;
  const scope = r.kind === 'incident' ? t('one incident') : p.system_id ? t('one system') : t('all systems');
  const made = { kind, scope, time: formatRelative(r.created_at, now), user: r.created_by_name ?? '' };
  const parts = [r.created_by_name ? t('{kind} for {scope}, made {time} by {user}.', made) : t('{kind} for {scope}, made {time}.', made)];
  const facts = r.format === 'markdown' && r.content ? tableFacts(r.content) : new Map<string, string>();
  // the report itself is written in English by the server; a translated word stands inside the sentence, so in lower case
  const word = (v = '') => {
    const w = v && tid(`word.${v.toLowerCase()}`, v);
    return w === v ? v : w.toLowerCase();
  };
  const severity = word(facts.get('Severity'));
  const status = word(facts.get('Status'));
  if (r.kind === 'incident' && severity && status) parts.push(t('The incident is {severity} severity and {status}.', { severity, status }));
  else if (r.kind === 'incident' && severity) parts.push(t('The incident is {severity} severity.', { severity }));
  else if (r.kind === 'incident' && status) parts.push(t('The incident is {status}.', { status }));
  else {
    const incidents = facts.get('Incidents') ?? facts.get('Total incidents');
    if (incidents) parts.push(tn(Number(incidents), 'It counts {n} incident.', 'It counts {n} incidents.', { n: incidents }));
  }
  parts.push(r.ai_generated ? t('It includes an AI-written narrative.') : p.use_ai ? t('An AI narrative was requested but not included.') : t('It has no AI narrative.'));
  return parts.join(' ');
}
