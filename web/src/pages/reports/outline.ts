// Pure helpers for the Reports pages: the sentence above the list and the outline of a Markdown report.

import type { Report } from '../../api/types';
import { formatRelative } from '../../lib/format';
import { REPORT_KIND_LABEL } from './kinds';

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
  if (reports.length === 0) return 'No report has been generated yet. Generate one to get a readable summary of incidents, a system or compliance.';
  const newest = [...reports].sort((a, b) => b.created_at.localeCompare(a.created_at))[0]!;
  const withAi = reports.filter((r) => r.ai_generated).length;
  const n = total > reports.length ? total : reports.length;
  const parts = [`${n} ${n === 1 ? 'report' : 'reports'}. The newest is “${newest.title}” (${REPORT_KIND_LABEL[newest.kind] ?? newest.kind}, ${formatRelative(newest.created_at, now)}).`];
  parts.push(withAi === 0 ? 'None has an AI-written narrative.' : `${withAi} ${withAi === 1 ? 'has' : 'have'} an AI-written narrative.`);
  return parts.join(' ');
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
  const scope = r.kind === 'incident' ? 'one incident' : p.system_id ? 'one system' : 'all systems';
  const parts = [`${kind} for ${scope}, made ${formatRelative(r.created_at, now)}${r.created_by_name ? ` by ${r.created_by_name}` : ''}.`];
  const facts = r.format === 'markdown' && r.content ? tableFacts(r.content) : new Map<string, string>();
  const sev = facts.get('Severity');
  const status = facts.get('Status');
  if (r.kind === 'incident' && (sev || status)) parts.push(`The incident is ${[sev && `${sev} severity`, status && status].filter(Boolean).join(' and ')}.`);
  else {
    const inc = facts.get('Incidents') ?? facts.get('Total incidents');
    if (inc) parts.push(`It counts ${inc} incidents.`);
  }
  parts.push(r.ai_generated ? 'It includes an AI-written narrative.' : p.use_ai ? 'An AI narrative was requested but not included.' : 'It has no AI narrative.');
  return parts.join(' ');
}
