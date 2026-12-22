// Pure grouping of timeline entries: consecutive entries of the same kind with the same text
// (e.g. 55 identical "Detection" entries) collapse into one group.

import type { RemediationAction, TimelineEntry } from '../../api/types';
import { formatConfidence, humanize } from '../../lib/format';
import { isWithdrawn } from '../../lib/remediation';
import { triggerLabel } from '../integrations/notify';
import { decisionLabel, severityLabel, statusLabel } from './labels';

const FIELD_TEXT: Record<string, string> = {
  resolution: 'Resolution text updated',
  description: 'Description updated',
  tags: 'Tags updated',
  title: 'Title changed',
  category: 'Category changed',
};

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

/** Remediations of the incident by id: tells a withdrawn proposal from a rejected one and gives catalog labels. */
export interface TimelineContext {
  remediations?: ReadonlyMap<string, RemediationAction>;
  /** Rule names by rule id, from the incident and detections the page already loaded. */
  ruleNames?: ReadonlyMap<string, string>;
}

/** Names the server writes as the actor of its own entries (`actor_type` system), in words. */
const SYSTEM_ACTORS: Record<string, string> = {
  pipeline: 'Detection pipeline',
  notifications: 'Notification service',
  remediation: 'Remediation service',
  'ai-service': 'AI service',
  system: 'ILIOS server',
};

/** Who an entry came from: system actors by their service name, everyone else as recorded. */
export function actorLabel(e: Pick<TimelineEntry, 'actor_type' | 'actor_name'>): string {
  const name = e.actor_name?.trim();
  if (e.actor_type === 'system' || (!e.actor_type && name)) {
    if (!name) return 'ILIOS server';
    return SYSTEM_ACTORS[name.toLowerCase()] ?? humanize(name.replace(/@.*$/, ''));
  }
  if (e.actor_type === 'ai' && name) return `AI model ${name.slice(name.lastIndexOf('/') + 1) || name}`;
  return name || humanize(e.actor_type);
}

/** Tooltip of the actor: the full provider/model id an AI actor is shortened from. */
export function actorTitle(e: Pick<TimelineEntry, 'actor_type' | 'actor_name'>): string | undefined {
  const name = e.actor_name?.trim();
  return e.actor_type === 'ai' && name ? name : undefined;
}

const VERDICT_CODE = /\b(true_positive|false_positive|benign|needs_review)\b/g;

/** Verdict codes inside a sentence in words ("needs_review" → "needs review"), as the AI panel shows them. */
export function verdictWords(text: string): string {
  return text.replace(VERDICT_CODE, (c) => humanize(c).toLowerCase());
}

const OPENED_BY = /^Incident opened by (\S+) (\S+)$/;

/** `Incident opened by rule <id>` → the id of the rule the sentence names, when it is one. */
function openedByRule(e: TimelineEntry): { source: string; id: string } | null {
  if (e.kind !== 'created') return null;
  const m = OPENED_BY.exec(e.summary);
  return m ? { source: m[1]!, id: str(e.data?.rule_id) ?? m[2]! } : null;
}

/** Tooltip of an entry's text: the raw rule id when the sentence shows the rule's name instead. */
export function entryTitle(e: TimelineEntry, ctx?: TimelineContext): string | undefined {
  const o = openedByRule(e);
  return o && ctx?.ruleNames?.get(o.id) ? `Rule id: ${o.id}` : undefined;
}

/** Headline of a failed AI run ("AI investigation invalid output") as a sentence. */
export function aiHeadline(head: string): string {
  const m = /^AI (.+?) invalid output$/i.exec(head);
  return m ? `AI ${m[1]!.replace(/_/g, ' ')} returned an unusable answer` : head.replace(/_/g, ' ');
}

/** Words for a remediation state; `rejected` by its own proposer reads "Withdrawn", like the Approvals page. */
export function remediationStateLabel(status: string, withdrawn = false): string {
  if (withdrawn) return 'Withdrawn';
  switch (status) {
    case 'proposed':
      return 'Proposed';
    case 'approved':
      return 'Approved';
    case 'rejected':
      return 'Rejected';
    case 'succeeded':
      return 'Completed';
    case 'failed':
      return 'Failed';
    case 'expired':
      return 'Expired';
    case 'blocked_by_policy':
      return 'Blocked by policy';
    default:
      return humanize(status);
  }
}

const DELIVERY_WORDS: Record<string, string> = {
  sent: 'delivered',
  queued: 'being sent',
  failed: 'could not be delivered',
  throttled: 'held back by the rate limit',
  deduplicated: 'skipped as a repeat',
};

const REMEDIATION_KINDS: ReadonlySet<string> = new Set(['remediation_proposed', 'remediation_approved', 'remediation_rejected', 'remediation_result']);

function remediationOf(e: TimelineEntry, ctx?: TimelineContext): RemediationAction | undefined {
  const id = str(e.data?.remediation_id);
  return id ? ctx?.remediations?.get(id) : undefined;
}

/** Name of the action of a remediation entry: the catalog label when known, else the humanised action type. */
function actionName(e: TimelineEntry, ctx?: TimelineContext): string {
  const r = remediationOf(e, ctx);
  const t = str(e.data?.action_type) ?? r?.action_type;
  return r?.label ?? (t ? humanize(t) : 'remediation');
}

/** True when the entry records the proposer taking their own proposal back. */
function isWithdrawnEntry(e: TimelineEntry, ctx?: TimelineContext): boolean {
  if (e.kind !== 'remediation_rejected') return false;
  const r = remediationOf(e, ctx);
  return r ? isWithdrawn(r) : false;
}

/** Heading of an entry: the humanised kind, with the remediation states in the words of the Approvals page. */
export function kindLabel(e: Pick<TimelineEntry, 'kind' | 'data'> & Partial<TimelineEntry>, ctx?: TimelineContext): string {
  const full = e as TimelineEntry;
  switch (e.kind) {
    case 'remediation_proposed':
      return 'Remediation proposed';
    case 'remediation_approved':
      return 'Remediation approved';
    case 'remediation_rejected':
      return isWithdrawnEntry(full, ctx) ? 'Remediation withdrawn' : 'Remediation rejected';
    case 'remediation_result': {
      const st = str(e.data?.status);
      return st ? `Remediation ${remediationStateLabel(st).toLowerCase()}` : 'Remediation result';
    }
    case 'ai_analysis':
      return 'AI analysis';
    case 'ai_verification':
      return 'AI verification';
    case 'status_change':
      return 'Status change';
    default:
      return humanize(e.kind);
  }
}

function remediationSummary(e: TimelineEntry, ctx?: TimelineContext): string {
  const d = e.data ?? {};
  const name = actionName(e, ctx);
  switch (e.kind) {
    case 'remediation_proposed': {
      if (str(d.status) === 'blocked_by_policy') return `Remediation blocked by policy: ${name}`;
      return `${e.actor_type === 'ai' ? 'AI proposed remediation' : 'Remediation proposed'}: ${name} (awaiting approval)`;
    }
    case 'remediation_approved': {
      const how = d.executor === 'server' ? 'executing on the server' : d.executor === 'manual' ? 'manual task for an operator' : null;
      return `Remediation approved: ${name}${how ? ` (${how})` : ''}`;
    }
    case 'remediation_rejected':
      return `Remediation ${isWithdrawnEntry(e, ctx) ? 'withdrawn' : 'rejected'}: ${name}`;
    case 'remediation_result': {
      const st = str(d.status);
      if (st === 'expired') return `Remediation expired without a decision: ${name}`;
      const res = d.result && typeof d.result === 'object' ? (d.result as Record<string, unknown>) : {};
      const bySystem = d.executed_by_system === true || res.executed_by_system === true;
      const state = st ? remediationStateLabel(st) : 'Result recorded';
      const head = `Remediation ${st ? state.toLowerCase() : 'result recorded'}: ${name}`;
      const who = bySystem ? ' (executed by the server)' : e.actor_name ? ` (reported by ${e.actor_name})` : '';
      const err = st === 'failed' ? str(res.error) : null;
      return `${head}${who}${err ? ` — ${err}` : ''}`;
    }
    default:
      return e.summary;
  }
}

function notificationSummary(e: TimelineEntry): string {
  const d = e.data ?? {};
  const trigger = str(d.trigger) ?? /^Notification (\S+):/.exec(e.summary)?.[1];
  const head = trigger ? `Notification: ${triggerLabel(trigger)}` : 'Notification sent';
  const list = Array.isArray(d.deliveries) ? d.deliveries : [];
  const parts = list.flatMap((x) => {
    if (!x || typeof x !== 'object') return [];
    const r = x as Record<string, unknown>;
    const ch = str(r.channel);
    if (!ch) return [];
    const st = str(r.status);
    return [st ? `${ch} (${DELIVERY_WORDS[st] ?? humanize(st).toLowerCase()})` : ch];
  });
  return parts.length ? `${head} — ${parts.join(', ')}` : head;
}

/** AI entries say "AI incident_analysis failed: …": the task id becomes words, the raw error stays after the colon. */
function aiSummary(summary: string): string {
  const i = summary.indexOf(':');
  const head = aiHeadline(i < 0 ? summary : summary.slice(0, i));
  // "(confidence 0.75)" → "(75% confidence)", like every other confidence in the UI
  const rest = i < 0 ? '' : summary.slice(i);
  return verdictWords(head + rest.replace(/\(confidence (\d*\.?\d+)\)/g, (_, v: string) => `(${formatConfidence(Number(v))} confidence)`));
}

const words = (v: string) => v.replace(/_/g, ' ');

/**
 * The outcome of a verification said once: "Verifier agrees: needs review." / "Verifier disagrees: analysis said X,
 * verifier says Y.". The server writes "AI verification by <model>: verified (Verifier agrees with verdict X. —
 * verifier verdict X)", which says the verdict twice and repeats the heading and the actor; the structured fields
 * of the entry's payload are used when it has them, the text is taken apart otherwise. Null for any other text
 * (an error, "not possible"), which is shown as before.
 */
export function verificationSummary(e: Pick<TimelineEntry, 'summary' | 'data'>): string | null {
  const d = e.data ?? {};
  const agrees = d.agrees_with_primary;
  const primary = str(d.primary_verdict);
  const verifier = str(d.verifier_verdict);
  if (typeof agrees === 'boolean' && (agrees ? (verifier ?? primary) : primary && verifier)) {
    return agrees ? `Verifier agrees: ${words((verifier ?? primary)!)}.` : `Verifier disagrees: analysis said ${words(primary!)}, verifier says ${words(verifier!)}.`;
  }
  const m = /^AI verification(?: by [^:]+)?:\s*(?:verified|disputed)\s*\(([\s\S]*)\)\s*$/i.exec(e.summary);
  if (!m) return null;
  const inner = (m[1] ?? '').replace(/\s+—\s+verifier verdict\s+[^—()]*$/i, '').trim();
  const agree = /^Verifier agrees with verdict (\S+?)\.?$/i.exec(inner);
  if (agree) return `Verifier agrees: ${words(agree[1]!)}.`;
  const disagree = /^Verifier disagrees: primary verdict (\S+?), verifier verdict (\S+?)\.?$/i.exec(inner);
  if (disagree) return `Verifier disagrees: analysis said ${words(disagree[1]!)}, verifier says ${words(disagree[2]!)}.`;
  const stated = /^Verifier stated agreement but returned verdict (\S+) \(primary: (\S+?)\)/i.exec(inner);
  if (stated) return `Verifier disagrees: analysis said ${words(stated[2]!)}, verifier says ${words(stated[1]!)}.`;
  // an unknown note: the note once, without the verdict repeated after it
  return inner ? verdictWords(/[.!?]$/.test(inner) ? inner : `${inner}.`) : null;
}

/** The server's summary with raw values replaced by the labels the Resolve dialog and the badges use. */
export function humanSummary(e: TimelineEntry, ctx?: TimelineContext): string {
  const d = e.data ?? {};
  if (REMEDIATION_KINDS.has(e.kind)) return remediationSummary(e, ctx);
  switch (e.kind) {
    case 'notification':
      return notificationSummary(e);
    case 'ai_verification':
      return verificationSummary(e) ?? aiSummary(e.summary);
    case 'ai_analysis':
      return aiSummary(e.summary);
    case 'created': {
      const o = openedByRule(e);
      const name = o ? ctx?.ruleNames?.get(o.id) : undefined;
      return o && name ? `Incident opened by ${o.source} ${name}` : e.summary || humanize(e.kind);
    }
    case 'decision': {
      const v = str(d.decision) ?? /^Decision: (\S+)/.exec(e.summary)?.[1];
      return v ? `Decision: ${decisionLabel(v)}` : e.summary;
    }
    case 'status_change': {
      const m = /^Status changed from (\S+) to (\S+)/.exec(e.summary);
      const from = str(d.from) ?? m?.[1];
      const to = str(d.to) ?? m?.[2];
      return from && to ? `Status changed: ${statusLabel(from)} → ${statusLabel(to)}` : e.summary;
    }
    case 'severity_change': {
      const m = /^Severity changed from (\S+) to (\S+)/.exec(e.summary);
      const from = str(d.from) ?? m?.[1];
      const to = str(d.to) ?? m?.[2];
      if (!from || !to) return e.summary;
      return `Severity changed: ${severityLabel(from)} → ${severityLabel(to)}${/ by merge$/.test(e.summary) ? ' (by merge)' : ''}`;
    }
    case 'field_change': {
      const f = str(d.field) ?? /^(\w+) changed$/.exec(e.summary)?.[1];
      return f ? (FIELD_TEXT[f] ?? `${humanize(f)} changed`) : e.summary;
    }
    default:
      // kinds this version does not know: the server's text, or the humanised kind
      return e.summary || humanize(e.kind);
  }
}

/** Text of a timeline entry: summary, or the comment / note carried in `data`. */
export function entryText(e: TimelineEntry, ctx?: TimelineContext): string {
  const d = e.data ?? {};
  const extra = typeof d.text === 'string' ? d.text : typeof d.note === 'string' ? d.note : '';
  const summary = humanSummary(e, ctx);
  if (summary && extra && !summary.includes(extra)) return `${summary}\n${extra}`;
  return summary || extra;
}

/** `AI investigation error: <raw error>` → head and the raw error to show through `ErrorDetail`. */
export function splitAiError(e: Pick<TimelineEntry, 'kind' | 'summary'>): { head: string; error: string } | null {
  if (e.kind !== 'ai_analysis' && e.kind !== 'ai_verification') return null;
  const m = /^(AI [^:]*?(?:error|failed|invalid output|blocked by policy)):\s*([\s\S]+)$/i.exec(e.summary);
  if (!m) return null;
  return { head: m[1]!, error: m[2]! };
}

/** Oldest first; ties broken by id. */
export function sortTimeline(entries: TimelineEntry[]): TimelineEntry[] {
  return entries.slice().sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts) || a.id - b.id);
}

/** Kinds that carry a person's words or a state change: always shown one by one. */
export const UNGROUPED_KINDS: ReadonlySet<string> = new Set(['comment', 'decision', 'status_change', 'merged', 'assignment', 'severity_change']);

export interface TimelineGroup {
  /** Id of the first entry; stable across refetches. */
  key: number;
  kind: string;
  /** Heading of the group (`kindLabel` of its first entry). */
  label: string;
  text: string;
  entries: TimelineEntry[];
  /** Time of the first / last entry of the group. */
  first: string;
  last: string;
}

/** Collapse consecutive entries with the same kind and text; the input order is kept. */
export function groupTimeline(entries: TimelineEntry[], ctx?: TimelineContext): TimelineGroup[] {
  const out: TimelineGroup[] = [];
  for (const e of entries) {
    const text = entryText(e, ctx);
    const prev = out[out.length - 1];
    if (prev && !UNGROUPED_KINDS.has(e.kind) && prev.kind === e.kind && prev.text === text) {
      prev.entries.push(e);
      prev.last = e.ts;
    } else {
      out.push({ key: e.id, kind: e.kind, label: kindLabel(e, ctx), text, entries: [e], first: e.ts, last: e.ts });
    }
  }
  return out;
}

/** Kinds that are the machinery working rather than something a person needs to read. */
const ROUTINE_WHEN_AUTOMATIC: ReadonlySet<string> = new Set(['status_change', 'severity_change', 'field_change']);

/**
 * System noise: repeated detections, and status / severity changes the server made by itself. Hidden behind
 * "Show N routine entries" in a long history; decisions, comments, AI and remediation entries never are.
 */
export function isRoutine(g: Pick<TimelineGroup, 'kind' | 'entries'>): boolean {
  const first = g.entries[0];
  if (!first) return false;
  if (g.kind === 'detection') return true;
  if (ROUTINE_WHEN_AUTOMATIC.has(g.kind) && first.actor_type === 'system') return true;
  return false;
}

/** Number of records inside the groups. */
export function recordCount(groups: readonly TimelineGroup[]): number {
  return groups.reduce((n, g) => n + g.entries.length, 0);
}
