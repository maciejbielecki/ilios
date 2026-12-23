// Pure grouping of timeline entries: consecutive entries of the same kind with the same text
// (e.g. 55 identical "Detection" entries) collapse into one group.

import type { RemediationAction, TimelineEntry } from '../../api/types';
import { formatConfidence, humanize } from '../../lib/format';
import { isWithdrawn } from '../../lib/remediation';
import { triggerLabel } from '../integrations/notify';
import { actionLabel, decisionLabel, lowerWord, severityLabel, statusLabel } from './labels';
import { t, tid, tServer } from '../../i18n';

const FIELD_TEXT: Record<string, string> = {
  resolution: t('Resolution text updated'),
  description: t('Description updated'),
  tags: t('Tags updated'),
  title: t('Title changed'),
  category: t('Category changed'),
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
  pipeline: t('Detection pipeline'),
  notifications: t('Notification service'),
  remediation: t('Remediation service'),
  'ai-service': t('AI service'),
  system: t('ILIOS server'),
};

/** Who an entry came from: system actors by their service name, everyone else as recorded. */
export function actorLabel(e: Pick<TimelineEntry, 'actor_type' | 'actor_name'>): string {
  const name = e.actor_name?.trim();
  if (e.actor_type === 'system' || (!e.actor_type && name)) {
    if (!name) return t('ILIOS server');
    return SYSTEM_ACTORS[name.toLowerCase()] ?? humanize(name.replace(/@.*$/, ''));
  }
  if (e.actor_type === 'ai' && name) return t('AI model {name}', { name: name.slice(name.lastIndexOf('/') + 1) || name });
  return name || humanize(e.actor_type);
}

/** Tooltip of the actor: the full provider/model id an AI actor is shortened from. */
export function actorTitle(e: Pick<TimelineEntry, 'actor_type' | 'actor_name'>): string | undefined {
  const name = e.actor_name?.trim();
  return e.actor_type === 'ai' && name ? name : undefined;
}

const VERDICT_CODE = /\b(true_positive|false_positive|benign|needs_review)\b/g;

const words = (v: string) => v.replace(/_/g, ' ');

/** Verdict codes inside an English sentence of the server as English words ("needs_review" → "needs review"). */
export function verdictWords(text: string): string {
  return text.replace(VERDICT_CODE, words);
}

/** A verdict in the middle of a sentence, in the language of the console. */
const verdictWord = (v: string) => lowerWord(humanize(v));

/** A task of the AI in the middle of a sentence; the English words are the id's own. */
const taskWord = (task: string) => tid(`task.${task.toLowerCase().replace(/ /g, '_')}`, words(task));

const OPENED_BY = /^Incident opened by (\S+) (\S+)$/;

/** `Incident opened by rule <id>` → the source and the id of the rule the sentence names, when it is one. */
function openedByRule(e: TimelineEntry): { source: string; id: string; named: string } | null {
  if (e.kind !== 'created') return null;
  const m = OPENED_BY.exec(e.summary);
  return m ? { source: m[1]!, id: str(e.data?.rule_id) ?? m[2]!, named: m[2]! } : null;
}

/** Tooltip of an entry's text: the raw rule id when the sentence shows the rule's name instead. */
export function entryTitle(e: TimelineEntry, ctx?: TimelineContext): string | undefined {
  const o = openedByRule(e);
  return o && ctx?.ruleNames?.get(o.id) ? t('Rule id: {id}', { id: o.id }) : undefined;
}

/** Headline of a failed AI run ("AI investigation invalid output") as a sentence. */
export function aiHeadline(head: string): string {
  const m = /^AI (\S+) (error|failed|invalid output|blocked by policy)$/i.exec(head);
  if (!m) return words(head);
  const task = taskWord(m[1]!);
  switch (m[2]!.toLowerCase()) {
    case 'error':
      return t('AI {task} error', { task });
    case 'failed':
      return t('AI {task} failed', { task });
    case 'invalid output':
      return t('AI {task} returned an unusable answer', { task });
    default:
      return t('AI {task} blocked by policy', { task });
  }
}

/** What happened to a remediation; `rejected` by its own proposer reads "withdrawn", like the Approvals page. */
function remediationHead(status: string, withdrawn = false): string {
  if (withdrawn) return t('Remediation withdrawn');
  switch (status) {
    case 'proposed':
      return t('Remediation proposed');
    case 'approved':
      return t('Remediation approved');
    case 'rejected':
      return t('Remediation rejected');
    case 'succeeded':
      return t('Remediation completed');
    case 'failed':
      return t('Remediation failed');
    case 'expired':
      return t('Remediation expired');
    case 'blocked_by_policy':
      return t('Remediation blocked by policy');
    default:
      return t('Remediation {status}', { status: lowerWord(humanize(status)) });
  }
}

const DELIVERY_WORDS: Record<string, string> = {
  sent: t('delivered'),
  queued: t('being sent'),
  failed: t('could not be delivered'),
  throttled: t('held back by the rate limit'),
  deduplicated: t('skipped as a repeat'),
};

const REMEDIATION_KINDS: ReadonlySet<string> = new Set(['remediation_proposed', 'remediation_approved', 'remediation_rejected', 'remediation_result']);

function remediationOf(e: TimelineEntry, ctx?: TimelineContext): RemediationAction | undefined {
  const id = str(e.data?.remediation_id);
  return id ? ctx?.remediations?.get(id) : undefined;
}

/** Name of the action of a remediation entry: the catalog label when known, else the humanised action type. */
function actionName(e: TimelineEntry, ctx?: TimelineContext): string {
  const r = remediationOf(e, ctx);
  const txt = str(e.data?.action_type) ?? r?.action_type;
  return txt ? actionLabel({ action_type: txt, label: r?.label ?? humanize(txt) }) : (r?.label ?? t('remediation'));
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
      return remediationHead('proposed');
    case 'remediation_approved':
      return remediationHead('approved');
    case 'remediation_rejected':
      return remediationHead('rejected', isWithdrawnEntry(full, ctx));
    case 'remediation_result': {
      if (e.data?.released === true) return t('Isolation ended');
      const st = str(e.data?.status);
      return st ? remediationHead(st) : t('Remediation result');
    }
    case 'ai_analysis':
      return t('AI analysis');
    case 'ai_verification':
      return t('AI verification');
    case 'status_change':
      return t('Status change');
    default:
      return tid(`timeline.${e.kind}`, humanize(e.kind));
  }
}

/** The answer of a computer to an order (host actions), and the end of an isolation. */
function orderSummary(e: TimelineEntry, name: string): string {
  const d = e.data ?? {};
  const raw = str(d.detail);
  const detail = raw ? tServer(raw) : '';
  if (d.released === true) return detail ? t('The isolation of the computer ended: {reason}', { reason: detail }) : t('The isolation of the computer ended');
  const v = { name, detail };
  switch (d.order_state) {
    case 'executed':
      return detail ? t('Carried out by the computer: {name} ({detail})', v) : t('Carried out by the computer: {name}', v);
    case 'refused':
      return detail ? t('Refused by the computer: {name} ({detail})', v) : t('Refused by the computer: {name}', v);
    case 'expired':
      return detail ? t('No answer from the computer in time: {name} ({detail})', v) : t('No answer from the computer in time: {name}', v);
    default:
      return detail ? t('The computer could not carry it out: {name} ({detail})', v) : t('The computer could not carry it out: {name}', v);
  }
}

function remediationSummary(e: TimelineEntry, ctx?: TimelineContext): string {
  const d = e.data ?? {};
  const name = actionName(e, ctx);
  switch (e.kind) {
    case 'remediation_proposed': {
      if (str(d.status) === 'blocked_by_policy') return `${remediationHead('blocked_by_policy')}: ${name}`;
      return `${e.actor_type === 'ai' ? t('AI proposed remediation') : remediationHead('proposed')}: ${name} (${t('awaiting approval')})`;
    }
    case 'remediation_approved': {
      const how = d.executor === 'server' ? t('executing on the server') : d.executor === 'manual' ? t('manual task for an operator') : d.executor === 'agent' ? t('the order waits for the computer') : null;
      return `${remediationHead('approved')}: ${name}${how ? ` (${how})` : ''}`;
    }
    case 'remediation_rejected':
      return `${remediationHead('rejected', isWithdrawnEntry(e, ctx))}: ${name}`;
    case 'remediation_result': {
      const st = str(d.status);
      if (d.released === true || str(d.order_state)) return orderSummary(e, name);
      if (st === 'expired') return t('Remediation expired without a decision: {name}', { name });
      const res = d.result && typeof d.result === 'object' ? (d.result as Record<string, unknown>) : {};
      const bySystem = d.executed_by_system === true || res.executed_by_system === true;
      const who = bySystem ? t('executed by the server') : e.actor_name ? t('reported by {name}', { name: e.actor_name }) : null;
      const summary = `${st ? remediationHead(st) : t('Remediation result recorded')}: ${name}${who ? ` (${who})` : ''}`;
      const error = st === 'failed' ? str(res.error) : null;
      return error ? t('{summary} — {error}', { summary, error }) : summary;
    }
    default:
      return e.summary;
  }
}

function notificationSummary(e: TimelineEntry): string {
  const d = e.data ?? {};
  const trigger = str(d.trigger) ?? /^Notification (\S+):/.exec(e.summary)?.[1];
  const name = trigger ? triggerLabel(trigger) : null;
  const list = Array.isArray(d.deliveries) ? d.deliveries : [];
  const parts = list.flatMap((x) => {
    if (!x || typeof x !== 'object') return [];
    const r = x as Record<string, unknown>;
    const ch = str(r.channel);
    if (!ch) return [];
    const st = str(r.status);
    return [st ? `${ch} (${DELIVERY_WORDS[st] ?? lowerWord(humanize(st))})` : ch];
  });
  const deliveries = parts.join(', ');
  if (name) return deliveries ? t('Notification: {trigger} — {deliveries}', { trigger: name, deliveries }) : t('Notification: {trigger}', { trigger: name });
  return deliveries ? t('Notification sent — {deliveries}', { deliveries }) : t('Notification sent');
}

/**
 * AI entries say "AI investigation: true positive (confidence 0.75) by <model>" or "AI incident_analysis failed: …":
 * those are taken apart and said in the language of the console, a raw error stays after the colon. Any other text of
 * the server is shown as it is, with ids and the confidence as English words like everywhere else.
 */
function aiSummary(summary: string): string {
  const done = /^AI (\S+): (true.positive|false.positive|benign|needs.review) \(confidence (\d*\.?\d+)\) by (.+)$/.exec(summary);
  if (done) {
    const [, task, verdict, confidence, model] = done;
    return t('AI {task}: {verdict} ({confidence} confidence) by {model}', {
      task: taskWord(task!),
      verdict: verdictWord(verdict!.replace(/ /g, '_')),
      confidence: formatConfidence(Number(confidence)),
      model: model!,
    });
  }
  const known = tServer(summary);
  if (known !== summary) return known;
  const i = summary.indexOf(':');
  const head = aiHeadline(i < 0 ? summary : summary.slice(0, i));
  const rest = i < 0 ? '' : summary.slice(i);
  return verdictWords(head + rest.replace(/\(confidence (\d*\.?\d+)\)/g, (_, v: string) => '(' + formatConfidence(Number(v)) + ' confidence)'));
}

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
  const agree = (verdict: string) => t('Verifier agrees: {verdict}.', { verdict: verdictWord(verdict) });
  const disagree = (first: string, second: string) => t('Verifier disagrees: analysis said {first}, verifier says {second}.', { first: verdictWord(first), second: verdictWord(second) });
  if (agrees === true && (verifier ?? primary)) return agree((verifier ?? primary)!);
  if (agrees === false && primary && verifier) return disagree(primary, verifier);
  const m = /^AI verification(?: by [^:]+)?:\s*(?:verified|disputed)\s*\(([\s\S]*)\)\s*$/i.exec(e.summary);
  if (!m) return null;
  const inner = (m[1] ?? '').replace(/\s+—\s+verifier verdict\s+[^—()]*$/i, '').trim();
  const same = /^Verifier agrees with verdict (\S+?)\.?$/i.exec(inner);
  if (same) return agree(same[1]!);
  const other = /^Verifier disagrees: primary verdict (\S+?), verifier verdict (\S+?)\.?$/i.exec(inner);
  if (other) return disagree(other[1]!, other[2]!);
  const stated = /^Verifier stated agreement but returned verdict (\S+) \(primary: (\S+?)\)/i.exec(inner);
  if (stated) return disagree(stated[2]!, stated[1]!);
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
    case 'comment':
      // a person's words: never matched against the server's sentences
      return e.summary || kindLabel(e, ctx);
    case 'created': {
      const o = openedByRule(e);
      if (!o) return e.summary ? tServer(e.summary) : kindLabel(e, ctx);
      const name = ctx?.ruleNames?.get(o.id) ?? o.named;
      return o.source === 'rule' ? t('Incident opened by rule {name}', { name }) : t('Incident opened by {source} {name}', { source: tid(`word.${o.source}`, o.source), name });
    }
    case 'decision': {
      const v = str(d.decision) ?? /^Decision: (\S+)/.exec(e.summary)?.[1];
      return v ? t('Decision: {decision}', { decision: decisionLabel(v) }) : e.summary;
    }
    case 'status_change': {
      const m = /^Status changed from (\S+) to (\S+)/.exec(e.summary);
      const from = str(d.from) ?? m?.[1];
      const to = str(d.to) ?? m?.[2];
      return from && to ? t('Status changed: {from} → {to}', { from: statusLabel(from), to: statusLabel(to) }) : e.summary;
    }
    case 'severity_change': {
      const m = /^Severity changed from (\S+) to (\S+)/.exec(e.summary);
      const from = str(d.from) ?? m?.[1];
      const to = str(d.to) ?? m?.[2];
      if (!from || !to) return e.summary;
      const change = { from: severityLabel(from), to: severityLabel(to) };
      return / by merge$/.test(e.summary) ? t('Severity changed: {from} → {to} (by merge)', change) : t('Severity changed: {from} → {to}', change);
    }
    case 'field_change': {
      const f = str(d.field) ?? /^(\w+) changed$/.exec(e.summary)?.[1];
      return f ? (FIELD_TEXT[f] ?? t('{field} changed', { field: humanize(f) })) : e.summary;
    }
    default:
      // kinds this version does not know: the server's text, or the humanised kind
      return e.summary ? tServer(e.summary) : kindLabel(e, ctx);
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
