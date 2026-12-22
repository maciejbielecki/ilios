// Where is this incident in its life, and what is the next thing to do?
// A pure function of the incident, its timeline and its remediation actions; the component turns the
// result into a `Lifecycle` stepper with buttons. Nothing is invented: every state and caption comes from a
// field the API returns (status, ai_status, latest_analysis, decision / status_change entries, action statuses).

import type { Incident, RemediationAction, TimelineEntry } from '../../api/types';
import { formatConfidence, humanize } from '../../lib/format';
import { dateEn, relativeEn as formatRelative } from './dates';
import { decisionLabel, isMerged, statusLabel, TERMINAL_STATUSES } from './labels';

export type StepId = 'detected' | 'analysed' | 'decision' | 'response' | 'resolved';
export type StepState = 'done' | 'current' | 'upcoming' | 'skipped' | 'failed';

export interface StepModel {
  id: StepId;
  label: string;
  state: StepState;
  caption?: string;
}

/** What the "next" slot of the focused step offers. The component adds the buttons. */
export type FocusKind = 'ai-running' | 'ai-failed' | 'decide' | 'redecide' | 'escalated' | 'approvals' | 'actions-running' | 'actions-failed' | 'finish';

export interface Focus {
  step: StepId;
  kind: FocusKind;
  /** A sentence: what is going on and what to do. */
  text: string;
  /** Offer Resolve… / Mark for review… (the decision buttons of the header). */
  decide: boolean;
}

/** Something else that needs attention while the focus is on an earlier step. */
export interface AlsoNeeds {
  kind: 'approvals' | 'actions-failed';
  text: string;
}

export interface LifecycleModel {
  steps: StepModel[];
  focus: Focus | null;
  alsoNeeds: AlsoNeeds[];
  reopened: boolean;
  /** For a finished incident: what state it is in and what could still be done. */
  closedNote: string | null;
}

export type LifecycleIncident = Pick<
  Incident,
  'status' | 'source' | 'created_at' | 'resolved_at' | 'closed_at' | 'resolution' | 'assignee_id' | 'assignee_name' | 'ai_status' | 'latest_analysis' | 'rule' | 'rule_id' | 'counters'
>;

export type LifecycleAction = Pick<RemediationAction, 'status' | 'executor'>;

export interface LifecycleInput {
  incident: LifecycleIncident;
  /** `null` while the timeline is not loaded (decisions are then unknown). */
  timeline: readonly TimelineEntry[] | null;
  /** `null` when the actions are not known (not loaded, or the user may not read them): the counters are used. */
  actions: readonly LifecycleAction[] | null;
  /**
   * The analysis the AI panel shows (the primary one, not a verification), when it is known. Its verdict and
   * confidence are the ones the stepper quotes, so both places always show the same number.
   */
  analysis?: { verdict: string | null; confidence: number | null } | null;
  now?: number;
}

const isTerminal = (status: string) => TERMINAL_STATUSES.includes(status);
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);

function byTime(a: TimelineEntry, b: TimelineEntry): number {
  return Date.parse(a.ts) - Date.parse(b.ts) || a.id - b.id;
}

function decisionOf(e: TimelineEntry): string | null {
  return str(e.data?.decision) ?? /^Decision: (\S+)/.exec(e.summary)?.[1] ?? null;
}

/** `[from, to]` of a status change entry. */
function statusChangeOf(e: TimelineEntry): [string, string] | null {
  const m = /^Status changed from (\S+) to (\S+)/.exec(e.summary);
  const from = str(e.data?.from) ?? m?.[1];
  const to = str(e.data?.to) ?? m?.[2];
  return from && to ? [from, to] : null;
}

/** The latest entry that took the incident out of a closed state, if it is open again. */
function reopening(entries: readonly TimelineEntry[], status: string): TimelineEntry | null {
  if (isTerminal(status)) return null;
  let last: TimelineEntry | null = null;
  for (const e of entries) {
    if (e.kind !== 'status_change') continue;
    const c = statusChangeOf(e);
    if (c && isTerminal(c[0]) && !isTerminal(c[1])) last = e;
  }
  return last;
}

const VERDICT_PHRASE: Record<string, string> = {
  true_positive: 'is a real threat',
  false_positive: 'is a false alarm',
  benign: 'looks like expected activity',
  needs_review: 'needs review',
};

function actorOf(e: TimelineEntry): string {
  return e.actor_type === 'system' ? 'the server' : e.actor_name || humanize(e.actor_type);
}

interface Counts {
  proposed: number;
  tasks: number;
  running: number;
  failed: number;
  blocked: number;
  done: number;
  other: number;
  total: number;
}

function countActions(input: LifecycleInput): Counts {
  const c: Counts = { proposed: 0, tasks: 0, running: 0, failed: 0, blocked: 0, done: 0, other: 0, total: 0 };
  if (input.actions) {
    for (const a of input.actions) {
      c.total++;
      if (a.status === 'proposed') c.proposed++;
      else if (a.status === 'approved' && a.executor === 'manual') c.tasks++;
      else if (a.status === 'approved' || a.status === 'executing') c.running++;
      else if (a.status === 'failed') c.failed++;
      else if (a.status === 'blocked_by_policy') c.blocked++;
      else if (a.status === 'succeeded') c.done++;
      else c.other++; // rejected, expired
    }
    return c;
  }
  // only the counters of the incident: how many are still open is known, not in which state
  const k = input.incident.counters;
  c.total = k?.remediations ?? 0;
  c.proposed = k?.remediations_open ?? 0;
  c.done = Math.max(0, c.total - c.proposed);
  return c;
}

function detectedCaption(inc: LifecycleIncident, now: number): string {
  const when = formatRelative(inc.created_at, now);
  if (inc.source === 'manual') return `Opened by hand · ${when}`;
  if (inc.source === 'rule') {
    const name = inc.rule?.name ?? inc.rule_id;
    return name ? `Rule ${name} · ${when}` : `By a rule · ${when}`;
  }
  return `${humanize(inc.source)} · ${when}`;
}

export function buildLifecycle(input: LifecycleInput): LifecycleModel {
  const inc = input.incident;
  const now = input.now ?? Date.now();
  const entries = input.timeline ? [...input.timeline].sort(byTime) : [];
  const merged = isMerged(inc);
  const terminal = isTerminal(inc.status);
  const reopen = reopening(entries, inc.status);
  const reopenedAt = reopen ? Date.parse(reopen.ts) : -Infinity;

  // decisions that still stand: after a reopening the earlier ones no longer do
  const standing = entries.filter((e) => e.kind === 'decision' && Date.parse(e.ts) >= reopenedAt);
  const outcome = [...standing].reverse().find((e) => decisionOf(e) !== 'escalate' && decisionOf(e) !== null) ?? null;
  const escalation = [...standing].reverse().find((e) => decisionOf(e) === 'escalate') ?? null;
  const decided = !!outcome || terminal;

  // ---- analysed -----------------------------------------------------------------------------------
  const ai = inc.ai_status;
  const aiOk = ai === 'analyzed' || ai === 'verified' || ai === 'disputed';
  const analystInvolved =
    !!inc.assignee_id || inc.status === 'investigating' || inc.status === 'contained' || entries.some((e) => e.kind === 'comment' && e.actor_type === 'user');
  const analystName = inc.assignee_name ? `by ${inc.assignee_name}` : 'by an analyst';
  const primary = input.analysis !== undefined ? input.analysis : inc.latest_analysis;
  const verdict = primary?.verdict ?? null;
  let analysed: StepModel;
  if (aiOk) {
    const v = verdict ? humanize(verdict).toLowerCase() : 'analysed';
    const conf = primary?.confidence;
    const caption = ai === 'disputed' ? 'AI and verifier disagree' : `AI: ${v}${typeof conf === 'number' ? ` (${formatConfidence(conf)})` : ''}${ai === 'verified' ? ', verified' : ''}`;
    analysed = { id: 'analysed', label: 'Analysed', state: 'done', caption };
  } else if (ai === 'pending') {
    analysed = { id: 'analysed', label: 'Analysed', state: decided ? 'skipped' : 'current', caption: decided ? 'AI did not finish' : 'AI is analysing' };
  } else if (ai === 'failed') {
    analysed = analystInvolved
      ? { id: 'analysed', label: 'Analysed', state: 'done', caption: `${analystName} (AI failed)` }
      : decided
        ? { id: 'analysed', label: 'Analysed', state: 'skipped', caption: 'AI analysis failed' }
        : { id: 'analysed', label: 'Analysed', state: 'failed', caption: 'AI analysis failed' };
  } else if (analystInvolved) {
    analysed = { id: 'analysed', label: 'Analysed', state: 'done', caption: analystName };
  } else {
    analysed = { id: 'analysed', label: 'Analysed', state: 'skipped', caption: ai === 'skipped' ? 'AI analysis is off' : 'No AI analysis' };
  }

  // ---- decision -----------------------------------------------------------------------------------
  let decision: StepModel;
  if (merged) {
    decision = { id: 'decision', label: 'Decision', state: 'skipped', caption: 'Merged into another incident' };
  } else if (outcome) {
    const v = decisionOf(outcome)!;
    decision = { id: 'decision', label: 'Decision', state: 'done', caption: `${decisionLabel(v)} · ${actorOf(outcome)}, ${formatRelative(outcome.ts, now)}` };
  } else if (terminal) {
    decision = { id: 'decision', label: 'Decision', state: 'done', caption: `Marked ${statusLabel(inc.status).toLowerCase()}` };
  } else if (escalation) {
    decision = { id: 'decision', label: 'Decision', state: 'upcoming', caption: `Marked for review · ${actorOf(escalation)}, ${formatRelative(escalation.ts, now)}` };
  } else {
    decision = { id: 'decision', label: 'Decision', state: 'upcoming', caption: reopen ? 'Reopened: decide again' : 'Not decided yet' };
  }

  // ---- response -----------------------------------------------------------------------------------
  const c = countActions(input);
  let response: StepModel;
  let responseActive: 'approvals' | 'running' | null = null;
  if (merged) {
    response = { id: 'response', label: 'Response', state: 'skipped', caption: 'Moved to the target incident' };
  } else if (c.failed + c.blocked > 0) {
    const parts = [c.failed ? `${plural(c.failed, 'action', 'actions')} failed` : '', c.blocked ? `${c.blocked} blocked by policy` : ''].filter(Boolean);
    response = { id: 'response', label: 'Response', state: 'failed', caption: parts.join(', ') };
  } else if (c.proposed + c.tasks > 0) {
    responseActive = 'approvals';
    const parts = [c.proposed ? `${c.proposed} to approve` : '', c.tasks ? `${plural(c.tasks, 'task', 'tasks')} to complete` : ''].filter(Boolean);
    response = { id: 'response', label: 'Response', state: 'upcoming', caption: parts.join(', ') };
  } else if (c.running > 0) {
    responseActive = 'running';
    response = { id: 'response', label: 'Response', state: 'upcoming', caption: `${plural(c.running, 'action', 'actions')} running` };
  } else if (c.done > 0) {
    response = { id: 'response', label: 'Response', state: 'done', caption: `${plural(c.done, 'action', 'actions')} executed` };
  } else if (c.other > 0) {
    response = { id: 'response', label: 'Response', state: 'skipped', caption: 'Proposed actions were not carried out' };
  } else {
    response = { id: 'response', label: 'Response', state: decided ? 'skipped' : 'upcoming', caption: decided ? 'No actions needed' : 'None proposed yet' };
  }

  // ---- resolved -----------------------------------------------------------------------------------
  let resolved: StepModel;
  if (merged) {
    resolved = { id: 'resolved', label: 'Resolved', state: 'done', caption: inc.resolution };
  } else if (terminal) {
    resolved = { id: 'resolved', label: 'Resolved', state: 'done', caption: `${statusLabel(inc.status)} · ${formatRelative(inc.resolved_at ?? inc.closed_at, now)}` };
  } else {
    resolved = { id: 'resolved', label: 'Resolved', state: 'upcoming' };
  }

  const detected: StepModel = { id: 'detected', label: 'Detected', state: 'done', caption: detectedCaption(inc, now) };
  const steps = [detected, analysed, decision, response, resolved];

  // ---- which step is current ----------------------------------------------------------------------
  let focus: Focus | null = null;
  const also: AlsoNeeds[] = [];
  const need = (kind: AlsoNeeds['kind'], text: string) => also.push({ kind, text });
  const approvalsText = () =>
    [
      c.proposed ? `${plural(c.proposed, 'action waits', 'actions wait')} for approval.` : '',
      c.tasks ? `${plural(c.tasks, 'manual task is', 'manual tasks are')} approved; record ${c.tasks === 1 ? 'its' : 'their'} outcome once ${c.tasks === 1 ? 'it is' : 'they are'} done.` : '',
    ]
      .filter(Boolean)
      .join(' ');

  if (!merged) {
    if (analysed.state === 'current') {
      focus = { step: 'analysed', kind: 'ai-running', text: 'The AI is analysing this incident. You do not have to wait for it: the evidence below is enough to decide.', decide: false };
    } else if (analysed.state === 'failed') {
      focus = {
        step: 'analysed',
        kind: 'ai-failed',
        text: 'The AI analysis failed. Run it again from the AI analysis panel, or read the evidence and decide yourself.',
        decide: true,
      };
      decision.state = 'current';
    } else if (!decided) {
      decision.state = 'current';
      let text: string;
      if (reopen) text = `Reopened by ${actorOf(reopen)}, ${formatRelative(reopen.ts, now)}. The earlier decision no longer stands: decide what this is.`;
      else if (escalation) text = `Marked for review by ${actorOf(escalation)}, ${formatRelative(escalation.ts, now)}. It still needs a decision: decide what this is.`;
      else if (ai === 'disputed') text = 'The AI and its verifier disagree about this incident. Read the evidence and decide what this is.';
      else if (aiOk && verdict) text = `The AI thinks this ${VERDICT_PHRASE[verdict] ?? humanize(verdict).toLowerCase()}. Decide what this is.`;
      else text = 'Nobody has decided what this is yet. Read the story and the evidence below, then decide.';
      focus = { step: 'decision', kind: reopen ? 'redecide' : escalation ? 'escalated' : 'decide', text, decide: true };
    } else if (responseActive === 'approvals') {
      response.state = 'current';
      focus = { step: 'response', kind: 'approvals', text: approvalsText(), decide: false };
    } else if (responseActive === 'running') {
      response.state = 'current';
      focus = { step: 'response', kind: 'actions-running', text: `${plural(c.running, 'action is', 'actions are')} being carried out. The result appears here when it is verified.`, decide: false };
    } else if (response.state === 'failed') {
      focus = { step: 'response', kind: 'actions-failed', text: `${response.caption ?? 'An action failed'}. Read why in the Remediation panel, then propose another step or decide it is not needed.`, decide: false };
    } else if (!terminal) {
      resolved.state = 'current';
      focus = { step: 'resolved', kind: 'finish', text: 'Everything is decided and done. Close the incident with Resolve… when you are satisfied.', decide: true };
    }
    // everything else that needs the operator, when the focus is on an earlier step
    if (focus && focus.step !== 'response') {
      if (responseActive === 'approvals') need('approvals', `Also: ${approvalsText()}`);
      if (response.state === 'failed') need('actions-failed', `Also: ${response.caption}.`);
    }
    // a closed incident with leftovers: say so on the response step
    if (!focus && terminal) {
      if (responseActive === 'approvals') {
        response.state = 'current';
        focus = { step: 'response', kind: 'approvals', text: `${approvalsText()} The incident itself is closed.`, decide: false };
      } else if (response.state === 'failed') {
        focus = { step: 'response', kind: 'actions-failed', text: `${response.caption}. The incident is closed; check that nothing was left half done.`, decide: false };
      }
    }
  }

  // at most one current step: the earliest keeps it
  let seen = false;
  for (const s of steps) {
    if (s.state !== 'current') continue;
    if (seen) s.state = 'upcoming';
    seen = true;
  }

  let closedNote: string | null = null;
  if (merged) closedNote = `${inc.resolution}. Continue there; nothing more is needed here.`;
  else if (terminal) {
    const when = dateEn(inc.resolved_at ?? inc.closed_at, now);
    const how = outcome ? decisionLabel(decisionOf(outcome)!).toLowerCase() : null;
    const head =
      inc.status === 'false_positive' ? `Marked as a false positive on ${when}`
      : `${statusLabel(inc.status)}${how ? ` as ${how.replace(/ \(.*\)$/, '')}` : ''} on ${when}`;
    closedNote = `${head}. Reopen it if the activity returns.`;
  }

  return { steps, focus, alsoNeeds: also, reopened: !!reopen, closedNote };
}
