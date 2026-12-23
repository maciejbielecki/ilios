// Where is this incident in its life, and what is the next thing to do?
// A pure function of the incident, its timeline and its remediation actions; the component turns the
// result into a `Lifecycle` stepper with buttons. Nothing is invented: every state and caption comes from a
// field the API returns (status, ai_status, latest_analysis, decision / status_change entries, action statuses).

import type { Incident, RemediationAction, TimelineEntry } from '../../api/types';
import { formatConfidence, humanize } from '../../lib/format';
import { sentenceDate, sentenceRelative } from './dates';
import { decisionLabel, isMerged, lowerWord, statusLabel, TERMINAL_STATUSES } from './labels';
import { t, tn, tServer } from '../../i18n';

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

/** What the AI thinks and what to do about it, one sentence pair per verdict. */
function aiOpinion(verdict: string): string {
  switch (verdict) {
    case 'true_positive':
      return t('The AI thinks this is a real threat. Decide what this is.');
    case 'false_positive':
      return t('The AI thinks this is a false alarm. Decide what this is.');
    case 'benign':
      return t('The AI thinks this looks like expected activity. Decide what this is.');
    case 'needs_review':
      return t('The AI thinks this needs review. Decide what this is.');
    default:
      return t('The AI thinks this {verdict}. Decide what this is.', { verdict: lowerWord(humanize(verdict)) });
  }
}

/** Caption of the analysis: "AI: needs review (75%), verified". */
function aiCaption(verdict: string | null, confidence: number | null | undefined, verified: boolean): string {
  const word = verdict ? lowerWord(humanize(verdict)) : t('analysed');
  const result = typeof confidence === 'number' ? `${word} (${formatConfidence(confidence)})` : word;
  return verified ? t('AI: {result}, verified', { result }) : t('AI: {result}', { result });
}

function actorOf(e: TimelineEntry): string {
  return e.actor_type === 'system' ? t('the server') : e.actor_name || humanize(e.actor_type);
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
  const when = sentenceRelative(inc.created_at, now);
  if (inc.source === 'manual') return t('Opened by hand · {when}', { when });
  if (inc.source === 'rule') {
    const name = inc.rule?.name ?? inc.rule_id;
    return name ? t('Rule {name} · {when}', { name, when }) : t('By a rule · {when}', { when });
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
  const analyst = inc.assignee_name;
  const primary = input.analysis !== undefined ? input.analysis : inc.latest_analysis;
  const verdict = primary?.verdict ?? null;
  let analysed: StepModel;
  if (aiOk) {
    const caption = ai === 'disputed' ? t('AI and verifier disagree') : aiCaption(verdict, primary?.confidence, ai === 'verified');
    analysed = { id: 'analysed', label: t('Analysed'), state: 'done', caption };
  } else if (ai === 'pending') {
    analysed = { id: 'analysed', label: t('Analysed'), state: decided ? 'skipped' : 'current', caption: decided ? t('AI did not finish') : t('AI is analysing') };
  } else if (ai === 'failed') {
    analysed = analystInvolved
      ? { id: 'analysed', label: t('Analysed'), state: 'done', caption: analyst ? t('by {name} (AI failed)', { name: analyst }) : t('by an analyst (AI failed)') }
      : decided
        ? { id: 'analysed', label: t('Analysed'), state: 'skipped', caption: t('AI analysis failed') }
        : { id: 'analysed', label: t('Analysed'), state: 'failed', caption: t('AI analysis failed') };
  } else if (analystInvolved) {
    analysed = { id: 'analysed', label: t('Analysed'), state: 'done', caption: analyst ? t('by {name}', { name: analyst }) : t('by an analyst') };
  } else {
    analysed = { id: 'analysed', label: t('Analysed'), state: 'skipped', caption: ai === 'skipped' ? t('AI analysis is off') : t('No AI analysis') };
  }

  // ---- decision -----------------------------------------------------------------------------------
  let decision: StepModel;
  if (merged) {
    decision = { id: 'decision', label: t('Decision'), state: 'skipped', caption: t('Merged into another incident') };
  } else if (outcome) {
    const v = decisionOf(outcome)!;
    decision = { id: 'decision', label: t('Decision'), state: 'done', caption: `${decisionLabel(v)} · ${actorOf(outcome)}, ${sentenceRelative(outcome.ts, now)}` };
  } else if (terminal) {
    decision = { id: 'decision', label: t('Decision'), state: 'done', caption: t('Marked {status}', { status: lowerWord(statusLabel(inc.status)) }) };
  } else if (escalation) {
    decision = { id: 'decision', label: t('Decision'), state: 'upcoming', caption: t('Marked for review · {who}, {when}', { who: actorOf(escalation), when: sentenceRelative(escalation.ts, now) }) };
  } else {
    decision = { id: 'decision', label: t('Decision'), state: 'upcoming', caption: reopen ? t('Reopened: decide again') : t('Not decided yet') };
  }

  // ---- response -----------------------------------------------------------------------------------
  const c = countActions(input);
  let response: StepModel;
  let responseActive: 'approvals' | 'running' | null = null;
  if (merged) {
    response = { id: 'response', label: t('Response'), state: 'skipped', caption: t('Moved to the target incident') };
  } else if (c.failed + c.blocked > 0) {
    const parts = [c.failed ? tn(c.failed, '{n} action failed', '{n} actions failed') : '', c.blocked ? tn(c.blocked, '{n} blocked by policy', '{n} blocked by policy') : ''].filter(Boolean);
    response = { id: 'response', label: t('Response'), state: 'failed', caption: parts.join(', ') };
  } else if (c.proposed + c.tasks > 0) {
    responseActive = 'approvals';
    const parts = [c.proposed ? tn(c.proposed, '{n} to approve', '{n} to approve') : '', c.tasks ? tn(c.tasks, '{n} task to complete', '{n} tasks to complete') : ''].filter(Boolean);
    response = { id: 'response', label: t('Response'), state: 'upcoming', caption: parts.join(', ') };
  } else if (c.running > 0) {
    responseActive = 'running';
    response = { id: 'response', label: t('Response'), state: 'upcoming', caption: tn(c.running, '{n} action running', '{n} actions running') };
  } else if (c.done > 0) {
    response = { id: 'response', label: t('Response'), state: 'done', caption: tn(c.done, '{n} action executed', '{n} actions executed') };
  } else if (c.other > 0) {
    response = { id: 'response', label: t('Response'), state: 'skipped', caption: t('Proposed actions were not carried out') };
  } else {
    response = { id: 'response', label: t('Response'), state: decided ? 'skipped' : 'upcoming', caption: decided ? t('No actions needed') : t('None proposed yet') };
  }

  // ---- resolved -----------------------------------------------------------------------------------
  let resolved: StepModel;
  if (merged) {
    resolved = { id: 'resolved', label: t('Resolved'), state: 'done', caption: tServer(inc.resolution) };
  } else if (terminal) {
    resolved = { id: 'resolved', label: t('Resolved'), state: 'done', caption: `${statusLabel(inc.status)} · ${sentenceRelative(inc.resolved_at ?? inc.closed_at, now)}` };
  } else {
    resolved = { id: 'resolved', label: t('Resolved'), state: 'upcoming' };
  }

  const detected: StepModel = { id: 'detected', label: t('Detected'), state: 'done', caption: detectedCaption(inc, now) };
  const steps = [detected, analysed, decision, response, resolved];

  // ---- which step is current ----------------------------------------------------------------------
  let focus: Focus | null = null;
  const also: AlsoNeeds[] = [];
  const need = (kind: AlsoNeeds['kind'], text: string) => also.push({ kind, text });
  const approvalsText = () =>
    [
      c.proposed ? tn(c.proposed, '{n} action waits for approval.', '{n} actions wait for approval.') : '',
      c.tasks ? tn(c.tasks, '{n} manual task is approved; record its outcome once it is done.', '{n} manual tasks are approved; record their outcome once they are done.') : '',
    ]
      .filter(Boolean)
      .join(' ');

  if (!merged) {
    if (analysed.state === 'current') {
      focus = { step: 'analysed', kind: 'ai-running', text: t('The AI is analysing this incident. You do not have to wait for it: the evidence below is enough to decide.'), decide: false };
    } else if (analysed.state === 'failed') {
      focus = {
        step: 'analysed',
        kind: 'ai-failed',
        text: t('The AI analysis failed. Run it again from the AI analysis panel, or read the evidence and decide yourself.'),
        decide: true,
      };
      decision.state = 'current';
    } else if (!decided) {
      decision.state = 'current';
      let text: string;
      if (reopen) text = t('Reopened by {who}, {when}. The earlier decision no longer stands: decide what this is.', { who: actorOf(reopen), when: sentenceRelative(reopen.ts, now) });
      else if (escalation) text = t('Marked for review by {who}, {when}. It still needs a decision: decide what this is.', { who: actorOf(escalation), when: sentenceRelative(escalation.ts, now) });
      else if (ai === 'disputed') text = t('The AI and its verifier disagree about this incident. Read the evidence and decide what this is.');
      else if (aiOk && verdict) text = aiOpinion(verdict);
      else text = t('Nobody has decided what this is yet. Read the story and the evidence below, then decide.');
      focus = { step: 'decision', kind: reopen ? 'redecide' : escalation ? 'escalated' : 'decide', text, decide: true };
    } else if (responseActive === 'approvals') {
      response.state = 'current';
      focus = { step: 'response', kind: 'approvals', text: approvalsText(), decide: false };
    } else if (responseActive === 'running') {
      response.state = 'current';
      focus = { step: 'response', kind: 'actions-running', text: tn(c.running, '{n} action is being carried out. The result appears here when it is verified.', '{n} actions are being carried out. The result appears here when it is verified.'), decide: false };
    } else if (response.state === 'failed') {
      focus = { step: 'response', kind: 'actions-failed', text: `${response.caption}. ${t('Read why in the Remediation panel, then propose another step or decide it is not needed.')}`, decide: false };
    } else if (!terminal) {
      resolved.state = 'current';
      focus = { step: 'resolved', kind: 'finish', text: t('Everything is decided and done. Close the incident with Resolve… when you are satisfied.'), decide: true };
    }
    // everything else that needs the operator, when the focus is on an earlier step
    if (focus && focus.step !== 'response') {
      if (responseActive === 'approvals') need('approvals', t('Also: {what}', { what: approvalsText() }));
      if (response.state === 'failed') need('actions-failed', t('Also: {what}', { what: `${response.caption}.` }));
    }
    // a closed incident with leftovers: say so on the response step
    if (!focus && terminal) {
      if (responseActive === 'approvals') {
        response.state = 'current';
        focus = { step: 'response', kind: 'approvals', text: `${approvalsText()} ${t('The incident itself is closed.')}`, decide: false };
      } else if (response.state === 'failed') {
        focus = { step: 'response', kind: 'actions-failed', text: `${response.caption}. ${t('The incident is closed; check that nothing was left half done.')}`, decide: false };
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
  if (merged) closedNote = `${tServer(inc.resolution)}. ${t('Continue there; nothing more is needed here.')}`;
  else if (terminal) {
    const when = sentenceDate(inc.resolved_at ?? inc.closed_at, now);
    // the label without its explanation in brackets
    const as = outcome ? lowerWord(decisionLabel(decisionOf(outcome)!).replace(/ \(.*\)$/, '')) : null;
    if (inc.status === 'false_positive') closedNote = t('Marked as a false positive on {when}. Reopen it if the activity returns.', { when });
    else if (inc.status === 'resolved') closedNote = as ? t('Resolved as {outcome} on {when}. Reopen it if the activity returns.', { outcome: as, when }) : t('Resolved on {when}. Reopen it if the activity returns.', { when });
    else closedNote = as ? t('Closed as {outcome} on {when}. Reopen it if the activity returns.', { outcome: as, when }) : t('Closed on {when}. Reopen it if the activity returns.', { when });
  }

  return { steps, focus, alsoNeeds: also, reopened: !!reopen, closedNote };
}
