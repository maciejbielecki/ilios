// Human-readable labels shared by the Resolve dialog, the timeline and the activity list, so that a
// decision or status reads the same everywhere (and like the status badges: `humanize(status)`).

import type { DecisionKind, Incident, RemediationAction } from '../../api/types';
import { humanize } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { t, tid } from '../../i18n';

/** A label in the middle of a sentence: in small letters, but an abbreviation (AI) stays as it is. */
export function lowerWord(s: string): string {
  return s.length > 1 && s === s.toUpperCase() ? s : s.toLowerCase();
}

/** Name of a remediation action: the catalog label of the server, or our name for the action type. */
export function actionLabel(a: Pick<RemediationAction, 'action_type' | 'label'>): string {
  return tid(`action.${a.action_type}`, a.label ?? a.action_type);
}

/** "High" risk of an action (in Polish another gender than a severity). */
export function riskLabel(risk: string): string {
  return tid(`risk.${risk.toLowerCase()}`, humanize(risk));
}

export type ResolveOutcome = Exclude<DecisionKind, 'escalate'>;

export const OUTCOMES: { value: ResolveOutcome; label: string; help: string }[] = [
  { value: 'true_positive', label: t('True positive'), help: t('It was a real problem, and it has been dealt with.') },
  { value: 'false_positive', label: t('False positive'), help: t('ILIOS was wrong: what it reported did not happen.') },
  { value: 'benign', label: t('Benign (expected activity)'), help: t('It did happen, but it is normal here, for example your own backup program or your own maintenance.') },
  { value: 'accepted_risk', label: t('Accepted risk'), help: t('It is a real weakness. You know about it and decided to live with it.') },
];

/** Label of a decision value; `escalate` is the "Mark for review…" action (the server only records it). */
export function decisionLabel(d: string): string {
  if (d === 'escalate') return t('Marked for review');
  return OUTCOMES.find((o) => o.value === d)?.label ?? humanize(d);
}

export function statusLabel(s: string): string {
  return humanize(s);
}

/** Status the incident gets for each outcome. */
export const OUTCOME_STATUS: Record<ResolveOutcome, Incident['status']> = {
  true_positive: 'resolved',
  false_positive: 'false_positive',
  benign: 'closed',
  accepted_risk: 'closed',
};

/** Outcomes that are compatible with ending in the given status (the Status select picked it). */
export function outcomesForStatus(status: Incident['status']): typeof OUTCOMES {
  return OUTCOMES.filter((o) => OUTCOME_STATUS[o.value] === status);
}

/** Statuses an incident leaves through Reopen. */
export const TERMINAL_STATUSES: readonly string[] = ['resolved', 'closed', 'false_positive'];

export function severityLabel(s: string): string {
  return SEVERITY_LABEL[normalizeSeverity(s)] ?? humanize(s);
}

/** True when the incident was closed by a merge (`resolution = "Merged into INC-…"`). */
export function isMerged(inc: Pick<Incident, 'status' | 'resolution'>): boolean {
  return inc.status === 'closed' && (inc.resolution ?? '').startsWith('Merged into ');
}

/** Outcomes after which "Don't alert again" is offered: the same thing would come back and is not a problem. */
export function offersQuiet(outcome: ResolveOutcome): boolean {
  return outcome === 'false_positive' || outcome === 'benign';
}
