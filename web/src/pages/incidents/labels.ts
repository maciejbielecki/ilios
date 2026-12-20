// Human-readable labels shared by the Resolve dialog, the timeline and the activity list, so that a
// decision or status reads the same everywhere (and like the status badges: `humanize(status)`).

import type { DecisionKind, Incident } from '../../api/types';
import { humanize } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';

export type ResolveOutcome = Exclude<DecisionKind, 'escalate'>;

export const OUTCOMES: { value: ResolveOutcome; label: string }[] = [
  { value: 'true_positive', label: 'True positive' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'benign', label: 'Benign (expected activity)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
];

/** Label of a decision value; `escalate` is the Escalate… action. */
export function decisionLabel(d: string): string {
  if (d === 'escalate') return 'Escalated';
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
export function outcomesForStatus(status: Incident['status']): { value: ResolveOutcome; label: string }[] {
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
