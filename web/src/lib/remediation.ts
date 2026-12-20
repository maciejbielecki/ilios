// Pure remediation helpers that the app shell and overview need without pulling
// in the (lazily loaded) incident remediation panel.

import type { RemediationAction } from '../api/types';

/** Manual task waiting for the operator's outcome. */
export function isOpenManualTask(r: RemediationAction): boolean {
  return r.status === 'approved' && r.executor === 'manual';
}

/**
 * A proposal its own author took back: the server stores it as `rejected`, decided by the proposer
 * (a user, so AI and rule proposals can never be withdrawn).
 */
export function isWithdrawn(r: Pick<RemediationAction, 'status' | 'proposed_by_type' | 'proposed_by' | 'decided_by'>): boolean {
  return r.status === 'rejected' && r.proposed_by_type === 'user' && !!r.proposed_by && r.proposed_by === r.decided_by;
}
