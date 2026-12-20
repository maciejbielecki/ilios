// Rows for the Approvals page tests, derived from the captured incident fixtures.

import type { RemediationAction } from '../../../api/types';
import { remApprovedManual, remProposedManual, remServerSucceeded } from '../incidents';

/** A proposal made by the signed-in test user (id of the harness user). */
export const ownProposal: RemediationAction = {
  ...remProposedManual,
  id: '01a28572-1b0e-733d-98f3-000000000001',
  proposed_by_type: 'user',
  proposed_by: '00000000-0000-0000-0000-0000000000aa',
};

export const decidedRows: RemediationAction[] = [
  { ...remServerSucceeded },
  { ...remApprovedManual, id: '01a28572-1b0e-733d-98f3-000000000002', executor: 'server', status: 'succeeded' },
];

/** A proposal its author took back: rejected by the user who proposed it. */
export const withdrawnRow: RemediationAction = {
  ...ownProposal,
  id: '01a28572-1b0e-733d-98f3-000000000003',
  status: 'rejected',
  decided_by: ownProposal.proposed_by,
  decided_by_name: 'admin',
  decided_at: '2026-12-17T19:30:00Z',
};
