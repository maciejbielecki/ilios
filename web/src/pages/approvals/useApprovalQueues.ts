// The two work queues of the Approvals page. The query keys are the ones the
// sidebar badge uses (`/remediations` with these exact params), so the cache is
// shared and a decision updates the badge at once.

import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { ListResponse, RemediationAction } from '../../api/types';
import { isOpenManualTask } from '../../lib/remediation';

export function useApprovalQueues() {
  const proposed = useApiQuery<ListResponse<RemediationAction>>('/remediations', { status: 'proposed', limit: 200 });
  const approved = useApiQuery<ListResponse<RemediationAction>>('/remediations', { status: 'approved', limit: 200 });
  const waiting = asItems(proposed.data);
  const tasks = asItems(approved.data).filter(isOpenManualTask);
  return { proposed, approved, waiting, tasks };
}
