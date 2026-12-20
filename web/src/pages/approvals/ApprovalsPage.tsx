import '../../styles/settings.css';
import { ClipboardCheck } from 'lucide-react';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { ListResponse, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { QueryState } from '../../components/QueryState';
import { Button, Disclosure, EmptyState, PageHeader, Panel } from '../../components/ui';
import { DecisionControls, isOpenManualTask } from '../incidents/RemediationPanel';
import { RemediationQueue } from './RemediationQueue';
import { useApprovalQueues } from './useApprovalQueues';

function Count({ n }: { n: number }) {
  return <span className="approvals-count">{n}</span>;
}

/** Latest decided actions; one request, no per-row lookups. */
function RecentlyDecided() {
  const q = useApiQuery<ListResponse<RemediationAction>>('/remediations', {
    status: 'approved,rejected,succeeded,failed,expired',
    limit: 40,
  });
  const rows = asItems(q.data)
    .filter((r) => !isOpenManualTask(r))
    .sort((a, b) => (b.decided_at ?? b.updated_at).localeCompare(a.decided_at ?? a.updated_at))
    .slice(0, 20);
  return (
    <Disclosure id="approvals-recent" title="Recently decided" count={q.data ? rows.length : undefined} flush>
      <QueryState query={q}>
        {() => <RemediationQueue rows={rows} variant="decided" empty="Nothing has been decided yet." />}
      </QueryState>
    </Disclosure>
  );
}

export default function ApprovalsPage() {
  const { can } = useAuth();
  const canApprove = can('remediation:approve');
  const canRecord = can('remediation:propose');
  const { proposed, approved, waiting, tasks } = useApprovalQueues();
  const loaded = proposed.data !== undefined && approved.data !== undefined;
  const nothing = loaded && waiting.length === 0 && tasks.length === 0;

  return (
    <>
      <PageHeader
        title="Approvals"
        icon={<ClipboardCheck size={20} aria-hidden />}
        subtitle="Remediation actions that need a decision, and manual tasks whose outcome you have to record once they are done."
      />
      <div className="stack">
        {nothing ? (
          <EmptyState title="Nothing is waiting for a decision." icon={<ClipboardCheck size={22} aria-hidden />}>
            New proposals from people, rules and AI show up here, and the number appears next to Approvals in the sidebar.
          </EmptyState>
        ) : (
          <>
            <Panel flush title={<>Waiting for approval <Count n={waiting.length} /></>}>
              <QueryState query={proposed}>
                {() => (
                  <RemediationQueue
                    rows={waiting}
                    variant="proposed"
                    empty="No proposals are waiting for a decision."
                    actions={(a, open) =>
                      canApprove ? (
                        <DecisionControls r={a} onDecide={(kind) => open({ action: a, kind })} />
                      ) : (
                        <span className="faint small">Needs remediation:approve</span>
                      )
                    }
                  />
                )}
              </QueryState>
            </Panel>
            <Panel flush title={<>Manual tasks to complete <Count n={tasks.length} /></>}>
              <QueryState query={approved}>
                {() => (
                  <RemediationQueue
                    rows={tasks}
                    variant="task"
                    empty="No approved manual task is waiting for its outcome."
                    actions={(a, open) =>
                      canRecord ? (
                        <Button size="sm" icon={<ClipboardCheck size={13} />} onClick={() => open({ action: a, kind: 'outcome' })}>
                          Record outcome
                        </Button>
                      ) : (
                        <span className="faint small">Needs remediation:propose</span>
                      )
                    }
                  />
                )}
              </QueryState>
            </Panel>
          </>
        )}
        <RecentlyDecided />
      </div>
    </>
  );
}
