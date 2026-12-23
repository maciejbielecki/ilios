import '../../styles/settings.css';
import { useRef } from 'react';
import { Link, useSearchParams } from 'react-router';
import { ClipboardCheck } from 'lucide-react';
import { asItems } from '../../api/client';
import { rowsInterval } from '../../api/hostActions';
import { useApiQuery } from '../../api/hooks';
import type { ListResponse, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { QueryState } from '../../components/QueryState';
import { SPLIT_MIN_WIDTH, SplitView } from '../../components/SplitView';
import { Summary } from '../../components/Summary';
import { Button, Disclosure, EmptyState, PageHeader, Panel } from '../../components/ui';
import type { Incident } from '../../api/types';
import { IncidentLifecycle } from '../incidents/IncidentLifecycle';
import { actionLabel } from '../incidents/labels';
import { incidentSentence } from '../incidents/listModel';
import { useElementWidth } from '../../lib/useElementWidth';
import { DecisionControls, isOpenManualTask, RemediationDetail } from '../incidents/RemediationPanel';
import { useRemediationSettings } from '../incidents/remediationSettings';
import { IncidentTabs } from '../incidents/IncidentTabs';
import { actionSentence, approvalsSummary } from './approvalModel';
import { RemediationQueue } from './RemediationQueue';
import { useApprovalQueues } from './useApprovalQueues';
import { t, tServer } from '../../i18n';

const GUIDE = 'page-approvals';

/** The policy reason names a permission id; people know roles. */
export function plainPolicy(reason: string): string {
  return reason.replace(/\ba user with (?:the )?`?remediation:approve`?( permission)?/gi, 'an administrator').replace(/`?remediation:approve`?/g, 'the approval permission');
}

/** The side pane of a wide page: what the selected action is, why it needs you, and the incident it belongs to. */
function ApprovalContext({ action }: { action: RemediationAction }) {
  const inc = useApiQuery<Incident>(action.incident_id ? `/incidents/${action.incident_id}` : null, undefined, { placeholderData: undefined });
  const reason = action.policy_decision?.reason;
  return (
    <div className="stack">
      <p className="approval-sentence" style={{ margin: 0 }}>{actionSentence(action)}.</p>
      {action.rationale ? <p className="muted" style={{ margin: 0 }}>{t('Why: {rationale}', { rationale: action.rationale })}</p> : null}
      {reason ? <p className="muted small" style={{ margin: 0 }}>{t('Policy: {reason}', { reason: tServer(plainPolicy(reason)) })}</p> : null}
      {action.incident_id ? (
        <div className="stack-sm">
          <div className="section-title">{t('The incident')}</div>
          {inc.data ? (
            <>
              <p style={{ margin: 0 }}>{incidentSentence(inc.data)}</p>
              <IncidentLifecycle incident={inc.data} hideApprovalsLink />
              <Link to={`/incidents/${inc.data.id}`}>{action.incident_ref ? t('Open {incident}', { incident: action.incident_ref }) : t('Open the incident')}</Link>
            </>
          ) : inc.isError ? (
            <p className="muted small">{t('The incident could not be loaded.')}</p>
          ) : (
            <p className="muted small">{t('Loading the incident…')}</p>
          )}
        </div>
      ) : (
        <p className="muted small">{t('This action is not tied to an incident.')}</p>
      )}
      <Disclosure id="approvals-pane-raw" title={t('Full details and raw parameters')}>
        <RemediationDetail r={action} />
      </Disclosure>
    </div>
  );
}

function Count({ n }: { n: number }) {
  return <span className="approvals-count">{n}</span>;
}

/** Latest decided actions; one request, no per-row lookups. */
function RecentlyDecided() {
  const q = useApiQuery<ListResponse<RemediationAction>>(
    '/remediations',
    { status: 'approved,executing,rejected,succeeded,failed,expired', limit: 40 },
    // an order to an agent is answered a little later
    { refetchInterval: rowsInterval },
  );
  const rows = asItems(q.data)
    .filter((r) => !isOpenManualTask(r))
    .sort((a, b) => (b.decided_at ?? b.updated_at).localeCompare(a.decided_at ?? a.updated_at))
    .slice(0, 20);
  return (
    <Disclosure id="approvals-recent" title={t('Recently decided')} count={q.data ? rows.length : undefined} flush>
      <QueryState query={q}>
        {() => <RemediationQueue rows={rows} variant="decided" empty={t('Nothing has been decided yet.')} />}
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
  const { user } = useAuth();
  const settings = useRemediationSettings();
  const pageRef = useRef<HTMLDivElement>(null);
  const pageWidth = useElementWidth(pageRef);
  const docked = pageWidth !== null && pageWidth >= SPLIT_MIN_WIDTH + 16;
  // very wide: the pane is always there, so the queue stays a readable width and the right half is used
  const listRef = useRef<HTMLDivElement>(null);
  const listWidth = useElementWidth(listRef) ?? 0;
  // the selected action lives in the address (`?selected=`): a reload or a shared link keeps it
  const [sp, setSp] = useSearchParams();
  const selectedId = sp.get('selected');
  const setSelectedId = (id: string | null) =>
    setSp(
      (prev) => {
        const n = new URLSearchParams(prev);
        if (id) n.set('selected', id);
        else n.delete('selected');
        return n;
      },
      { replace: true },
    );
  const selected = [...waiting, ...tasks].find((a) => a.id === selectedId) ?? null;
  const summary = approvalsSummary({ waiting, tasks, userId: user?.id, canApprove, canRecord, distinctApprover: settings.data?.require_distinct_approver === true });
  const nothing = loaded && waiting.length === 0 && tasks.length === 0;

  return (
    <div className="approvals-page" ref={pageRef}>
      <PageHeader
        title={t('Approvals')}
        icon={<ClipboardCheck size={20} aria-hidden />}
        subtitle={t('Remediation actions that need a decision, and manual tasks whose outcome you have to record once they are done.')}
        actions={<PageGuideTrigger id={GUIDE} />}
      />
      <IncidentTabs />
      {loaded ? <Summary tone={summary.tone}>{summary.text}</Summary> : null}
      <PageGuide id={GUIDE} title={t('How approvals work')}>
        <p>
          {t('An analyst, or the AI, can propose a response to a threat, such as stopping a process or blocking an address. Nothing runs by itself: the remediation policy decides whether an action needs a person, and an approver accepts or rejects it here (nobody approves their own proposal when the four-eyes rule is on).')}
        </p>
        <FlowDiagram
          label={t('How a remediation action is handled')}
          layout="pipeline"
          nodes={[
            { id: 'p', label: t('Proposed'), sublabel: t('an analyst or the AI proposes an action') },
            { id: 'pol', label: t('Policy check'), sublabel: t('the remediation policy decides whether it needs approval') },
            { id: 'you', label: t('You decide'), sublabel: summary.decide ? t('approve or reject') : t('another administrator approves or rejects'), tone: summary.decide ? 'warn' : undefined },
            { id: 'run', label: t('Carried out'), sublabel: t('by the server, by the agent on the computer or by you') },
            { id: 'ver', label: t('Verified'), sublabel: t('the result is checked and recorded') },
          ]}
        />
      </PageGuide>
      <SplitView
        open={docked && selected !== null}
        keepPaneFrom={2200}
        placeholder={<p style={{ margin: 0 }}>{t('Select an action to see its incident and the reason for it here.')}</p>}
        onClose={() => setSelectedId(null)}
        title={selected ? actionLabel(selected) : t('Action')}
        detail={selected ? <ApprovalContext action={selected} /> : null}
      >
      <div className="stack" ref={listRef} style={{ maxWidth: 1700 }}>
        {nothing ? (
          <EmptyState title={t('Nothing is waiting for a decision.')} icon={<ClipboardCheck size={22} aria-hidden />}>
            {t('New proposals from people, rules and AI show up here, and the number appears next to Incidents in the menu.')}
          </EmptyState>
        ) : (
          <>
            <Panel flush title={<>{t('Waiting for approval')}{' '}<Count n={waiting.length} /></>}>
              <QueryState query={proposed}>
                {() => (
                  <RemediationQueue
                    rows={waiting}
                    variant="proposed"
                    onSelect={docked ? (a) => setSelectedId(a.id) : undefined}
                    selectedId={selectedId}
                    wide={listWidth >= 1400}
                    empty={t('No proposals are waiting for a decision.')}
                    actions={(a, open) =>
                      canApprove ? (
                        <DecisionControls r={a} onDecide={(kind) => open({ action: a, kind })} />
                      ) : (
                        <span className="faint small">{t('Needs remediation:approve')}</span>
                      )
                    }
                  />
                )}
              </QueryState>
            </Panel>
            <Panel flush title={<>{t('Manual tasks to complete')}{' '}<Count n={tasks.length} /></>}>
              <QueryState query={approved}>
                {() => (
                  <RemediationQueue
                    rows={tasks}
                    variant="task"
                    onSelect={docked ? (a) => setSelectedId(a.id) : undefined}
                    selectedId={selectedId}
                    wide={listWidth >= 1400}
                    empty={t('No approved manual task is waiting for its outcome.')}
                    actions={(a, open) =>
                      canRecord ? (
                        <Button size="sm" icon={<ClipboardCheck size={13} />} onClick={() => open({ action: a, kind: 'outcome' })}>
                          {t('Record outcome')}
                        </Button>
                      ) : (
                        <span className="faint small">{t('Needs remediation:propose')}</span>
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
      </SplitView>
    </div>
  );
}
