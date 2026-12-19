// Settings → Remediation: proposals waiting for approval, open manual tasks
// and the per-action policies.
//
// Server rules (api/remediation.rs): reading needs remediation:read, PUT of a
// policy needs settings:write and only changes `enabled` / `allow_ai_proposal`.
// Automatic remediation does not exist in this version: `require_approval:false`
// and a non-null `max_auto_severity` are refused with 422, so approval is shown
// as always required and is not editable.

import { useState, type ReactNode } from 'react';
import { ClipboardCheck, Lock } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  REMEDIATION_DISTINCT_APPROVER_KEY,
  type ListResponse,
  type RemediationAction,
  type RemediationCatalogEntry,
  type RemediationPolicy,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { AgentRef, IncidentRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, Button, InlineError, Modal, Panel, Switch } from '../../components/ui';
import { humanize, proposerLabel } from '../../lib/format';
import {
  DecideModal,
  DecisionControls,
  useRemediationSettings,
  RecordOutcomeModal,
  RemediationDetail,
  RemediationStatus,
  riskTone,
} from '../incidents/RemediationPanel';

type PolicyChange = Pick<RemediationPolicy, 'action_type'> & Partial<Pick<RemediationPolicy, 'enabled' | 'allow_ai_proposal'>>;

function Policies() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('settings:write');
  const catalog = useApiQuery<RemediationCatalogEntry[]>('/remediation/catalog', undefined, { staleTime: 300_000 });
  const policies = useApiQuery<ListResponse<RemediationPolicy>>('/remediation/policies');
  const put = useApiMutation(
    ({ action_type, ...body }: PolicyChange) => api.put<RemediationPolicy>(`/remediation/policies/${encodeURIComponent(action_type)}`, body),
    {
      invalidate: ['/remediation/policies'],
      onSuccess: (p) => toast.success(`Policy for ${p.label ?? p.action_type} saved`),
      onError: (e) => toast.error('Could not save policy', errorMessage(e)),
    },
  );

  const byType = new Map(asItems(policies.data).map((p) => [p.action_type, p]));

  const columns: Column<RemediationCatalogEntry>[] = [
    {
      id: 'action',
      header: 'Action',
      cell: (c) => (
        <div>
          <div>{c.label || humanize(c.action_type)}</div>
          <div className="mono small faint">{c.action_type}</div>
          {c.description ? <div className="small muted">{c.description}</div> : null}
        </div>
      ),
    },
    {
      id: 'executor',
      header: 'Executed by',
      width: 130,
      hideBelow: 'md',
      cell: (c) => <Badge tone="muted">{c.executor === 'manual' ? 'operator (manual task)' : 'ILIOS server'}</Badge>,
    },
    { id: 'os', header: 'OS', width: 150, cell: (c) => <span className="row">{c.os.map((o) => <OsBadge key={o} os={o} />)}</span> },
    { id: 'risk', header: 'Risk', width: 80, cell: (c) => <Badge tone={riskTone(c.risk)}>{c.risk}</Badge> },
    {
      id: 'enabled',
      header: 'Enabled',
      width: 110,
      cell: (c) => {
        const p = byType.get(c.action_type);
        if (!p) return <span className="faint small">no policy</span>;
        return (
          <Switch
            checked={p.enabled}
            disabled={!canWrite || put.isPending}
            label={<span className="sr-only">Enabled for {c.action_type}</span>}
            onChange={(v) => put.mutate({ action_type: c.action_type, enabled: v })}
          />
        );
      },
    },
    {
      id: 'ai',
      header: 'AI may propose',
      width: 130,
      cell: (c) => {
        const p = byType.get(c.action_type);
        if (!p) return <span className="faint small">—</span>;
        return (
          <Switch
            checked={p.allow_ai_proposal}
            disabled={!canWrite || put.isPending}
            label={<span className="sr-only">AI may propose {c.action_type}</span>}
            onChange={(v) => put.mutate({ action_type: c.action_type, allow_ai_proposal: v })}
          />
        );
      },
    },
    {
      id: 'approval',
      header: 'Approval',
      width: 110,
      cell: () => (
        <span className="row small muted" style={{ gap: 4 }} title="Automatic remediation is not supported; every action requires approval.">
          <Lock size={12} aria-hidden /> required
        </span>
      ),
    },
  ];

  return (
    <Panel flush title="Remediation policies">
      <div style={{ padding: '10px 14px' }} className="muted small">
        Remediation is a fixed catalog of typed actions. Rules, AI and users can only propose; every action needs approval by a user with{' '}
        <code>remediation:approve</code> (automatic remediation is not supported). A proposal for a disabled action is recorded as blocked by policy.{' '}
        {canWrite ? null : 'Changing policies requires settings:write.'}
      </div>
      <QueryState query={catalog}>
        {(d) => (
          <>
            {policies.isError ? (
              <div className="banner banner-warn" style={{ margin: '0 14px 10px' }}>
                Policies could not be loaded: {errorMessage(policies.error)}
              </div>
            ) : null}
            <DataTable columns={columns} rows={asItems(d)} rowKey={(c) => c.action_type} empty="The server offers no remediation actions." />
          </>
        )}
      </QueryState>
    </Panel>
  );
}

function RemediationTable({
  title,
  status,
  empty,
  action,
}: {
  title: string;
  status: string;
  empty: string;
  action: (r: RemediationAction, open: (m: ModalState) => void) => ReactNode;
}) {
  const q = useApiQuery<ListResponse<RemediationAction>>('/remediations', { status, limit: 200 });
  const [modal, setModal] = useState<ModalState | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const detail = asItems(q.data).find((r) => r.id === detailId) ?? null;
  const columns: Column<RemediationAction>[] = [
    { id: 'ts', header: status === 'proposed' ? 'Proposed' : 'Approved', width: 100, cell: (a) => <Time value={status === 'proposed' ? a.created_at : a.decided_at} /> },
    {
      id: 'action',
      header: 'Action',
      cell: (a) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{a.label ?? a.action_type}</div>
          <span className="mono small faint">{a.action_type}</span>
        </div>
      ),
    },
    { id: 'by', header: 'Proposed by', width: 110, hideBelow: 'md', cell: (a) => <span className="small truncate" title={proposerLabel(a)}>{proposerLabel(a)}</span> },
    { id: 'incident', header: 'Incident', width: 120, cell: (a) => <IncidentRef id={a.incident_id} ref={a.incident_ref ?? undefined} /> },
    { id: 'agent', header: 'Agent', hideBelow: 'md', cell: (a) => <AgentRef id={a.agent_id} name={a.agent_name} os={a.os_family} /> },
    { id: 'status', header: 'Status', width: 120, hideBelow: 'sm', cell: (a) => <RemediationStatus r={a} /> },
    { id: 'exp', header: 'Expires', width: 100, hideBelow: 'md', cell: (a) => <Time value={a.expires_at} /> },
    { id: 'decide', header: '', width: 240, cell: (a) => <span onClick={(e) => e.stopPropagation()}>{action(a, setModal)}</span> },
  ];
  return (
    <Panel flush title={title}>
      <QueryState query={q}>
        {(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(a) => a.id} onRowClick={(a) => setDetailId(a.id)} empty={empty} />}
      </QueryState>
      {modal?.kind === 'outcome' ? <RecordOutcomeModal action={modal.action} onClose={() => setModal(null)} /> : null}
      {modal && modal.kind !== 'outcome' ? <DecideModal action={modal.action} kind={modal.kind} onClose={() => setModal(null)} /> : null}
      <Modal open={detail !== null} onOpenChange={(o) => !o && setDetailId(null)} title={detail ? detail.label ?? detail.action_type : 'Remediation'} wide>
        {detail ? <RemediationDetail r={detail} /> : null}
      </Modal>
    </Panel>
  );
}

type ModalState = { action: RemediationAction; kind: 'approve' | 'reject' | 'outcome' };

function PendingApprovals() {
  const { can } = useAuth();
  const canApprove = can('remediation:approve');
  return (
    <RemediationTable
      title="Pending approvals"
      status="proposed"
      empty="No remediation proposals are waiting for a decision."
      action={(a, open) =>
        canApprove ? (
          <DecisionControls r={a} onDecide={(kind) => open({ action: a, kind })} />
        ) : (
          <span className="faint small">Needs remediation:approve</span>
        )
      }
    />
  );
}

function OpenManualTasks() {
  const { can } = useAuth();
  const canRecord = can('remediation:propose');
  return (
    <RemediationTable
      title="Open manual tasks"
      status="approved"
      empty="No approved manual task is waiting for its outcome."
      action={(a, open) =>
        a.executor === 'manual' && canRecord ? (
          <Button size="sm" icon={<ClipboardCheck size={13} />} onClick={() => open({ action: a, kind: 'outcome' })}>
            Record outcome
          </Button>
        ) : a.executor === 'manual' ? (
          <span className="faint small">Needs remediation:propose</span>
        ) : null
      }
    />
  );
}

/**
 * The four-eyes rule (`remediation.require_distinct_approver`). Read through
 * `GET /remediation/settings` (remediation:read); switched with the generic
 * `PUT /settings/{key} {value}` (settings:write, admin only).
 */
function FourEyesRule() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('settings:write');
  const q = useRemediationSettings();
  const [confirm, setConfirm] = useState<boolean | null>(null);
  const put = useApiMutation(
    (value: boolean) => api.put(`/settings/${encodeURIComponent(REMEDIATION_DISTINCT_APPROVER_KEY)}`, { value }),
    {
      invalidate: ['/remediation/settings', '/settings'],
      onSuccess: (_r, v) => {
        toast.success(v ? 'Four-eyes rule turned on' : 'Four-eyes rule turned off');
        setConfirm(null);
      },
    },
  );
  return (
    <Panel title="Approval rule">
      <QueryState query={q}>
        {(s) => (
          <div className="stack-sm">
            <div className="row" style={{ gap: 8 }}>
              <Switch
                checked={s.require_distinct_approver}
                disabled={!canWrite || put.isPending}
                onChange={(v) => {
                  put.reset();
                  setConfirm(v);
                }}
                label="Require a different approver (four-eyes rule)"
                hint={
                  s.require_distinct_approver
                    ? 'On: a user cannot approve a remediation they proposed themselves; they can still withdraw it. AI and rule proposals are unaffected.'
                    : 'Off: the user who proposed a remediation may also approve it.'
                }
              />
              <Badge tone={s.require_distinct_approver ? 'good' : 'warn'}>{s.require_distinct_approver ? 'On' : 'Off'}</Badge>
            </div>
            <div className="small muted">
              Proposals expire after {s.proposal_expiry_hours} h without a decision.{' '}
              {canWrite ? null : 'Changing this rule requires settings:write (administrators).'}
            </div>
          </div>
        )}
      </QueryState>
      <Modal
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={confirm ? 'Turn the four-eyes rule on?' : 'Turn the four-eyes rule off?'}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button variant={confirm ? 'primary' : 'danger'} loading={put.isPending} onClick={() => confirm !== null && put.mutate(confirm)}>
              {confirm ? 'Turn on' : 'Turn off'}
            </Button>
          </>
        }
      >
        <div className="stack-sm">
          {confirm ? (
            <p style={{ margin: 0 }}>Every user proposal will need approval by a different user with remediation:approve.</p>
          ) : (
            <p style={{ margin: 0 }}>
              A single person will be able to propose <strong>and</strong> approve a remediation — including server-executed actions such as disabling
              or revoking an agent — with no second person checking it. Only do this when there is just one administrator.
            </p>
          )}
          <p className="small muted" style={{ margin: 0 }}>
            The change is recorded in the audit log (setting <span className="mono">{REMEDIATION_DISTINCT_APPROVER_KEY}</span>).
          </p>
          {put.error ? <InlineError error={put.error} /> : null}
        </div>
      </Modal>
    </Panel>
  );
}

export function RemediationTab() {
  return (
    <div className="stack">
      <FourEyesRule />
      <PendingApprovals />
      <OpenManualTasks />
      <Policies />
    </div>
  );
}
