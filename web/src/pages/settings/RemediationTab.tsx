// Settings → Remediation: the approval rule and the per-action policies. The
// queues of proposals and manual tasks live on the Approvals page.
//
// Server rules (api/remediation.rs): reading needs remediation:read, PUT of a
// policy needs settings:write and only changes `enabled` / `allow_ai_proposal`.
// Automatic remediation does not exist in this version: `require_approval:false`
// and a non-null `max_auto_severity` are refused with 422, so approval is shown
// as always required and is not editable.

import { useState } from 'react';
import { Link } from 'react-router';
import { ClipboardCheck, Lock } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  REMEDIATION_DISTINCT_APPROVER_KEY,
  type ListResponse,
  type RemediationCatalogEntry,
  type RemediationPolicy,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { FlowDiagram } from '../../components/FlowDiagram';
import { Summary } from '../../components/Summary';
import { Badge, Button, InlineError, Modal, Panel, Select, Switch, cx } from '../../components/ui';
import { catalogHint, remediationFlow } from './settingsText';
import { humanize } from '../../lib/format';
import { useRemediationSettings, riskTone } from '../incidents/RemediationPanel';
import { useApprovalQueues } from '../approvals/useApprovalQueues';
import '../../styles/settings.css';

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
          {catalogHint(c.description) ? <div className="small muted">{catalogHint(c.description)}</div> : null}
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
        // While the action is disabled the AI cannot propose it, whatever is stored:
        // the switch reads as inactive. The stored value is neither shown as active nor changed.
        const inactive = !p.enabled;
        return (
          <div className={cx(!canWrite && 'settings-readonly')} aria-disabled={!canWrite || inactive ? true : undefined}>
            <Switch
              checked={p.allow_ai_proposal && !inactive}
              disabled={!canWrite || put.isPending || inactive}
              label={<span className="sr-only">AI may propose {c.action_type}</span>}
              onChange={(v) => put.mutate({ action_type: c.action_type, allow_ai_proposal: v })}
            />
            {inactive ? <span className="settings-inactive-note">Applies once the action is enabled{p.allow_ai_proposal ? ' (saved: on)' : ''}.</span> : null}
          </div>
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
      <div style={{ padding: '10px 14px' }} className="muted small settings-prose">
        Rules, the AI and users can only propose an action; an administrator has to approve it. A proposal for a disabled action is recorded as blocked. Actions marked “operator” are manual tasks: ILIOS gives an operator the instructions for each operating system, and nothing is sent to the agent.{' '}
        {canWrite ? null : <strong>Only administrators can change these policies.</strong>}
      </div>
      <QueryState query={catalog}>
        {(d) => (
          <>
            {policies.isError ? (
              <div className="banner banner-warn" style={{ margin: '0 14px 10px' }}>
                Policies could not be loaded: {errorMessage(policies.error)}
              </div>
            ) : null}
            <div className={cx(!canWrite && 'settings-readonly')}>
              <DataTable columns={columns} rows={asItems(d)} rowKey={(c) => c.action_type} empty="The server offers no remediation actions." />
            </div>
          </>
        )}
      </QueryState>
    </Panel>
  );
}

/** Where the work queues went: one line with the number of things waiting. */
function WaitingLine() {
  const { waiting, tasks, proposed, approved } = useApprovalQueues();
  const n = waiting.length + tasks.length;
  const loading = proposed.data === undefined || approved.data === undefined;
  return (
    <Panel title="Approvals">
      <div className="row" style={{ gap: 12, alignItems: 'center' }}>
        <ClipboardCheck size={18} aria-hidden />
        <div style={{ flex: 1 }}>
          {loading ? (
            <span className="muted">Checking what is waiting…</span>
          ) : n === 0 ? (
            <span>Nothing is waiting for a decision.</span>
          ) : (
            <span>
              <strong>{waiting.length} waiting for approval</strong>, {tasks.length} manual {tasks.length === 1 ? 'task' : 'tasks'} to complete.
            </span>
          )}
        </div>
        <Link to="/approvals" className="btn btn-secondary btn-sm">
          Open Approvals
        </Link>
      </div>
    </Panel>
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
          <div className={cx('stack-sm', !canWrite && 'settings-readonly')} aria-disabled={!canWrite ? true : undefined}>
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
                    ? 'On: you cannot approve your own proposal (you can withdraw it). AI and rule proposals are unaffected.'
                    : 'Off: the user who proposed a remediation may also approve it.'
                }
              />
              <Badge tone={s.require_distinct_approver ? 'good' : 'warn'}>{s.require_distinct_approver ? 'On' : 'Off'}</Badge>
            </div>
            <div className="small muted">
              Proposals expire after {s.proposal_expiry_hours} h without a decision.{' '}
              {canWrite ? null : <strong>Changing this rule requires settings:write (administrators).</strong>}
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

/** What will happen to a proposal of the chosen action, from the policies stored now. */
function WhatHappens() {
  const catalog = useApiQuery<RemediationCatalogEntry[]>('/remediation/catalog', undefined, { staleTime: 300_000 });
  const policies = useApiQuery<ListResponse<RemediationPolicy>>('/remediation/policies');
  const settings = useRemediationSettings();
  const entries = asItems(catalog.data);
  const [pick, setPick] = useState('');
  if (!catalog.data || entries.length === 0) return null;
  const chosen = entries.find((e) => e.action_type === pick) ?? entries.find((e) => e.action_type === 'kill_process') ?? entries[0]!;
  const policy = asItems(policies.data).find((p) => p.action_type === chosen.action_type);
  const flow = remediationFlow(chosen, policy, settings.data);
  return (
    <Panel title="What happens to a proposed action">
      <div className="rem-flow-pick">
        <label htmlFor="rem-flow-action">Show what happens to</label>
        <Select
          id="rem-flow-action"
          value={chosen.action_type}
          onChange={(e) => setPick(e.target.value)}
          options={entries.map((e) => ({ value: e.action_type, label: e.label || humanize(e.action_type) }))}
        />
      </div>
      <Summary tone={policy?.enabled ? 'neutral' : 'off'}>{flow.sentence}</Summary>
      <div style={{ marginTop: 10 }}>
        <FlowDiagram label={`What happens to a proposal of ${chosen.label || chosen.action_type}`} layout="pipeline" nodes={flow.nodes} edges={flow.edges} />
      </div>
      <p className="small muted" style={{ margin: '8px 0 0' }}>
        Every action waits for a person; nothing runs automatically. The table below decides which actions are allowed and whether the AI may propose them.
      </p>
    </Panel>
  );
}

export function RemediationTab() {
  return (
    <div className="stack">
      <WhatHappens />
      <FourEyesRule />
      <WaitingLine />
      <Policies />
    </div>
  );
}
