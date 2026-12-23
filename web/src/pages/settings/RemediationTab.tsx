// Settings → Remediation: the approval rule, the switch of the host actions and the per-action policies. The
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
import { HOST_ACTIONS_KEY, HOST_RESPONSE } from '../../api/hostActions';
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
import { actionName, catalogHint, remediationFlow, riskWord } from './settingsText';
import { riskTone } from '../incidents/RemediationPanel';
import { useRemediationSettings } from '../incidents/remediationSettings';
import { useApprovalQueues } from '../approvals/useApprovalQueues';
import '../../styles/settings.css';
import { t, tc } from '../../i18n';
import { T, TN } from '../../i18n/T';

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
      onSuccess: (p) => toast.success(t('Policy for {label} saved', { label: actionName({ action_type: p.action_type, label: p.label ?? '' }) })),
      onError: (e) => toast.error(t('Could not save policy'), errorMessage(e)),
    },
  );

  const byType = new Map(asItems(policies.data).map((p) => [p.action_type, p]));

  const columns: Column<RemediationCatalogEntry>[] = [
    {
      id: 'action',
      header: t('Action'),
      cell: (c) => (
        <div>
          <div>{actionName(c)}</div>
          <div className="mono small faint">{c.action_type}</div>
          {catalogHint(c.description) ? <div className="small muted">{catalogHint(c.description)}</div> : null}
        </div>
      ),
    },
    {
      id: 'executor',
      header: t('Executed by'),
      width: 130,
      hideBelow: 'md',
      cell: (c) => <Badge tone="muted">{c.executor === 'manual' ? t('operator (manual task)') : c.executor === 'agent' ? t('agent on the computer') : t('ILIOS server')}</Badge>,
    },
    { id: 'os', header: t('OS'), width: 150, cell: (c) => <span className="row">{c.os.map((o) => <OsBadge key={o} os={o} />)}</span> },
    { id: 'risk', header: t('Risk'), width: 80, cell: (c) => <Badge tone={riskTone(c.risk)}>{riskWord(c.risk)}</Badge> },
    {
      id: 'enabled',
      header: tc('task', 'Enabled'),
      width: 110,
      cell: (c) => {
        const p = byType.get(c.action_type);
        if (!p) return <span className="faint small">{t('no policy')}</span>;
        return (
          <Switch
            checked={p.enabled}
            disabled={!canWrite || put.isPending}
            label={<span className="sr-only">{t('Enabled for {actionType}', { actionType: c.action_type })}</span>}
            onChange={(v) => put.mutate({ action_type: c.action_type, enabled: v })}
          />
        );
      },
    },
    {
      id: 'ai',
      header: t('AI may propose'),
      width: 130,
      cell: (c) => {
        const p = byType.get(c.action_type);
        if (!p) return <span className="faint small">—</span>;
        if (c.executor === 'agent') return <span className="muted small" title={t('Only a signed-in person can propose an action of an agent.')}>{t('never')}</span>;
        // While the action is disabled the AI cannot propose it, whatever is stored:
        // the switch reads as inactive. The stored value is neither shown as active nor changed.
        const inactive = !p.enabled;
        return (
          <div className={cx(!canWrite && 'settings-readonly')} aria-disabled={!canWrite || inactive ? true : undefined}>
            <Switch
              checked={p.allow_ai_proposal && !inactive}
              disabled={!canWrite || put.isPending || inactive}
              label={<span className="sr-only">{t('AI may propose {actionType}', { actionType: c.action_type })}</span>}
              onChange={(v) => put.mutate({ action_type: c.action_type, allow_ai_proposal: v })}
            />
            {inactive ? <span className="settings-inactive-note">{p.allow_ai_proposal ? t('Applies once the action is enabled (saved: on).') : t('Applies once the action is enabled.')}</span> : null}
          </div>
        );
      },
    },
    {
      id: 'approval',
      header: t('Approval'),
      width: 110,
      cell: () => (
        <span className="row small muted" style={{ gap: 4 }} title={t('Automatic remediation is not supported; every action requires approval.')}>
          <Lock size={12} aria-hidden />{' '}{t('required')}
        </span>
      ),
    },
  ];

  return (
    <Panel flush title={t('Remediation policies')}>
      <div style={{ padding: '10px 14px' }} className="muted small settings-prose">
        {t('Rules, the AI and users can only propose an action; an administrator has to approve it. A proposal for a disabled action is recorded as blocked. Actions marked “operator” are manual tasks: ILIOS gives an operator the instructions for each operating system. Only actions marked “agent on the computer” are ordered from an agent.')}{' '}
        {canWrite ? null : <strong>{t('Only administrators can change these policies.')}</strong>}
      </div>
      <QueryState query={catalog}>
        {(d) => (
          <>
            {policies.isError ? (
              <div className="banner banner-warn" style={{ margin: '0 14px 10px' }}>
                {t('Policies could not be loaded: {reason}', { reason: errorMessage(policies.error) })}
              </div>
            ) : null}
            <div className={cx(!canWrite && 'settings-readonly')}>
              <DataTable columns={columns} rows={asItems(d)} rowKey={(c) => c.action_type} empty={t('The server offers no remediation actions.')} />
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
    <Panel title={t('Approvals')}>
      <div className="row" style={{ gap: 12, alignItems: 'center' }}>
        <ClipboardCheck size={18} aria-hidden />
        <div style={{ flex: 1 }}>
          {loading ? (
            <span className="muted">{t('Checking what is waiting…')}</span>
          ) : n === 0 ? (
            <span>{t('Nothing is waiting for a decision.')}</span>
          ) : (
            <span>
              <TN n={tasks.length} one="<b>{waiting} waiting for approval</b>, {n} manual task to complete." other="<b>{waiting} waiting for approval</b>, {n} manual tasks to complete." values={{ waiting: waiting.length }} tags={{ b: (c) => <strong>{c}</strong> }} />
            </span>
          )}
        </div>
        <Link to="/approvals" className="btn btn-secondary btn-sm">
          {t('Open Approvals')}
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
        toast.success(v ? t('Four-eyes rule turned on') : t('Four-eyes rule turned off'));
        setConfirm(null);
      },
    },
  );
  return (
    <Panel title={t('Approval rule')}>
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
                label={t('Require a different approver (four-eyes rule)')}
                hint={
                  s.require_distinct_approver
                    ? t('On: you cannot approve your own proposal (you can withdraw it). AI and rule proposals are unaffected.')
                    : t('Off: the user who proposed a remediation may also approve it.')
                }
              />
              <Badge tone={s.require_distinct_approver ? 'good' : 'warn'}>{s.require_distinct_approver ? t('On') : t('Off')}</Badge>
            </div>
            <div className="small muted">
              {t('Proposals expire after {hours} h without a decision.', { hours: s.proposal_expiry_hours })}{' '}
              {canWrite ? null : <strong>{t('Changing this rule requires settings:write (administrators).')}</strong>}
            </div>
          </div>
        )}
      </QueryState>
      <Modal
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={confirm ? t('Turn the four-eyes rule on?') : t('Turn the four-eyes rule off?')}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              {t('Cancel')}
            </Button>
            <Button variant={confirm ? 'primary' : 'danger'} loading={put.isPending} onClick={() => confirm !== null && put.mutate(confirm)}>
              {confirm ? t('Turn on') : t('Turn off')}
            </Button>
          </>
        }
      >
        <div className="stack-sm">
          {confirm ? (
            <p style={{ margin: 0 }}>{t('Every user proposal will need approval by a different user with remediation:approve.')}</p>
          ) : (
            <p style={{ margin: 0 }}>
              <T text="A single person will be able to propose <b>and</b> approve a remediation — including server-executed actions such as disabling or revoking an agent — with no second person checking it. Only do this when there is just one administrator." tags={{ b: (c) => <strong>{c}</strong> }} />
            </p>
          )}
          <p className="small muted" style={{ margin: 0 }}>
            <T text="The change is recorded in the audit log (setting {key})." values={{ key: <span className="mono">{REMEDIATION_DISTINCT_APPROVER_KEY}</span> }} />
          </p>
          {put.error ? <InlineError error={put.error} /> : null}
        </div>
      </Modal>
    </Panel>
  );
}

/**
 * `remediation.host_actions`: whether agents isolate their computers and stop processes at all. The first of three
 * locks; the others are agent.toml on the computer and the approval. The server asks for a confirmed session.
 */
function HostActionsSwitch() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('settings:write');
  const q = useRemediationSettings();
  const [confirm, setConfirm] = useState<boolean | null>(null);
  const put = useApiMutation((value: boolean) => api.put(`/settings/${encodeURIComponent(HOST_ACTIONS_KEY)}`, { value }), {
    invalidate: ['/remediation/settings', '/settings', HOST_RESPONSE],
    onSuccess: (_r, v) => {
      toast.success(v ? t('Agents may act on computers that allow it') : t('Agents no longer act on their computers'));
      setConfirm(null);
    },
  });
  // a server without host actions says nothing about them
  if (q.data && q.data.host_actions === undefined) return null;
  const on = q.data?.host_actions === true;
  return (
    <Panel title={t('Isolate a computer, stop a process')}>
      <QueryState query={q}>
        {() => (
          <div className={cx('stack-sm', !canWrite && 'settings-readonly')} aria-disabled={!canWrite ? true : undefined}>
            <div className="row" style={{ gap: 8 }}>
              <Switch
                checked={on}
                disabled={!canWrite || put.isPending}
                onChange={(v) => {
                  put.reset();
                  setConfirm(v);
                }}
                label={t('Let agents act on their computers')}
                hint={
                  on
                    ? t('On: an approved action can isolate a computer from the network or stop a process on it, where the computer allows it.')
                    : t('Off: agents only watch. Nobody can isolate a computer or stop a process from here.')
                }
              />
              <Badge tone={on ? 'good' : 'muted'}>{on ? t('On') : t('Off')}</Badge>
            </div>
            <p className="small muted settings-prose" style={{ margin: 0 }}>
              {t('Three locks protect the computers, and all of them have to be open: this switch, the permission in the file agent.toml on each computer, which ILIOS cannot change from here, and the approval of every single action. The page of a computer says what is still missing there.')}{' '}
              {canWrite ? null : <strong>{t('Only administrators can change this.')}</strong>}
            </p>
          </div>
        )}
      </QueryState>
      <Modal
        open={confirm !== null}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={confirm ? t('Let agents act on their computers?') : t('Stop agents from acting on their computers?')}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              {t('Cancel')}
            </Button>
            <Button variant="primary" loading={put.isPending} onClick={() => confirm !== null && put.mutate(confirm)}>
              {confirm ? t('Turn on') : t('Turn off')}
            </Button>
          </>
        }
      >
        <div className="stack-sm">
          <p style={{ margin: 0 }}>
            {confirm
              ? t('Nothing happens on any computer yet. From now on people can propose to isolate a computer or to stop a process, and an administrator approves each time. Only computers whose agent.toml allows it take part.')
              : t('No new order is sent. An isolation that is in force stays until its time is over or until somebody ends it on the computer with “ilios-agent response release”.')}
          </p>
          <p className="small muted" style={{ margin: 0 }}>
            <T text="The change is recorded in the audit log (setting {key})." values={{ key: <span className="mono">{HOST_ACTIONS_KEY}</span> }} />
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
    <Panel title={t('What happens to a proposed action')}>
      <div className="rem-flow-pick">
        <label htmlFor="rem-flow-action">{t('Show what happens to')}</label>
        <Select
          id="rem-flow-action"
          value={chosen.action_type}
          onChange={(e) => setPick(e.target.value)}
          options={entries.map((e) => ({ value: e.action_type, label: actionName(e) }))}
        />
      </div>
      <Summary tone={policy?.enabled ? 'neutral' : 'off'}>{flow.sentence}</Summary>
      <div style={{ marginTop: 10 }}>
        <FlowDiagram label={t('What happens to a proposal of {label}', { label: actionName(chosen) })} layout="pipeline" nodes={flow.nodes} edges={flow.edges} />
      </div>
      <p className="small muted" style={{ margin: '8px 0 0' }}>
        {t('Every action waits for a person; nothing runs automatically. The table below decides which actions are allowed and whether the AI may propose them.')}
      </p>
    </Panel>
  );
}

export function RemediationTab() {
  return (
    <div className="stack">
      <WhatHappens />
      <FourEyesRule />
      <HostActionsSwitch />
      <WaitingLine />
      <Policies />
    </div>
  );
}
