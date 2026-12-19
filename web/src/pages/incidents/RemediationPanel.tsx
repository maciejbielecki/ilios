// Remediation of an incident: list, propose (typed catalog actions with
// schema-driven parameters), approve / reject (remediation:approve) and record
// the outcome of approved manual tasks (remediation:propose).
//
// Server semantics (pipeline/remediation.rs): every action needs approval; a
// proposal the policy forbids is stored as `blocked_by_policy`; `server`
// actions run on approval and record their own result; `manual` actions
// become operator tasks with per-OS instructions — ILIOS has no command
// channel to agents, the operator performs them and records the outcome.

import { useMemo, useState } from 'react';
import { Check, ClipboardCheck, Plus, Wrench, X } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useQueryClient } from '@tanstack/react-query';
import { invalidatePaths, useApiMutation, useApiQuery } from '../../api/hooks';
import {
  REMEDIATION_DISTINCT_APPROVER_KEY,
  type Incident,
  type ListResponse,
  type RemediationAction,
  type RemediationCatalogEntry,
  type RemediationPolicy,
  type RemediationSettings,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect } from '../../components/filters';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { AgentRef } from '../../components/refs';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Field, KeyValue, Modal, Mono, Panel, Select, Textarea } from '../../components/ui';
import { humanize, proposerLabel } from '../../lib/format';
import { cleanForSubmit, validateSchema, withDefaults } from '../../lib/schema';

export function remediationStatusTone(s: string): 'good' | 'bad' | 'warn' | 'info' | 'neutral' | 'muted' {
  if (s === 'succeeded') return 'good';
  if (s === 'approved') return 'info';
  if (s === 'failed' || s === 'rejected' || s === 'blocked_by_policy') return 'bad';
  if (s === 'proposed') return 'warn';
  if (s === 'executing') return 'info';
  return 'muted';
}

export function riskTone(risk: string | null | undefined): 'bad' | 'warn' | 'neutral' {
  const r = (risk ?? '').toLowerCase();
  return r === 'high' || r === 'critical' ? 'bad' : r === 'medium' ? 'warn' : 'neutral';
}

/** `GET /remediation/settings` — readable with remediation:read (all roles). */
export function useRemediationSettings() {
  return useApiQuery<RemediationSettings>('/remediation/settings', undefined, { staleTime: 60_000 });
}

/** The row is a user proposal made by `userId` (pipeline/remediation.rs `is_self_approval`). */
export function isOwnProposal(r: RemediationAction, userId: string | null | undefined): boolean {
  return !!userId && r.proposed_by_type === 'user' && r.proposed_by === userId;
}

/**
 * Approve / reject controls of a proposed action (caller holds
 * remediation:approve). Under the four-eyes rule a user's own proposal can
 * only be withdrawn (rejected); Approve stays visible but disabled with the
 * reason next to it. While the setting is still loading Approve is offered:
 * a 409 `self_approval_forbidden` is explained by the dialog.
 */
export function DecisionControls({ r, onDecide }: { r: RemediationAction; onDecide: (kind: 'approve' | 'reject') => void }) {
  const { user } = useAuth();
  const settings = useRemediationSettings();
  const blocked = isOwnProposal(r, user?.id) && settings.data?.require_distinct_approver === true;
  return (
    <span className="stack-sm" style={{ display: 'flex', alignItems: 'flex-end' }}>
      <span className="row" style={{ flexWrap: 'nowrap' }}>
        <Button
          size="sm"
          variant="primary"
          icon={<Check size={13} />}
          disabled={blocked}
          aria-describedby={blocked ? `own-${r.id}` : undefined}
          onClick={() => onDecide('approve')}
        >
          Approve
        </Button>
        <Button size="sm" variant="danger" icon={<X size={13} />} onClick={() => onDecide('reject')}>
          {blocked ? 'Withdraw' : 'Reject'}
        </Button>
      </span>
      {blocked ? (
        <span id={`own-${r.id}`} className="small muted" style={{ maxWidth: 260, textAlign: 'right', whiteSpace: 'normal' }}>
          You proposed this. Another approver is needed (four-eyes rule); an administrator can turn the rule off in Settings → Remediation.
        </span>
      ) : null}
    </span>
  );
}

/** Manual task waiting for the operator's outcome. */
export function isOpenManualTask(r: RemediationAction): boolean {
  return r.status === 'approved' && r.executor === 'manual';
}

/** One-line status text including the policy reason / manual task state. */
export function remediationStatusText(r: RemediationAction): string {
  if (r.status === 'blocked_by_policy') return r.policy_decision.reason ?? 'blocked by policy';
  if (isOpenManualTask(r)) return 'approved — manual task pending';
  return humanize(r.status);
}

export function RemediationStatus({ r }: { r: RemediationAction }) {
  return (
    <Badge tone={remediationStatusTone(r.status)} title={r.status === 'blocked_by_policy' ? r.policy_decision.reason : undefined}>
      {isOpenManualTask(r) ? 'Task pending' : humanize(r.status)}
    </Badge>
  );
}

export function RemediationPanel({ incident }: { incident: Incident }) {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<RemediationAction>>(`/incidents/${incident.id}/remediations`, { limit: 200 }, { placeholderData: undefined });
  const [proposing, setProposing] = useState(false);
  const [deciding, setDeciding] = useState<{ action: RemediationAction; kind: 'approve' | 'reject' } | null>(null);
  const [recording, setRecording] = useState<RemediationAction | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const rows = asItems(q.data);
  const detail = rows.find((r) => r.id === detailId) ?? null;
  const canApprove = can('remediation:approve');
  const canPropose = can('remediation:propose');

  const cols: Column<RemediationAction>[] = [
    {
      id: 'type',
      header: 'Action',
      cell: (r) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{r.label ?? r.action_type}</div>
          <span className="row" style={{ gap: 4 }}>
            <span className="mono small faint">{r.action_type}</span>
            {r.executor ? <Badge tone="muted">{r.executor === 'manual' ? 'manual task' : 'server'}</Badge> : null}
          </span>
        </div>
      ),
    },
    { id: 'agent', header: 'Target agent', width: 160, hideBelow: 'sm', cell: (r) => <AgentRef id={r.agent_id} name={r.agent_name} os={r.os_family} /> },
    { id: 'status', header: 'Status', width: 130, cell: (r) => <RemediationStatus r={r} /> },
    { id: 'by', header: 'Proposed by', width: 110, hideBelow: 'md', cell: (r) => <span className="small truncate" title={proposerLabel(r)}>{proposerLabel(r)}</span> },
    { id: 'when', header: 'When', width: 90, cell: (r) => <Time value={r.created_at} /> },
    {
      id: 'act',
      header: '',
      width: 240,
      cell: (r) =>
        r.status === 'proposed' && canApprove ? (
          <span onClick={(e) => e.stopPropagation()}>
            <DecisionControls r={r} onDecide={(kind) => setDeciding({ action: r, kind })} />
          </span>
        ) : isOpenManualTask(r) && canPropose ? (
          <span onClick={(e) => e.stopPropagation()}>
            <Button size="sm" icon={<ClipboardCheck size={13} />} onClick={() => setRecording(r)}>
              Record outcome
            </Button>
          </span>
        ) : r.status === 'proposed' ? (
          <span className="faint small">Awaiting approval</span>
        ) : null,
    },
  ];

  return (
    <Panel
      title={
        <span className="row" style={{ gap: 6 }}>
          <Wrench size={14} aria-hidden /> Remediation
        </span>
      }
      actions={
        canPropose ? (
          <Button size="sm" icon={<Plus size={13} />} onClick={() => setProposing(true)}>
            Propose action
          </Button>
        ) : null
      }
      flush
    >
      <QueryState query={q} compact>
        {() => (
          <DataTable
            columns={cols}
            rows={rows}
            rowKey={(r) => r.id}
            onRowClick={(r) => setDetailId(r.id)}
            dense
            empty="No remediation proposed. Every action goes through the remediation policy and needs approval."
          />
        )}
      </QueryState>
      {proposing ? <ProposeModal incident={incident} onClose={() => setProposing(false)} /> : null}
      {deciding ? <DecideModal action={deciding.action} kind={deciding.kind} onClose={() => setDeciding(null)} /> : null}
      {recording ? <RecordOutcomeModal action={recording} onClose={() => setRecording(null)} /> : null}
      <Modal open={detail !== null} onOpenChange={(o) => !o && setDetailId(null)} title={detail ? detail.label ?? detail.action_type : 'Remediation'} wide>
        {detail ? <RemediationDetail r={detail} /> : null}
      </Modal>
    </Panel>
  );
}

/** Instructions of an approved manual task, per OS (the target's OS first). */
export function ManualInstructions({ r }: { r: RemediationAction }) {
  const instr = r.result.instructions ?? {};
  const keys = Object.keys(instr).sort((a, b) => (a === r.os_family ? -1 : b === r.os_family ? 1 : a.localeCompare(b)));
  if (!keys.length) return null;
  return (
    <div className="stack-sm">
      <div className="section-title">Operator instructions (ILIOS does not execute these)</div>
      {keys.map((os) => (
        <div key={os} className="stack-sm">
          {os === 'windows' || os === 'linux' ? <OsBadge os={os} /> : <span className="small">{os}</span>}
          <ol style={{ margin: 0, paddingLeft: 20 }}>
            {(instr[os] ?? []).map((s, i) => (
              <li key={i} className="small" style={{ overflowWrap: 'anywhere' }}>
                {s}
              </li>
            ))}
          </ol>
        </div>
      ))}
    </div>
  );
}

export function RemediationDetail({ r }: { r: RemediationAction }) {
  const res = r.result;
  const outcome = res.outcome;
  return (
    <div className="stack">
      {r.rationale ? <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{r.rationale}</p> : null}
      <KeyValue
        cols={2}
        items={[
          ['Action', <Mono>{r.action_type}</Mono>],
          ['Executor', r.executor === 'manual' ? 'Manual task (performed by an operator)' : r.executor === 'server' ? 'ILIOS server' : null],
          ['Risk', r.risk ? <Badge tone={riskTone(r.risk)}>{r.risk}</Badge> : null],
          ['Status', <RemediationStatus r={r} />],
          ['Target agent', r.agent_id ? <AgentRef id={r.agent_id} name={r.agent_name} os={r.os_family} /> : null],
          ['Proposed', <>{proposerLabel(r)} · <Time value={r.created_at} /></>],
          ['Expires', r.expires_at ? <Time value={r.expires_at} absolute /> : null],
          ['Decided', r.decided_at ? <>{r.decided_by_name ?? '—'} · <Time value={r.decided_at} /></> : null],
          ['Decision note', r.decision_note || null],
        ]}
      />
      {r.policy_decision.reason ? (
        <div className={`banner ${r.policy_decision.allowed === false ? 'banner-error' : 'banner-info'}`}>
          <strong>Policy:</strong> {r.policy_decision.reason}
        </div>
      ) : null}
      {r.executor === 'manual' && r.status === 'approved' ? (
        <div className="banner banner-warn">
          This is an operator task. Perform the steps below on the host, then record the outcome. ILIOS has no remote command channel to agents.
        </div>
      ) : null}
      <ManualInstructions r={r} />
      {outcome ? (
        <div className={`banner ${outcome.status === 'succeeded' ? 'banner-info' : 'banner-error'}`}>
          <strong>Outcome {outcome.status}</strong> — recorded by {outcome.recorded_by} <Time value={outcome.recorded_at} />
          {outcome.note ? <div style={{ whiteSpace: 'pre-wrap' }}>{outcome.note}</div> : null}
        </div>
      ) : null}
      {res.executed_by_system && res.error ? <div className="inline-error">Execution failed: {res.error}</div> : null}
      <div className="section-title">Parameters</div>
      <JsonView value={r.params} />
      {res.executed_by_system && res.output !== undefined ? (
        <>
          <div className="section-title">Execution output</div>
          <JsonView value={res.output} />
        </>
      ) : null}
    </div>
  );
}

function ProposeModal({ incident, onClose }: { incident: Incident; onClose: () => void }) {
  const toast = useToast();
  const catalog = useApiQuery<RemediationCatalogEntry[]>('/remediation/catalog', undefined, { staleTime: 300_000 });
  const policies = useApiQuery<ListResponse<RemediationPolicy>>('/remediation/policies', undefined, { staleTime: 30_000 });
  const entries = asItems(catalog.data);
  const policyBy = new Map(asItems(policies.data).map((p) => [p.action_type, p]));
  const [actionType, setActionType] = useState('');
  const [agentId, setAgentId] = useState(incident.agent_id ?? '');
  const [params, setParams] = useState<Record<string, unknown>>({});
  const [rationale, setRationale] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const entry = useMemo(() => entries.find((e) => e.action_type === actionType), [entries, actionType]);

  const blockedReason = (e: RemediationCatalogEntry): string | null => {
    if (incident.os_family && e.os.length && !e.os.includes(incident.os_family)) return `not available on ${incident.os_family}`;
    if (!policies.data) return null;
    const p = policyBy.get(e.action_type);
    if (!p) return 'no policy';
    if (!p.enabled) return 'disabled by policy';
    return null;
  };

  const m = useApiMutation(
    () =>
      api.post<RemediationAction>(`/incidents/${incident.id}/remediations`, {
        action_type: actionType,
        ...(entry?.requires_agent && agentId ? { agent_id: agentId } : {}),
        params: entry ? cleanForSubmit(entry.params_schema, params) : params,
        rationale,
      }),
    {
      invalidate: ['/incidents', '/remediations'],
      onSuccess: (r) => {
        if (r.status === 'blocked_by_policy') toast.error('Proposal blocked by policy', r.policy_decision.reason);
        else toast.success('Remediation proposed', 'It now needs approval by a user with remediation:approve.');
        onClose();
      },
      onError: (e) => {
        const mapped: Record<string, string> = {};
        for (const [k, v] of Object.entries(e.fieldErrors())) mapped[k.replace(/^params\.?/, '')] = v;
        setErrors(mapped);
      },
    },
  );

  function submit() {
    if (!entry) return;
    const errs = validateSchema(entry.params_schema, params);
    setErrors(errs);
    if (Object.keys(errs).length === 0) m.mutate();
  }

  const needsAgent = entry?.requires_agent === true && !agentId;

  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title="Propose remediation"
      description="Only actions from the fixed catalog can be proposed. Every proposal is checked against the remediation policy and needs approval."
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!entry || !rationale.trim() || needsAgent} onClick={submit}>
            Propose
          </Button>
        </>
      }
    >
      <QueryState query={catalog} compact>
        {() => (
          <div className="stack">
            <div className="form-grid">
              <Field label="Action" htmlFor="rm-action" required>
                <Select
                  id="rm-action"
                  value={actionType}
                  onChange={(e) => {
                    setActionType(e.target.value);
                    const next = entries.find((x) => x.action_type === e.target.value);
                    setParams(next ? ((withDefaults(next.params_schema, {}) as Record<string, unknown>) ?? {}) : {});
                    setErrors({});
                  }}
                  placeholder="Select an action"
                  options={entries.map((e) => {
                    const why = blockedReason(e);
                    return {
                      value: e.action_type,
                      label: `${e.label} · ${e.executor === 'manual' ? 'manual task' : 'server'} · risk ${e.risk}${why ? ` (${why})` : ''}`,
                      disabled: why !== null,
                    };
                  })}
                />
              </Field>
              {entry?.requires_agent ? (
                <Field label="Target agent" htmlFor="rm-agent" required error={errors.agent_id}>
                  <AgentSelect id="rm-agent" allLabel="(select)" systemId={incident.system_id} value={agentId} onChange={setAgentId} />
                </Field>
              ) : null}
            </div>
            {policies.isError ? <div className="banner banner-warn">Policies could not be loaded: {policies.error.message}</div> : null}
            {entry ? (
              <>
                {entry.description ? <p className="muted" style={{ margin: 0 }}>{entry.description}</p> : null}
                {entry.executor === 'manual' ? (
                  <div className="banner banner-info">
                    Manual task: after approval ILIOS shows step-by-step instructions; an operator performs them on the host and records the outcome.
                  </div>
                ) : null}
                <SchemaForm schema={entry.params_schema} value={params} onChange={setParams} errors={errors} idPrefix="rm-params" />
              </>
            ) : null}
            <Field label="Rationale" htmlFor="rm-rationale" required>
              <Textarea id="rm-rationale" rows={3} value={rationale} onChange={(e) => setRationale(e.target.value)} />
            </Field>
            {m.error ? <div className="inline-error">{m.error.message}</div> : null}
          </div>
        )}
      </QueryState>
    </Modal>
  );
}

export function DecideModal({ action, kind, onClose }: { action: RemediationAction; kind: 'approve' | 'reject'; onClose: () => void }) {
  const toast = useToast();
  const { user } = useAuth();
  const qc = useQueryClient();
  const own = isOwnProposal(action, user?.id);
  const verb = kind === 'approve' ? 'Approve' : own ? 'Withdraw' : 'Reject';
  const [note, setNote] = useState('');
  const m = useApiMutation(() => api.post<RemediationAction>(`/remediations/${action.id}/${kind}`, note ? { note } : {}), {
    invalidate: ['/incidents', '/remediations'],
    // a refused self-approval means the cached four-eyes setting was stale
    onError: (e) => {
      if (e.code === 'self_approval_forbidden') void invalidatePaths(qc, ['/remediation/settings']);
    },
    onSuccess: (r) => {
      if (kind === 'reject') toast.success(own ? 'Proposal withdrawn' : 'Remediation rejected');
      else if (r.status === 'approved' && r.executor === 'manual') toast.success('Approved — manual task created', 'Follow the instructions and record the outcome.');
      else if (r.status === 'succeeded') toast.success('Remediation approved and executed');
      else if (r.status === 'failed') toast.error('Approved, but execution failed', r.result.error);
      else toast.success(`Remediation ${humanize(r.status)}`);
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`${verb}: ${action.label ?? action.action_type}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant={kind === 'approve' ? 'primary' : 'danger'}
            loading={m.isPending}
            disabled={m.error?.code === 'self_approval_forbidden'}
            onClick={() => m.mutate()}
          >
            {verb}
          </Button>
        </>
      }
    >
      <div className="stack">
        {kind === 'reject' && own ? (
          <p className="small muted" style={{ margin: 0 }}>
            You proposed this action. Withdrawing records it as rejected; nothing is executed.
          </p>
        ) : null}
        {action.rationale ? <p style={{ margin: 0 }}>{action.rationale}</p> : null}
        {kind === 'approve' ? (
          <p className="small muted" style={{ margin: 0 }}>
            {action.executor === 'server'
              ? 'ILIOS executes this action immediately after approval.'
              : 'This creates an operator task with instructions; ILIOS does not execute it.'}
          </p>
        ) : null}
        <JsonView value={action.params} maxHeight={200} />
        <Field label="Note" htmlFor="rm-note">
          <Textarea id="rm-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {m.error?.code === 'self_approval_forbidden' ? (
          <div className="banner banner-warn" role="alert">
            <div>
              <strong>Another approver is needed.</strong> {m.error.message}
              <div className="small">
                The four-eyes rule (<span className="mono">{String(m.error.details?.setting ?? REMEDIATION_DISTINCT_APPROVER_KEY)}</span>) is on: a
                different user with remediation:approve must approve it, or an administrator can turn the rule off in Settings → Remediation. You can
                still withdraw your proposal.
              </div>
            </div>
          </div>
        ) : m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

export function RecordOutcomeModal({ action, onClose }: { action: RemediationAction; onClose: () => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<'succeeded' | 'failed'>('succeeded');
  const [note, setNote] = useState('');
  const m = useApiMutation(() => api.post<RemediationAction>(`/remediations/${action.id}/result`, { status, note }), {
    invalidate: ['/incidents', '/remediations'],
    onSuccess: () => {
      toast.success('Outcome recorded');
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Record outcome: ${action.label ?? action.action_type}`}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!note.trim()} onClick={() => m.mutate()}>
            Record outcome
          </Button>
        </>
      }
    >
      <div className="stack">
        <ManualInstructions r={action} />
        <div className="form-grid">
          <Field label="Outcome" htmlFor="rm-outcome" required>
            <Select
              id="rm-outcome"
              value={status}
              onChange={(e) => setStatus(e.target.value === 'failed' ? 'failed' : 'succeeded')}
              options={[
                { value: 'succeeded', label: 'Succeeded — the steps were performed' },
                { value: 'failed', label: 'Failed — could not be performed' },
              ]}
            />
          </Field>
        </div>
        <Field label="Note" htmlFor="rm-outcome-note" required hint="What was done, where, and any evidence">
          <Textarea id="rm-outcome-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
