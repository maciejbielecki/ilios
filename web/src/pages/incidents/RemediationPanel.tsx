// Remediation of an incident: list, propose (typed catalog actions with
// schema-driven parameters), approve / reject (remediation:approve) and record
// the outcome of approved manual tasks (remediation:propose).
//
// Server semantics (pipeline/remediation.rs): every action needs approval; a
// proposal the policy forbids is stored as `blocked_by_policy`; `server`
// actions run on approval and record their own result; an approved `agent`
// action becomes a signed order that the agent on the computer carries out
// (only isolate, release, stop a process: api/hostActions.ts); `manual`
// actions become operator tasks with per-OS instructions: the operator
// performs them and records the outcome.

import { useMemo, useRef, useState, type ReactNode } from 'react';
import { useElementWidth } from '../../lib/useElementWidth';
import { Link } from 'react-router';
import { Check, ClipboardCheck, Loader2, Plus, Wrench, X } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useQueryClient } from '@tanstack/react-query';
import { HOST_RESPONSE, rowsInterval } from '../../api/hostActions';
import { invalidatePaths, useApiMutation, useApiQuery } from '../../api/hooks';
import {
  REMEDIATION_DISTINCT_APPROVER_KEY,
  type Incident,
  type ListResponse,
  type OsFamily,
  type RemediationAction,
  type RemediationCatalogEntry,
  type RemediationPolicy,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect } from '../../components/filters';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Disclosure, Field, KeyValue, Modal, Mono, Panel, Select, Textarea } from '../../components/ui';
import { humanize, proposerLabel } from '../../lib/format';
import { computerOf, orderSentences, orderTone, orderWord } from '../../lib/hostOrders';
import { isOpenManualTask, isWithdrawn } from '../../lib/remediation';
import { useProposedNotice } from '../agents/HostActionDialogs';
import { actionPhrase } from '../approvals/approvalModel';
import { useRemediationSettings } from './remediationSettings';
import { AgentLink } from './EntityRef';
import { actionLabel, lowerWord, riskLabel } from './labels';
import { cleanForSubmit, validateSchema, withDefaults } from '../../lib/schema';
import { t, tServer } from '../../i18n';
import { T } from '../../i18n/T';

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
          {t('Approve')}
        </Button>
        <Button size="sm" variant="danger" icon={<X size={13} />} onClick={() => onDecide('reject')}>
          {blocked ? t('Withdraw') : t('Reject')}
        </Button>
      </span>
      {blocked ? (
        <span id={`own-${r.id}`} className="small muted" style={{ maxWidth: 260, textAlign: 'right', whiteSpace: 'normal' }}>
          <T text="You proposed this. Another approver is needed (four-eyes rule); an administrator can turn the rule off in <a>Settings → Remediation</a>." tags={{ a: (c) => <Link to="/settings?tab=remediation">{c}</Link> }} />
        </span>
      ) : null}
    </span>
  );
}

export { isOpenManualTask };

/** Who carries the action out, for a badge. */
export function executorWord(executor: string): string {
  return executor === 'manual' ? t('manual task') : executor === 'agent' ? t('agent on the computer') : t('server');
}

/** One-line status text including the policy reason / manual task state. */
export function remediationStatusText(r: RemediationAction): string {
  if (r.status === 'blocked_by_policy') return r.policy_decision.reason ? tServer(r.policy_decision.reason) : t('blocked by policy');
  if (isOpenManualTask(r)) return t('approved — manual task pending');
  if (isWithdrawn(r)) return t('Withdrawn');
  return r.order ? orderSentences(r.order).join(' ') : humanize(r.status);
}

export function RemediationStatus({ r }: { r: RemediationAction }) {
  if (r.order) {
    return (
      <Badge tone={orderTone(r.order)} title={orderSentences(r.order).join(' ')}>
        {orderWord(r.order)}
      </Badge>
    );
  }
  return (
    <Badge
      tone={isWithdrawn(r) ? 'muted' : remediationStatusTone(r.status)}
      title={r.status === 'blocked_by_policy' && r.policy_decision.reason ? tServer(r.policy_decision.reason) : isWithdrawn(r) ? t('Taken back by the person who proposed it') : undefined}
    >
      {isOpenManualTask(r) ? t('Task pending') : isWithdrawn(r) ? t('Withdrawn') : humanize(r.status)}
    </Badge>
  );
}

export function RemediationPanel({ incident }: { incident: Incident }) {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<RemediationAction>>(`/incidents/${incident.id}/remediations`, { limit: 200 }, { placeholderData: undefined, refetchInterval: rowsInterval });
  const [proposing, setProposing] = useState(false);
  const [deciding, setDeciding] = useState<{ action: RemediationAction; kind: 'approve' | 'reject' } | null>(null);
  const [recording, setRecording] = useState<RemediationAction | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const rows = asItems(q.data);
  const detail = rows.find((r) => r.id === detailId) ?? null;
  const canApprove = can('remediation:approve');
  const canPropose = can('remediation:propose');

  // the panel's own box decides which secondary columns fit (it sits in columns of very different widths); 0 = not measured
  const boxRef = useRef<HTMLDivElement>(null);
  const boxWidth = useElementWidth(boxRef);
  const roomy = !boxWidth || boxWidth >= 1000;
  const allCols: Column<RemediationAction>[] = [
    {
      id: 'type',
      header: t('Action'),
      cell: (r) => (
        <div style={{ minWidth: 0 }}>
          {r.executor === 'agent' ? <div style={{ overflowWrap: 'anywhere' }}>{actionPhrase(r)}</div> : <div className="truncate">{actionLabel(r)}</div>}
          <span className="row" style={{ gap: 4 }}>
            <span className="mono small faint">{r.action_type}</span>
            {r.executor ? <Badge tone="muted">{executorWord(r.executor)}</Badge> : null}
          </span>
          {/* the state of an order needs more words than the badge has */}
          {r.order ? <span className="small muted" style={{ display: 'block', whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{orderSentences(r.order).join(' ')}</span> : null}
        </div>
      ),
    },
    { id: 'agent', header: t('Target agent'), width: 150, hideBelow: 'md', cell: (r) => <AgentLink id={r.agent_id} name={r.agent_name} os={r.os_family} /> },
    { id: 'status', header: t('Status'), width: 130, nowrap: true, cell: (r) => <RemediationStatus r={r} /> },
    { id: 'by', header: t('Proposed by'), width: 110, hideBelow: 'lg', cell: (r) => <span className="small truncate" title={proposerLabel(r)}>{proposerLabel(r)}</span> },
    { id: 'when', header: t('Proposed'), width: 150, nowrap: true, cell: (r) => <Time value={r.created_at} absolute={roomy} /> },
    {
      id: 'act',
      header: '',
      width: 220,
      nowrap: true,
      cell: (r) =>
        r.status === 'proposed' && canApprove ? (
          <span onClick={(e) => e.stopPropagation()}>
            <DecisionControls r={r} onDecide={(kind) => setDeciding({ action: r, kind })} />
          </span>
        ) : isOpenManualTask(r) && canPropose ? (
          <span onClick={(e) => e.stopPropagation()}>
            <Button size="sm" icon={<ClipboardCheck size={13} />} onClick={() => setRecording(r)}>
              {t('Record outcome')}
            </Button>
          </span>
        ) : r.status === 'proposed' ? (
          <span className="faint small">{t('Awaiting approval')}</span>
        ) : null,
    },
  ];
  const cols = allCols.filter((c) => roomy || (c.id !== 'agent' && c.id !== 'by'));

  const title = (
    <span className="row" style={{ gap: 6 }}>
      <Wrench size={14} aria-hidden />{' '}{t('Remediation')}
    </span>
  );
  const propose = canPropose ? (
    <Button size="sm" icon={<Plus size={13} />} onClick={() => setProposing(true)}>
      {t('Propose action')}
    </Button>
  ) : null;
  const table = (
    <DataTable
      columns={cols}
      rows={rows}
      rowKey={(r) => r.id}
      onRowClick={(r) => setDetailId(r.id)}
      dense
      stackOnPhone
      pageSize={10}
      empty={t('No remediation proposed. Every action goes through the remediation policy and needs approval.')}
    />
  );
  // something waits for a decision or an outcome → the table is the operator's work list
  const pending = rows.some((r) => r.status === 'proposed' || isOpenManualTask(r));
  const dialogs = (
    <>
      {proposing ? <ProposeModal incident={incident} onClose={() => setProposing(false)} /> : null}
      {deciding ? <DecideModal action={deciding.action} kind={deciding.kind} onClose={() => setDeciding(null)} /> : null}
      {recording ? <RecordOutcomeModal action={recording} onClose={() => setRecording(null)} incidentOs={incident.os_family ?? null} incidentHost={incident.host ?? null} /> : null}
      <Modal open={detail !== null} onOpenChange={(o) => !o && setDetailId(null)} title={detail ? actionLabel(detail) : t('Remediation')} wide>
        {detail ? <RemediationDetail r={detail} incidentOs={incident.os_family ?? null} incidentHost={incident.host ?? null} /> : null}
      </Modal>
    </>
  );

  // one Panel in every state, so its header (and the Propose button) stays put while the data loads
  return (
    <>
      <Panel title={title} actions={propose} flush={rows.length > 0 && (pending || showHistory)}>
        <div ref={boxRef}>
        <QueryState query={q} compact>
          {() =>
            rows.length === 0 ? (
              <p className="muted small" style={{ margin: 0 }}>
                {t('No remediation proposed. Every action goes through the remediation policy and needs approval.')}
              </p>
            ) : pending || showHistory ? (
              table
            ) : (
              <button type="button" className="link-button small" aria-expanded={false} onClick={() => setShowHistory(true)}>
                {t('Show remediation history ({rows})', { rows: rows.length })}
              </button>
            )
          }
        </QueryState>
        </div>
      </Panel>
      {dialogs}
    </>
  );
}

/** The server appends "Record the outcome in ILIOS: POST /api/v1/…" to every step list; the UI has its own button. */
function userSteps(steps: readonly string[]): string[] {
  return steps.filter((x) => !/^Record the outcome in ILIOS: POST \/api\//i.test(x));
}

const OS_WORD: Record<string, string> = { windows: 'Windows', linux: 'Linux' };

/**
 * The server writes "Target host: the affected host (windows)." when the task has no agent: name the host
 * the incident reports instead, "Target host: DESKTOP-1 (Windows).".
 */
function withHostName(step: string, host: string | null | undefined): string {
  if (!host) return step;
  return step.replace(/^(Target host:) the affected host \((\w+)\)/, (_, head: string, os: string) => `${head} ${host} (${OS_WORD[os] ?? os})`);
}

/**
 * Instructions of an approved manual task. With a known target OS only that OS's steps are shown;
 * while the OS is still being looked up a small placeholder stands in (never both variants for a
 * frame); otherwise, when no OS can be determined, each variant is labelled as an alternative.
 */
export function ManualInstructions({
  r,
  incidentOs,
  incidentHost,
}: {
  r: RemediationAction;
  incidentOs?: OsFamily | null;
  incidentHost?: string | null;
}) {
  const instr = r.result.instructions ?? {};
  const all = Object.keys(instr).sort((a, b) => a.localeCompare(b));
  // no agent target: the OS of the incident's host. The caller's incident is used when it has one;
  // otherwise (Approvals rows) the incident is read, from the cache when it was opened, only while this is shown.
  const needsIncident = all.length > 1 && !r.os_family && incidentOs === undefined && !!r.incident_id;
  const inc = useApiQuery<Incident>(needsIncident ? `/incidents/${r.incident_id}` : null, undefined, { placeholderData: undefined });
  const lookingUp = needsIncident && inc.isPending;
  const os = r.os_family ?? incidentOs ?? inc.data?.os_family ?? null;
  const host = incidentHost ?? inc.data?.host ?? null;
  if (!all.length) return null;
  const known = os && all.includes(os) ? os : null;
  const keys = known ? [known] : all;
  const alternatives = keys.length > 1;
  return (
    <div className="stack-sm">
      <div className="section-title">{t('Operator instructions (ILIOS does not execute these)')}</div>
      {lookingUp ? (
        <p className="small muted row" role="status" style={{ margin: 0, gap: 6 }}>
          <Loader2 className="spin" size={13} aria-hidden />{' '}{t('Looking up the operating system of the affected host…')}
        </p>
      ) : (
        <>
          {alternatives ? (
            <p className="small muted" style={{ margin: 0 }}>
              {t("The target system is not known. These are alternatives: follow only the variant for the host's operating system.")}
            </p>
          ) : null}
          {keys.map((os) => (
            <div key={os} className="stack-sm">
              <span className="row" style={{ gap: 6 }}>
                {alternatives ? <span className="small">{t('Alternative:')}</span> : null}
                {os === 'windows' || os === 'linux' ? <OsBadge os={os} /> : <span className="small">{os}</span>}
              </span>
              <ol style={{ margin: 0, paddingLeft: 20 }}>
                {userSteps(instr[os] ?? []).map((st, i) => (
                  <li key={i} className="small" style={{ overflowWrap: 'anywhere' }}>
                    {tServer(withHostName(st, host))}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </>
      )}
      <Disclosure id={`auto-${r.id}`} title={t('For automation')}>
        <p className="small" style={{ margin: 0 }}>
          <T
            text="Scripts can report the outcome with {request} and a body {body}."
            values={{
              request: <span className="mono">{['POST', `/api/v1/remediations/${r.id}/result`].join(' ')}</span>,
              body: <span className="mono">{'{"status": "succeeded" | "failed", "note": "…"}'}</span>,
            }}
          />
        </p>
      </Disclosure>
    </div>
  );
}

const ORDER_BANNER = { good: 'banner-good', bad: 'banner-error', warn: 'banner-warn', info: 'banner-info', muted: 'banner-info' } as const;

export function RemediationDetail({ r, incidentOs, incidentHost }: { r: RemediationAction; incidentOs?: OsFamily | null; incidentHost?: string | null }) {
  const res = r.result;
  const outcome = res.outcome;
  return (
    <div className="stack">
      {r.rationale ? <p style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{r.rationale}</p> : null}
      <KeyValue
        cols={2}
        items={[
          [t('Action'), <Mono>{r.action_type}</Mono>],
          [t('Executor'), r.executor === 'manual' ? t('Manual task (performed by an operator)') : r.executor === 'server' ? t('ILIOS server') : r.executor === 'agent' ? t('The agent on the computer, by a signed order') : null],
          [t('Risk'), r.risk ? <Badge tone={riskTone(r.risk)}>{lowerWord(riskLabel(r.risk))}</Badge> : null],
          [t('Status'), <RemediationStatus r={r} />],
          [t('Target agent'), r.agent_id ? <AgentLink id={r.agent_id} name={r.agent_name} os={r.os_family} /> : null],
          [t('Proposed'), <>{proposerLabel(r)} · <Time value={r.created_at} absolute /></>],
          [t('Expires'), r.expires_at ? <Time value={r.expires_at} absolute /> : null],
          [t('Decided'), r.decided_at ? <>{r.decided_by_name ?? '—'} · <Time value={r.decided_at} absolute /></> : null],
          [t('Decision note'), r.decision_note || null],
        ]}
      />
      {r.policy_decision.reason ? (
        <div className={`banner ${r.policy_decision.allowed === false ? 'banner-error' : 'banner-info'}`}>
          <strong>{t('Policy:')}</strong> {tServer(r.policy_decision.reason)}
        </div>
      ) : null}
      {r.executor === 'manual' && r.status === 'approved' ? (
        <div className="banner banner-warn">
          {t('This is an operator task. Perform the steps below on the host, then record the outcome. ILIOS does not do this one itself.')}
        </div>
      ) : null}
      {r.order ? (
        <div className={`banner ${ORDER_BANNER[orderTone(r.order)]}`}>
          <strong>{orderWord(r.order)}</strong>
          {orderSentences(r.order).map((s) => (
            <div key={s} style={{ overflowWrap: 'anywhere' }}>{s}</div>
          ))}
        </div>
      ) : null}
      <ManualInstructions r={r} incidentOs={incidentOs} incidentHost={incidentHost} />
      {outcome ? (
        <div className={`banner ${outcome.status === 'succeeded' ? 'banner-info' : 'banner-error'}`}>
          {outcome.status === 'succeeded' ? (
            <T text="<b>Outcome succeeded</b> — recorded by {who} {when}" values={{ who: outcome.recorded_by, when: <Time value={outcome.recorded_at} /> }} tags={{ b: (c) => <strong>{c}</strong> }} />
          ) : (
            <T text="<b>Outcome failed</b> — recorded by {who} {when}" values={{ who: outcome.recorded_by, when: <Time value={outcome.recorded_at} /> }} tags={{ b: (c) => <strong>{c}</strong> }} />
          )}
          {outcome.note ? <div style={{ whiteSpace: 'pre-wrap' }}>{outcome.note}</div> : null}
        </div>
      ) : null}
      {res.executed_by_system && res.error ? <div className="inline-error">{t('Execution failed: {error}', { error: res.error })}</div> : null}
      <div className="section-title">{t('Parameters')}</div>
      <JsonView value={r.params} />
      {res.executed_by_system && res.output !== undefined ? (
        <>
          <div className="section-title">{t('Execution output')}</div>
          <JsonView value={res.output} />
        </>
      ) : null}
    </div>
  );
}

function ProposeModal({ incident, onClose }: { incident: Incident; onClose: () => void }) {
  const catalog = useApiQuery<RemediationCatalogEntry[]>('/remediation/catalog', undefined, { staleTime: 300_000 });
  const policies = useApiQuery<ListResponse<RemediationPolicy>>('/remediation/policies', undefined, { staleTime: 30_000 });
  // a process is stopped from the event that shows it: nobody can type which one is meant
  const entries = asItems(catalog.data).filter((e) => e.action_type !== 'agent_stop_process');
  const proposed = useProposedNotice();
  const policyBy = new Map(asItems(policies.data).map((p) => [p.action_type, p]));
  const [actionType, setActionType] = useState('');
  const [agentId, setAgentId] = useState(incident.agent_id ?? '');
  const [params, setParams] = useState<Record<string, unknown>>({});
  const [rationale, setRationale] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const entry = useMemo(() => entries.find((e) => e.action_type === actionType), [entries, actionType]);

  const blockedReason = (e: RemediationCatalogEntry): string | null => {
    if (incident.os_family && e.os.length && !e.os.includes(incident.os_family)) return t('not available on {os}', { os: incident.os_family });
    if (!policies.data) return null;
    const p = policyBy.get(e.action_type);
    if (!p) return t('no policy');
    if (!p.enabled) return t('disabled by policy');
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
      invalidate: ['/incidents', '/remediations', HOST_RESPONSE],
      onSuccess: (r) => {
        proposed(r);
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
      title={t('Propose remediation')}
      description={t('Only actions from the fixed catalog can be proposed. Every proposal is checked against the remediation policy and needs approval.')}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!entry || !rationale.trim() || needsAgent} onClick={submit}>
            {t('Propose')}
          </Button>
        </>
      }
    >
      <QueryState query={catalog} compact>
        {() => (
          <div className="stack">
            <div className="form-grid">
              <Field label={t('Action')} htmlFor="rm-action" required>
                <Select
                  id="rm-action"
                  value={actionType}
                  onChange={(e) => {
                    setActionType(e.target.value);
                    const next = entries.find((x) => x.action_type === e.target.value);
                    setParams(next ? ((withDefaults(next.params_schema, {}) as Record<string, unknown>) ?? {}) : {});
                    setErrors({});
                  }}
                  placeholder={t('Select an action')}
                  options={entries.map((e) => {
                    const why = blockedReason(e);
                    return {
                      value: e.action_type,
                      label: `${[actionLabel(e), executorWord(e.executor), t('risk {risk}', { risk: lowerWord(riskLabel(e.risk)) })].join(' · ')}${why ? ` (${why})` : ''}`,
                      disabled: why !== null,
                    };
                  })}
                />
              </Field>
              {entry?.requires_agent ? (
                <Field label={t('Target agent')} htmlFor="rm-agent" required error={errors.agent_id}>
                  <AgentSelect id="rm-agent" allLabel={t('(select)')} systemId={incident.system_id} value={agentId} onChange={setAgentId} />
                </Field>
              ) : null}
            </div>
            {policies.isError ? <div className="banner banner-warn">{t('Policies could not be loaded: {message}', { message: policies.error.message })}</div> : null}
            {entry ? (
              <>
                {entry.description ? <p className="muted" style={{ margin: 0 }}>{tServer(entry.description)}</p> : null}
                {entry.executor === 'manual' ? (
                  <div className="banner banner-info">
                    {t('Manual task: after approval ILIOS shows step-by-step instructions; an operator performs them on the host and records the outcome.')}
                  </div>
                ) : null}
                {entry.executor === 'agent' ? (
                  <div className="banner banner-info">
                    <T text="The agent on the computer does this after the approval. The computer has to allow it: <a>its page</a> says whether it does. To stop a process, open the event that shows it." tags={{ a: (c) => (agentId ? <Link to={`/agents/${agentId}`}>{c}</Link> : c) }} />
                  </div>
                ) : null}
                <SchemaForm schema={entry.params_schema} value={params} onChange={setParams} errors={errors} idPrefix="rm-params" />
              </>
            ) : null}
            <Field label={t('Rationale')} htmlFor="rm-rationale" required>
              <Textarea id="rm-rationale" rows={3} value={rationale} onChange={(e) => setRationale(e.target.value)} />
            </Field>
            {m.error ? <div className="inline-error">{m.error.message}</div> : null}
          </div>
        )}
      </QueryState>
    </Modal>
  );
}

/** What is about to be ordered, so that nobody approves the wrong computer or process. */
function HostActionFacts({ action, approving }: { action: RemediationAction; approving: boolean }) {
  const p = action.params;
  return (
    <>
      <KeyValue
        items={[
          [t('Computer'), <strong>{computerOf(action)}</strong>],
          [t('Action'), <strong style={{ overflowWrap: 'anywhere' }}>{actionPhrase(action)}</strong>],
          ...(typeof p.start_time === 'string' ? ([[t('Started'), <Time value={p.start_time} absolute />]] satisfies [string, ReactNode][]) : []),
        ]}
      />
      {approving && action.action_type === 'agent_isolate_host' ? (
        <div className="banner banner-warn" style={{ margin: 0 }}>
          {t('The computer loses its network at once: remote desktop, SSH and file shares stop, also for people working on it now. Only the ILIOS server, DNS and DHCP stay reachable. It ends by itself after the time above.')}
        </div>
      ) : approving && action.action_type === 'agent_stop_process' ? (
        <div className="banner banner-warn" style={{ margin: 0 }}>{t('The process is ended at once if it is still the same one. What was not saved in it is lost.')}</div>
      ) : null}
      {approving ? <p className="small muted" style={{ margin: 0 }}>{t('The agent on the computer gets a signed order and reports the result. Without an answer the order expires after 15 minutes.')}</p> : null}
    </>
  );
}

export function DecideModal({ action, kind, onClose }: { action: RemediationAction; kind: 'approve' | 'reject'; onClose: () => void }) {
  const toast = useToast();
  const { user } = useAuth();
  const qc = useQueryClient();
  const own = isOwnProposal(action, user?.id);
  const verb = kind === 'approve' ? t('Approve') : own ? t('Withdraw') : t('Reject');
  const [note, setNote] = useState('');
  const m = useApiMutation(() => api.post<RemediationAction>(`/remediations/${action.id}/${kind}`, note ? { note } : {}), {
    invalidate: ['/incidents', '/remediations', HOST_RESPONSE],
    // a refused self-approval means the cached four-eyes setting was stale
    onError: (e) => {
      if (e.code === 'self_approval_forbidden') void invalidatePaths(qc, ['/remediation/settings']);
    },
    onSuccess: (r) => {
      if (kind === 'reject') toast.success(own ? t('Proposal withdrawn') : t('Remediation rejected'));
      else if (r.status === 'approved' && r.executor === 'manual') toast.success(t('Approved — manual task created'), t('Follow the instructions and record the outcome.'));
      else if (r.order) toast.success(t('Approved: the order waits for the computer'), t('The computer gets it with its next report. The result appears here and on the page of the computer.'));
      else if (r.status === 'succeeded') toast.success(t('Remediation approved and executed'));
      else if (r.status === 'failed') toast.error(t('Approved, but execution failed'), r.result.error);
      else toast.success(t('Remediation {status}', { status: humanize(r.status) }));
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`${verb}: ${actionLabel(action)}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button
            variant={kind === 'approve' ? 'primary' : 'danger'}
            loading={m.isPending}
            disabled={m.error?.code === 'self_approval_forbidden'}
            onClick={() => m.mutate()}
          >
            {kind === 'approve' && action.executor === 'agent' ? t('Approve and send the order') : verb}
          </Button>
        </>
      }
    >
      <div className="stack">
        {kind === 'reject' && own ? (
          <p className="small muted" style={{ margin: 0 }}>
            {t('You proposed this action. Withdrawing takes it back; nothing is executed.')}
          </p>
        ) : null}
        {action.executor === 'agent' ? <HostActionFacts action={action} approving={kind === 'approve'} /> : null}
        {action.rationale ? <p style={{ margin: 0 }}>{action.executor === 'agent' ? t('Why: {rationale}', { rationale: action.rationale }) : action.rationale}</p> : null}
        {kind === 'approve' && action.executor !== 'agent' ? (
          <p className="small muted" style={{ margin: 0 }}>
            {action.executor === 'server'
              ? t('ILIOS executes this action immediately after approval.')
              : t('This creates an operator task with instructions; ILIOS does not execute it.')}
          </p>
        ) : null}
        {action.executor === 'agent' ? null : <JsonView value={action.params} maxHeight={200} />}
        <Field label={t('Note')} htmlFor="rm-note">
          <Textarea id="rm-note" rows={3} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {m.error?.code === 'self_approval_forbidden' ? (
          <div className="banner banner-warn" role="alert">
            <div>
              <strong>{t('Another approver is needed.')}</strong> {m.error.message}
              <div className="small">
                <T text="The four-eyes rule ({setting}) is on: a different user with remediation:approve must approve it, or an administrator can turn the rule off in Settings → Remediation. You can still withdraw your proposal." values={{ setting: <span className="mono">{String(m.error.details?.setting ?? REMEDIATION_DISTINCT_APPROVER_KEY)}</span> }} />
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

export function RecordOutcomeModal({
  action,
  onClose,
  incidentOs,
  incidentHost,
}: {
  action: RemediationAction;
  onClose: () => void;
  incidentOs?: OsFamily | null;
  incidentHost?: string | null;
}) {
  const toast = useToast();
  const [status, setStatus] = useState<'succeeded' | 'failed'>('succeeded');
  const [note, setNote] = useState('');
  const m = useApiMutation(() => api.post<RemediationAction>(`/remediations/${action.id}/result`, { status, note }), {
    invalidate: ['/incidents', '/remediations'],
    onSuccess: () => {
      toast.success(t('Outcome recorded'));
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('Record outcome: {action}', { action: actionLabel(action) })}
      wide
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!note.trim()} onClick={() => m.mutate()}>
            {t('Record outcome')}
          </Button>
        </>
      }
    >
      <div className="stack">
        <ManualInstructions r={action} incidentOs={incidentOs} incidentHost={incidentHost} />
        <div className="form-grid">
          <Field label={t('Outcome')} htmlFor="rm-outcome" required>
            <Select
              id="rm-outcome"
              value={status}
              onChange={(e) => setStatus(e.target.value === 'failed' ? 'failed' : 'succeeded')}
              options={[
                { value: 'succeeded', label: t('Succeeded — the steps were performed') },
                { value: 'failed', label: t('Failed — could not be performed') },
              ]}
            />
          </Field>
        </div>
        <Field label={t('Note')} htmlFor="rm-outcome-note" required hint={t('What was done, where, and any evidence')}>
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
