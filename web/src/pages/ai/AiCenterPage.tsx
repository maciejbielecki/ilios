import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import { EgressRefusalBanner, egressRefusal } from '../../components/Egress';
import { Save } from 'lucide-react';
import { api } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  AI_TASKS,
  SEVERITIES,
  type AiAnalysisRecord,
  type AiDataPolicy,
  type AiPolicy,
  type AiStatusResponse,
  type Page,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { ErrorDetail } from '../../components/ErrorDetail';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Drawer, Field, InlineError, Input, KeyValue, Panel, Select, Stat, Switch, Term, Toolbar } from '../../components/ui';
import { formatConfidence, formatNumber, humanize } from '../../lib/format';
import { SEVERITY_LABEL } from '../../lib/severity';
import { PageGuideTrigger } from '../../components/PageGuide';
import { AiGuide, AiOverview, AI_GUIDE } from './AiOverview';
import { policyWords } from './aiFlow';
import { AiHeader } from './AiHeader';
import { EGRESS_POLICY_FIELDS, policyBody, type AiPolicyPatch } from './policyBody';
import { RoutingPanel } from './RoutingPanel';
import { routeBody, taskName } from './routing';
import { SetupGuide } from './SetupGuide';
import { t, tc, tid } from '../../i18n';

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

function StatusPanel() {
  const q = useApiQuery<AiStatusResponse>('/ai/status');
  return (
    <QueryState query={q} skeletonRows={3}>
      {(s) => (
        <div className="grid-stats">
          <Stat
            label={t('AI analysis')}
            value={!s.service_running ? t('Not running') : s.enabled ? tc('analysis', 'Enabled') : tc('analysis', 'Disabled')}
            tone={!s.service_running ? 'bad' : s.enabled ? 'good' : 'default'}
            hint={s.local_only ? <Badge tone="accent">{t('Local-only mode')}</Badge> : <span>{t('External providers allowed')}</span>}
          />
          <Stat
            label={t('Providers')}
            value={formatNumber(s.providers?.total)}
            hint={
              <>
                <span>{t('{enabled} enabled', { enabled: formatNumber(s.providers?.enabled) })}</span>
                <span>{t('{local} local', { local: formatNumber(s.providers?.local) })}</span>
              </>
            }
          />
          <Stat
            label={<Term help={t('Analysis tasks that have a working model assigned and can run right now.')}>{t('Usable routes')}</Term>}
            value={formatNumber(s.routes_configured)}
            hint={s.routed_tasks.length ? s.routed_tasks.map(taskName).join(', ') : t('none of {total} tasks', { total: AI_TASKS.length })}
            tone={s.enabled && s.routes_configured === 0 ? 'warn' : 'default'}
          />
          <Stat
            label={t('Analyses (24h)')}
            value={formatNumber(s.analyses_24h?.ok)}
            tone={(s.analyses_24h?.error ?? 0) > 0 ? 'warn' : 'default'}
            hint={
              <>
                <span>{t('{error} error', { error: formatNumber(s.analyses_24h?.error) })}</span>
                <span>{t('{blocked} blocked', { blocked: formatNumber(s.analyses_24h?.blocked_by_policy) })}</span>
                <span>{t('{invalid} invalid', { invalid: formatNumber(s.analyses_24h?.invalid_output) })}</span>
              </>
            }
          />
          <Stat
            label={t('Tokens (24h)')}
            value={formatNumber(s.tokens_24h)}
            hint={
              <span>
                {s.budget.daily_limit !== null
                  ? t('today {used} of {limit} budget', { used: formatNumber(s.budget.used_today), limit: formatNumber(s.budget.daily_limit) })
                  : t('today {used} · no daily budget', { used: formatNumber(s.budget.used_today) })}
              </span>
            }
            tone={s.budget.daily_limit !== null && (s.budget.used_today ?? 0) >= s.budget.daily_limit ? 'bad' : 'default'}
          />
          <Stat
            label={<Term help={t('Incidents waiting for their automatic AI analysis; they are processed a few at a time.')}>{t('Analysis queue')}</Term>}
            value={formatNumber(s.queue.automatic_pending)}
            hint={t('capacity {capacity} · {concurrency} concurrent', { capacity: formatNumber(s.queue.capacity), concurrency: formatNumber(s.queue.concurrency) })}
          />
        </div>
      )}
    </QueryState>
  );
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

const DATA_FIELDS: { key: keyof AiDataPolicy; label: string }[] = [
  { key: 'allow_cmdline', label: t('Command lines') },
  { key: 'allow_usernames', label: t('User names') },
  { key: 'allow_ips', label: t('IP addresses') },
  { key: 'allow_hostnames', label: t('Host names') },
  { key: 'allow_file_paths', label: t('File paths') },
  { key: 'allow_raw', label: t('Raw records') },
];

const EMPTY_DATA: AiDataPolicy = {
  allow_cmdline: false,
  allow_usernames: false,
  allow_ips: false,
  allow_hostnames: false,
  allow_file_paths: false,
  allow_raw: false,
};

const SEV_OPTIONS = [
  { value: '', label: t('Never') },
  ...SEVERITIES.map((s) => ({ value: s, label: `≥ ${SEVERITY_LABEL[s]}` })),
];

export { EGRESS_POLICY_FIELDS, policyBody, type AiPolicyPatch };
export { routeBody };

function normalizePolicy(policy: AiPolicy): AiPolicy {
  return { ...policy, external: { ...EMPTY_DATA, ...(policy.external ?? {}) }, local: { ...EMPTY_DATA, ...(policy.local ?? {}) } };
}

function PolicyEditor({ policy, canWrite, canEgress }: { policy: AiPolicy; canWrite: boolean; canEgress: boolean }) {
  const toast = useToast();
  const [p, setP] = useState<AiPolicy>(() => normalizePolicy(policy));
  useEffect(() => {
    setP(normalizePolicy(policy));
  }, [policy]);
  const dirty = JSON.stringify(policyBody(p)) !== JSON.stringify(policyBody(normalizePolicy(policy)));
  // the form is one click away; unsaved edits keep it open
  const [editing, setEditing] = useState(false);
  const showForm = editing || dirty;

  const save = useApiMutation((body: AiPolicy) => api.put<AiPolicy>('/ai/policy', policyBody(body, canEgress)), {
    invalidate: ['/ai/policy', '/ai/status', '/ai/routes', '/ai/providers'],
    onSuccess: () => toast.success(t('AI policy saved')),
  });
  const dis = !canWrite;
  // local_only and the data-policy matrix need ai:egress (admin only)
  const egressDis = !canWrite || !canEgress;
  const refusal = egressRefusal(save.error);
  const fe = refusal ? {} : (save.error?.fieldErrors() ?? {});

  const words = policyWords(normalizePolicy(policy));
  const summary = (
    <div className="stack-sm ai-policy-words">
      {words.map((w) => (
        <p key={w} style={{ margin: 0 }}>
          {w}
        </p>
      ))}
      <div>
        <Button size="sm" aria-expanded={showForm} aria-controls="ai-policy-form" onClick={() => setEditing(!showForm)} disabled={dirty}>
          {showForm ? t('Hide the form') : canWrite ? t('Change policy') : t('Show all policy settings')}
        </Button>
      </div>
    </div>
  );
  if (!showForm) return summary;
  return (
    <>
    {summary}
    <form
      id="ai-policy-form"
      className="stack"
      style={{ marginTop: 14 }}
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate(p);
      }}
    >
      <div className="grid-2">
        <div className="stack-sm">
          <Switch checked={!!p.enabled} disabled={dis} onChange={(v) => setP({ ...p, enabled: v })} label={t('AI analysis enabled')} hint={t('When off, no incident data is sent to any model.')} />
          <Switch
            checked={!!p.local_only}
            disabled={egressDis}
            onChange={(v) => setP({ ...p, local_only: v })}
            label={t('Local-only mode')}
            hint={
              canWrite && !canEgress
                ? t('Every provider not marked as local is refused. Changing this is reserved for administrators (ai:egress).')
                : t('Every provider not marked as local is refused, whatever the routing table says.')
            }
          />
          <Switch
            checked={!!p.verify_with_different_model}
            disabled={dis}
            onChange={(v) => setP({ ...p, verify_with_different_model: v })}
            label={t('Verify with a different model')}
            hint={t('The verification task must use a model other than the one that produced the verdict.')}
          />
        </div>
        <div className="form-grid">
          <Field label={t('Auto-analyse incidents')} htmlFor="pol-auto" hint={t('Minimum severity for automatic analysis.')} error={fe.auto_analyze_min_severity}>
            <Select
              id="pol-auto"
              disabled={dis}
              value={p.auto_analyze_min_severity ?? ''}
              onChange={(e) => setP({ ...p, auto_analyze_min_severity: (e.target.value || null) as AiPolicy['auto_analyze_min_severity'] })}
              options={SEV_OPTIONS}
            />
          </Field>
          <Field label={t('Verify verdicts')} htmlFor="pol-verify" hint={t('Minimum severity for second-model verification.')} error={fe.verify_min_severity}>
            <Select
              id="pol-verify"
              disabled={dis}
              value={p.verify_min_severity ?? ''}
              onChange={(e) => setP({ ...p, verify_min_severity: (e.target.value || null) as AiPolicy['verify_min_severity'] })}
              options={SEV_OPTIONS}
            />
          </Field>
          <Field label={t('Max events per prompt')} htmlFor="pol-max" hint="1–500" error={fe.max_events_per_prompt}>
            <Input
              id="pol-max"
              mono
              type="number"
              min={1}
              max={500}
              disabled={dis}
              value={p.max_events_per_prompt ?? ''}
              onChange={(e) => setP({ ...p, max_events_per_prompt: Number(e.target.value) })}
            />
          </Field>
          <Field label={t('Daily token budget')} htmlFor="pol-budget" hint={t('Prompt + completion tokens per UTC day. Empty or 0 = unlimited.')} error={fe.daily_token_budget}>
            <Input
              id="pol-budget"
              mono
              type="number"
              min={0}
              disabled={dis}
              value={p.daily_token_budget ?? ''}
              onChange={(e) => setP({ ...p, daily_token_budget: e.target.value === '' ? null : Number(e.target.value) })}
            />
          </Field>
        </div>
      </div>
      <div>
        <div className="section-title">{t('Data policy — what may leave the server')}</div>
        <p className="small muted ai-prose" style={{ marginTop: 0 }}>
          {t('A field that is not allowed is replaced by a stand-in before a prompt is sent. External providers are third-party services; local ones run in your own network.')}
        </p>
        {canWrite && !canEgress ? (
          <p className="small" role="note" style={{ marginTop: 0 }}>
            {t('Local-only mode and this data policy decide what may leave the server; changing them is reserved for administrators (ai:egress). The other policy fields can still be saved.')}
          </p>
        ) : null}
        <div className="table-wrap" style={{ maxWidth: 560 }}>
        <table className="table dense">
          <thead>
            <tr>
              <th>{t('Data')}</th>
              <th>{t('External providers')}</th>
              <th>{t('Local providers')}</th>
            </tr>
          </thead>
          <tbody>
            {DATA_FIELDS.map((f) => (
              <tr key={f.key}>
                <td>{f.label}</td>
                {(['external', 'local'] as const).map((cls) => (
                  <td key={cls}>
                    <Switch
                      checked={!!p[cls][f.key]}
                      disabled={egressDis}
                      onChange={(v) => setP({ ...p, [cls]: { ...p[cls], [f.key]: v } })}
                      label={<span className="sr-only">{cls === 'external' ? t('{label} to external providers', { label: f.label }) : t('{label} to local providers', { label: f.label })}</span>}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </div>
      {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
      {save.error && !refusal && Object.keys(fe).length === 0 ? <InlineError error={save.error} /> : null}
      {save.error && fe.policy ? <InlineError error={fe.policy} /> : null}
      {canWrite ? (
        <div className="form-actions">
          <Button type="submit" variant="primary" icon={<Save size={14} />} disabled={!dirty} loading={save.isPending}>
            {t('Save policy')}
          </Button>
          <Button
            variant="ghost"
            disabled={!dirty}
            onClick={() => {
              setP(normalizePolicy(policy));
              save.reset();
            }}
          >
            {t('Discard')}
          </Button>
          {dirty ? <Badge tone="warn">{t('Unsaved changes')}</Badge> : null}
        </div>
      ) : (
        <p className="small muted">{t('Read-only: changing the AI policy requires the ai:write permission.')}</p>
      )}
    </form>
    </>
  );
}

// ---------------------------------------------------------------------------
// Analyses
// ---------------------------------------------------------------------------

const ANALYSIS_STATUS_TONE: Record<string, 'good' | 'bad' | 'warn' | 'neutral'> = {
  ok: 'good',
  error: 'bad',
  blocked_by_policy: 'warn',
  invalid_output: 'warn',
};

const ANALYSES_PAGE = 50;

function AnalysisDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApiQuery<AiAnalysisRecord>(`/ai/analyses/${id}`);
  return (
    <Drawer open onOpenChange={(o) => !o && onClose()} title={t('AI analysis')}>
      <QueryState query={q}>
        {(a) => (
          <div className="stack">
            <div className="banner banner-info">{t('Advisory output: AI never changes incident status or approves actions.')}</div>
            {a.injection_suspected ? (
              <div className="banner banner-warn">{t('Prompt-injection markers were detected in the incident data sent to the model.')}</div>
            ) : null}
            {a.error ? (
              <div className="banner banner-error">
                <ErrorDetail raw={a.error} />
              </div>
            ) : null}
            <KeyValue
              items={[
                [t('Status'), <Badge tone={ANALYSIS_STATUS_TONE[a.status] ?? 'neutral'}>{tid(`analysis.${a.status}`, humanize(a.status))}</Badge>],
                [t('Task'), taskName(a.task)],
                [t('Incident'), a.incident_id ? <Link className="mono" to={`/incidents/${a.incident_id}`}>{a.incident_id}</Link> : '—'],
                [t('Model'), <span className="mono">{[a.provider_name, a.model].filter(Boolean).join(' / ') || '—'}</span>],
                [t('Trigger'), a.automatic ? t('Automatic') : a.requested_by_name ? t('On demand by {requestedByName}', { requestedByName: a.requested_by_name }) : t('On demand')],
                [t('Verdict'), a.verdict ? humanize(a.verdict) : '—'],
                [t('Severity'), a.severity !== null ? <SeverityBadge value={a.severity} compact /> : '—'],
                [t('Confidence'), formatConfidence(a.confidence)],
                [t('Tokens'), t('{promptTokens} prompt / {completionTokens} completion', { promptTokens: formatNumber(a.prompt_tokens), completionTokens: formatNumber(a.completion_tokens) })],
                [t('Duration'), a.duration_ms !== null ? t('{durationMs} ms', { durationMs: formatNumber(a.duration_ms) }) : '—'],
                [t('Time'), <Time value={a.created_at} />],
              ]}
            />
            <div className="section-title">{t('Result')}</div>
            <JsonView value={a.result} />
            <div className="section-title">{t('Request metadata (redactions, attempts)')}</div>
            <JsonView value={a.request_meta} />
          </div>
        )}
      </QueryState>
    </Drawer>
  );
}

function AnalysesPanel() {
  const [status, setStatus] = useState('');
  const [task, setTask] = useState('');
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const q = useApiQuery<Page<AiAnalysisRecord>>('/ai/analyses', { status, task, limit: ANALYSES_PAGE, offset });
  const cols: Column<AiAnalysisRecord>[] = [
    { id: 'ts', header: t('Time'), cell: (a) => <Time value={a.created_at} />, sortValue: (a) => a.created_at, width: 110 },
    {
      id: 'incident',
      header: t('Incident'),
      cell: (a) =>
        a.incident_id ? (
          <Link className="mono" to={`/incidents/${a.incident_id}`} onClick={(e) => e.stopPropagation()}>
            {a.incident_id.slice(0, 8)}
          </Link>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'task', header: t('Task'), cell: (a) => taskName(a.task), sortValue: (a) => a.task },
    {
      id: 'status',
      header: t('Status'),
      cell: (a) => (
        <div style={{ minWidth: 0 }}>
          <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}>
            <Badge tone={ANALYSIS_STATUS_TONE[a.status] ?? 'neutral'}>{tid(`analysis.${a.status}`, humanize(a.status))}</Badge>
            {a.injection_suspected ? (
              <Badge tone="warn" title={t('Prompt-injection markers detected in the input')}>
                {t('Injection?')}
              </Badge>
            ) : null}
          </span>
          {a.status !== 'ok' && a.error ? (
            <ErrorDetail raw={a.error} tone="muted" compact />
          ) : null}
        </div>
      ),
      sortValue: (a) => a.status,
    },
    {
      id: 'trigger',
      header: t('Trigger'),
      cell: (a) => (a.automatic ? <span className="muted">{t('Automatic')}</span> : <span>{a.requested_by_name ?? t('On demand')}</span>),
      hideBelow: 'md',
    },
    { id: 'verdict', header: t('Verdict'), cell: (a) => (a.verdict ? humanize(a.verdict) : <span className="muted">—</span>) },
    { id: 'sev', header: t('Severity'), cell: (a) => (a.severity !== null && a.severity !== undefined ? <SeverityBadge value={a.severity} compact /> : <span className="muted">—</span>), hideBelow: 'md' },
    { id: 'conf', header: t('Confidence'), cell: (a) => <span className="mono">{formatConfidence(a.confidence)}</span>, align: 'right', hideBelow: 'md' },
    { id: 'model', header: t('Model'), cell: (a) => <span className="mono small">{[a.provider_name, a.model].filter(Boolean).join(' / ') || '—'}</span>, hideBelow: 'md' },
    {
      id: 'tokens',
      header: t('Tokens'),
      cell: (a) => <span className="mono">{formatNumber((a.prompt_tokens ?? 0) + (a.completion_tokens ?? 0))}</span>,
      align: 'right',
      hideBelow: 'sm',
    },
    { id: 'dur', header: t('Duration'), cell: (a) => <span className="mono">{a.duration_ms !== null && a.duration_ms !== undefined ? t('{durationMs} ms', { durationMs: formatNumber(a.duration_ms) }) : '—'}</span>, align: 'right', hideBelow: 'sm' },
  ];
  return (
    <>
      <Toolbar>
        <Select
          aria-label={t('Status')}
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setOffset(0);
          }}
          placeholder={t('Any status')}
          options={['ok', 'error', 'blocked_by_policy', 'invalid_output'].map((s) => ({ value: s, label: tid(`analysis.${s}`, humanize(s)) }))}
        />
        <Select
          aria-label={t('Task')}
          value={task}
          onChange={(e) => {
            setTask(e.target.value);
            setOffset(0);
          }}
          placeholder={t('Any task')}
          options={AI_TASKS.map((txt) => ({ value: txt, label: taskName(txt) }))}
        />
      </Toolbar>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable
              columns={cols}
              rows={d.items}
              rowKey={(a) => a.id}
              onRowClick={(a) => setOpen(a.id)}
              activeKey={open}
              empty={t('No analyses match these filters.')}
              defaultSort={{ key: 'ts', dir: 'desc' }}
            />
            <Pager total={d.total} limit={d.limit} offset={d.offset} onOffset={setOffset} />
          </>
        )}
      </QueryState>
      {open ? <AnalysisDetail id={open} onClose={() => setOpen(null)} /> : null}
    </>
  );
}

// ---------------------------------------------------------------------------

export default function AiCenterPage() {
  const { can } = useAuth();
  const canWrite = can('ai:write');
  const policyQ = useApiQuery<AiPolicy>('/ai/policy');
  return (
    <div className="stack">
      <AiHeader actions={<PageGuideTrigger id={AI_GUIDE} />} lead={<AiOverview guide={<AiGuide />} />} />
      <AiOverview part="picture" />
      <SetupGuide canWrite={canWrite} />
      <StatusPanel />
      <Panel title={t('Policy')} id="ai-policy">
        <QueryState query={policyQ}>{(p) => <PolicyEditor policy={p} canWrite={canWrite} canEgress={can('ai:egress')} />}</QueryState>
      </Panel>
      <Panel title={t('Task routing')} id="ai-routes" flush>
        <div style={{ padding: '10px 14px 0' }} className="small muted">
          {t('Each analysis task uses its primary model; fallbacks are tried in order when the primary fails or is unavailable. Changes are saved together.')}
        </div>
        <RoutingPanel canWrite={canWrite} localOnly={policyQ.data?.local_only ?? false} verifyDifferent={policyQ.data?.verify_with_different_model ?? false} />
      </Panel>
      <Panel title={t('Recent analyses')} id="ai-analyses">
        <AnalysesPanel />
      </Panel>
    </div>
  );
}
