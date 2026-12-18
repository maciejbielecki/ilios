import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router';
import { EgressRefusalBanner, egressRefusal } from '../../components/Egress';
import { ArrowDown, ArrowUp, Bot, Plus, Save, X } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  AI_TASKS,
  SEVERITIES,
  type AiAnalysisRecord,
  type AiDataPolicy,
  type AiPolicy,
  type AiStatusResponse,
  type ListResponse,
  type LlmModel,
  type LlmProvider,
  type LlmRoute,
  type Page,
  type RouteWriteBody,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  Drawer,
  Field,
  IconButton,
  InlineError,
  Input,
  KeyValue,
  PageHeader,
  Panel,
  Select,
  Stat,
  Switch,
  Toolbar,
} from '../../components/ui';
import { formatConfidence, formatNumber, humanize } from '../../lib/format';
import { SEVERITY_LABEL } from '../../lib/severity';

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
            label="AI analysis"
            value={!s.service_running ? 'Not running' : s.enabled ? 'Enabled' : 'Disabled'}
            tone={!s.service_running ? 'bad' : s.enabled ? 'good' : 'default'}
            hint={s.local_only ? <Badge tone="accent">Local-only mode</Badge> : <span>External providers allowed</span>}
          />
          <Stat
            label="Providers"
            value={formatNumber(s.providers?.total)}
            hint={
              <>
                <span>{formatNumber(s.providers?.enabled)} enabled</span>
                <span>{formatNumber(s.providers?.local)} local</span>
              </>
            }
          />
          <Stat
            label="Usable routes"
            value={formatNumber(s.routes_configured)}
            hint={s.routed_tasks.length ? s.routed_tasks.map(humanize).join(', ') : `none of ${AI_TASKS.length} tasks`}
            tone={s.enabled && s.routes_configured === 0 ? 'warn' : 'default'}
          />
          <Stat
            label="Analyses (24h)"
            value={formatNumber(s.analyses_24h?.ok)}
            tone={(s.analyses_24h?.error ?? 0) > 0 ? 'warn' : 'default'}
            hint={
              <>
                <span>{formatNumber(s.analyses_24h?.error)} error</span>
                <span>{formatNumber(s.analyses_24h?.blocked_by_policy)} blocked</span>
                <span>{formatNumber(s.analyses_24h?.invalid_output)} invalid</span>
              </>
            }
          />
          <Stat
            label="Tokens (24h)"
            value={formatNumber(s.tokens_24h)}
            hint={
              <span>
                today {formatNumber(s.budget.used_today)}
                {s.budget.daily_limit !== null ? ` of ${formatNumber(s.budget.daily_limit)} budget` : ' · no daily budget'}
              </span>
            }
            tone={s.budget.daily_limit !== null && (s.budget.used_today ?? 0) >= s.budget.daily_limit ? 'bad' : 'default'}
          />
          <Stat
            label="Analysis queue"
            value={formatNumber(s.queue.automatic_pending)}
            hint={`capacity ${formatNumber(s.queue.capacity)} · ${formatNumber(s.queue.concurrency)} concurrent`}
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
  { key: 'allow_cmdline', label: 'Command lines' },
  { key: 'allow_usernames', label: 'User names' },
  { key: 'allow_ips', label: 'IP addresses' },
  { key: 'allow_hostnames', label: 'Host names' },
  { key: 'allow_file_paths', label: 'File paths' },
  { key: 'allow_raw', label: 'Raw records' },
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
  { value: '', label: 'Never' },
  ...SEVERITIES.map((s) => ({ value: s, label: `≥ ${SEVERITY_LABEL[s]}` })),
];

/** The AI policy fields that need `ai:egress` to change (REST.md "Egress fields"). */
export const EGRESS_POLICY_FIELDS = ['local_only', 'external', 'local'] as const;

export type AiPolicyPatch = Omit<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]> & Partial<Pick<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]>>;

/**
 * `PUT /ai/policy` body: only the policy fields (the server denies unknown
 * ones); a budget of 0 means unlimited and is sent as `null` (0 is rejected).
 * Without `ai:egress` the egress fields are omitted (the PUT is a partial
 * patch), so an ai:write user can save the other fields even if an
 * administrator changed the egress settings in the meantime.
 */
export function policyBody(p: AiPolicy, canEgress = true): AiPolicyPatch {
  const base = {
    enabled: p.enabled,
    auto_analyze_min_severity: p.auto_analyze_min_severity,
    verify_min_severity: p.verify_min_severity,
    verify_with_different_model: p.verify_with_different_model,
    max_events_per_prompt: p.max_events_per_prompt,
    daily_token_budget: p.daily_token_budget && p.daily_token_budget > 0 ? p.daily_token_budget : null,
  };
  return canEgress ? { ...base, ...egressBody(p) } : base;
}

function egressBody(p: AiPolicy): Pick<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]> {
  const pick = (d: AiDataPolicy): AiDataPolicy => ({
    allow_cmdline: d.allow_cmdline,
    allow_usernames: d.allow_usernames,
    allow_ips: d.allow_ips,
    allow_hostnames: d.allow_hostnames,
    allow_file_paths: d.allow_file_paths,
    allow_raw: d.allow_raw,
  });
  return { local_only: p.local_only, external: pick(p.external), local: pick(p.local) };
}

function PolicyEditor({ policy, canWrite, canEgress }: { policy: AiPolicy; canWrite: boolean; canEgress: boolean }) {
  const toast = useToast();
  const [p, setP] = useState<AiPolicy>(() => ({
    ...policy,
    external: { ...EMPTY_DATA, ...(policy.external ?? {}) },
    local: { ...EMPTY_DATA, ...(policy.local ?? {}) },
  }));
  useEffect(() => {
    setP({ ...policy, external: { ...EMPTY_DATA, ...(policy.external ?? {}) }, local: { ...EMPTY_DATA, ...(policy.local ?? {}) } });
  }, [policy]);

  const save = useApiMutation((body: AiPolicy) => api.put<AiPolicy>('/ai/policy', policyBody(body, canEgress)), {
    invalidate: ['/ai/policy', '/ai/status', '/ai/routes', '/ai/providers'],
    onSuccess: () => toast.success('AI policy saved'),
  });
  const dis = !canWrite;
  // local_only and the data-policy matrix need ai:egress (admin only)
  const egressDis = !canWrite || !canEgress;
  const refusal = egressRefusal(save.error);
  const fe = refusal ? {} : (save.error?.fieldErrors() ?? {});

  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate(p);
      }}
    >
      <div className="grid-2">
        <div className="stack-sm">
          <Switch checked={!!p.enabled} disabled={dis} onChange={(v) => setP({ ...p, enabled: v })} label="AI analysis enabled" hint="When off, no incident data is sent to any model." />
          <Switch
            checked={!!p.local_only}
            disabled={egressDis}
            onChange={(v) => setP({ ...p, local_only: v })}
            label="Local-only mode"
            hint={
              canWrite && !canEgress
                ? 'Every provider not marked as local is refused. Changing this is reserved for administrators (ai:egress).'
                : 'Every provider not marked as local is refused, whatever the routing table says.'
            }
          />
          <Switch
            checked={!!p.verify_with_different_model}
            disabled={dis}
            onChange={(v) => setP({ ...p, verify_with_different_model: v })}
            label="Verify with a different model"
            hint="The verification task must use a model other than the one that produced the verdict."
          />
        </div>
        <div className="form-grid">
          <Field label="Auto-analyse incidents" htmlFor="pol-auto" hint="Minimum severity for automatic analysis." error={fe.auto_analyze_min_severity}>
            <Select
              id="pol-auto"
              disabled={dis}
              value={p.auto_analyze_min_severity ?? ''}
              onChange={(e) => setP({ ...p, auto_analyze_min_severity: (e.target.value || null) as AiPolicy['auto_analyze_min_severity'] })}
              options={SEV_OPTIONS}
            />
          </Field>
          <Field label="Verify verdicts" htmlFor="pol-verify" hint="Minimum severity for second-model verification." error={fe.verify_min_severity}>
            <Select
              id="pol-verify"
              disabled={dis}
              value={p.verify_min_severity ?? ''}
              onChange={(e) => setP({ ...p, verify_min_severity: (e.target.value || null) as AiPolicy['verify_min_severity'] })}
              options={SEV_OPTIONS}
            />
          </Field>
          <Field label="Max events per prompt" htmlFor="pol-max" hint="1–500" error={fe.max_events_per_prompt}>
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
          <Field label="Daily token budget" htmlFor="pol-budget" hint="Prompt + completion tokens per UTC day. Empty or 0 = unlimited." error={fe.daily_token_budget}>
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
        <div className="section-title">Data policy — what may leave the server</div>
        <p className="small muted" style={{ marginTop: 0 }}>
          Fields that are not allowed are redacted or pseudonymized before a prompt is sent. External providers are
          third-party services; local providers run inside your infrastructure.
        </p>
        {canWrite && !canEgress ? (
          <p className="small" role="note" style={{ marginTop: 0 }}>
            Local-only mode and this data policy decide what may leave the server; changing them is reserved for administrators (ai:egress). The other
            policy fields can still be saved.
          </p>
        ) : null}
        <table className="table dense" style={{ maxWidth: 560 }}>
          <thead>
            <tr>
              <th>Data</th>
              <th>External providers</th>
              <th>Local providers</th>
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
                      label={<span className="sr-only">{`${f.label} to ${cls} providers`}</span>}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
      {save.error && !refusal && Object.keys(fe).length === 0 ? <InlineError error={save.error} /> : null}
      {save.error && fe.policy ? <InlineError error={fe.policy} /> : null}
      {canWrite ? (
        <div className="form-actions">
          <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
            Save policy
          </Button>
        </div>
      ) : (
        <p className="small muted">Read-only: changing the AI policy requires the ai:write permission.</p>
      )}
    </form>
  );
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

function modelLabel(m: LlmModel, providers: Map<string, LlmProvider>): string {
  const prov = m.provider_name || providers.get(m.provider_id)?.name || m.provider_id.slice(0, 8);
  const flags = [
    m.is_local ? 'local' : 'external',
    !m.enabled ? 'disabled' : null,
    m.available === false ? 'unavailable' : null,
  ].filter(Boolean);
  return `${prov} / ${m.display_name || m.model}${flags.length ? ` (${flags.join(', ')})` : ''}`;
}

/** Writable part of a route (`PUT /ai/routes/{task}` denies unknown fields). */
export function routeBody(r: LlmRoute): RouteWriteBody {
  return {
    enabled: r.enabled,
    model_id: r.model_id,
    fallback_model_ids: r.fallback_model_ids,
    temperature: r.temperature,
    max_output_tokens: r.max_output_tokens,
  };
}

function RouteRow({
  route,
  models,
  providers,
  canWrite,
  localOnly,
}: {
  route: LlmRoute;
  models: LlmModel[];
  providers: Map<string, LlmProvider>;
  canWrite: boolean;
  localOnly: boolean;
}) {
  const toast = useToast();
  const [r, setR] = useState<LlmRoute>(route);
  const [addFb, setAddFb] = useState('');
  useEffect(() => setR(route), [route]);
  const dirty = JSON.stringify(routeBody(r)) !== JSON.stringify(routeBody(route));
  const save = useApiMutation((body: LlmRoute) => api.put<LlmRoute>(`/ai/routes/${body.task}`, routeBody(body)), {
    invalidate: ['/ai/routes', '/ai/status'],
    onSuccess: () => toast.success(`Route for ${humanize(r.task)} saved`),
  });
  const primary = models.find((m) => m.id === route.model_id);
  const routeWarning = !route.configured
    ? null
    : !route.enabled
      ? null
      : route.model_id === null
        ? 'No primary model'
        : localOnly && route.is_local === false
          ? 'Primary model is not local (local-only mode)'
          : primary && !primary.enabled
            ? 'Primary model disabled'
            : primary && providers.get(primary.provider_id)?.enabled === false
              ? 'Provider disabled'
              : null;
  const options = models.map((m) => ({ value: m.id, label: modelLabel(m, providers) }));
  const nameOf = (id: string) => {
    const m = models.find((x) => x.id === id);
    return m ? modelLabel(m, providers) : `unknown model ${id.slice(0, 8)}`;
  };
  const dis = !canWrite;
  const move = (i: number, d: -1 | 1) => {
    const arr = [...r.fallback_model_ids];
    const j = i + d;
    if (j < 0 || j >= arr.length) return;
    [arr[i], arr[j]] = [arr[j] as string, arr[i] as string];
    setR({ ...r, fallback_model_ids: arr });
  };

  return (
    <tr>
      <td>
        <strong>{humanize(r.task)}</strong>
        <div className="mono faint small">{r.task}</div>
        <div style={{ marginTop: 2 }}>
          {!route.configured ? (
            <Badge tone="muted">Not configured</Badge>
          ) : route.usable ? (
            <Badge tone="good">Usable</Badge>
          ) : (
            <Badge tone="warn" title={routeWarning ?? 'The AI router cannot serve this task with the current models and policy.'}>
              Not usable{routeWarning ? `: ${routeWarning}` : ''}
            </Badge>
          )}
        </div>
        {save.error ? <InlineError error={save.error} /> : null}
      </td>
      <td>
        <Switch checked={r.enabled} disabled={dis} onChange={(v) => setR({ ...r, enabled: v })} label={<span className="sr-only">Enable {r.task}</span>} />
      </td>
      <td style={{ minWidth: 220 }}>
        <Select
          aria-label={`Primary model for ${r.task}`}
          disabled={dis}
          value={r.model_id ?? ''}
          onChange={(e) => setR({ ...r, model_id: e.target.value || null })}
          placeholder="(no model)"
          options={options}
        />
      </td>
      <td style={{ minWidth: 240 }}>
        <ol className="stack-sm" style={{ margin: 0, paddingLeft: 18 }}>
          {r.fallback_model_ids.map((id, i) => (
            <li key={id}>
              <span className="row" style={{ flexWrap: 'nowrap', gap: 2 }}>
                <span className="small truncate grow">{nameOf(id)}</span>
                {canWrite ? (
                  <>
                    <IconButton label="Move up" disabled={i === 0} onClick={() => move(i, -1)}>
                      <ArrowUp size={12} />
                    </IconButton>
                    <IconButton label="Move down" disabled={i === r.fallback_model_ids.length - 1} onClick={() => move(i, 1)}>
                      <ArrowDown size={12} />
                    </IconButton>
                    <IconButton label="Remove fallback" onClick={() => setR({ ...r, fallback_model_ids: r.fallback_model_ids.filter((x) => x !== id) })}>
                      <X size={12} />
                    </IconButton>
                  </>
                ) : null}
              </span>
            </li>
          ))}
        </ol>
        {canWrite ? (
          <div className="row" style={{ flexWrap: 'nowrap', marginTop: 4 }}>
            <Select
              aria-label={`Add fallback for ${r.task}`}
              value={addFb}
              onChange={(e) => setAddFb(e.target.value)}
              placeholder="Add fallback…"
              options={options.filter((o) => o.value !== r.model_id && !r.fallback_model_ids.includes(o.value))}
            />
            <IconButton
              label="Add fallback"
              disabled={!addFb}
              onClick={() => {
                setR({ ...r, fallback_model_ids: [...r.fallback_model_ids, addFb] });
                setAddFb('');
              }}
            >
              <Plus size={14} />
            </IconButton>
          </div>
        ) : r.fallback_model_ids.length === 0 ? (
          <span className="muted">—</span>
        ) : null}
      </td>
      <td style={{ width: 90 }}>
        <Input
          aria-label={`Temperature for ${r.task}`}
          mono
          type="number"
          step="0.05"
          min={0}
          max={2}
          disabled={dis}
          value={r.temperature}
          onChange={(e) => setR({ ...r, temperature: Number(e.target.value) })}
        />
      </td>
      <td style={{ width: 110 }}>
        <Input
          aria-label={`Max output tokens for ${r.task}`}
          mono
          type="number"
          min={1}
          disabled={dis}
          value={r.max_output_tokens}
          onChange={(e) => setR({ ...r, max_output_tokens: Number(e.target.value) })}
        />
      </td>
      <td>
        {canWrite ? (
          <Button size="sm" variant={dirty ? 'primary' : 'secondary'} disabled={!dirty} loading={save.isPending} onClick={() => save.mutate(r)}>
            Save
          </Button>
        ) : null}
      </td>
    </tr>
  );
}

function RoutingPanel({ canWrite, localOnly }: { canWrite: boolean; localOnly: boolean }) {
  const routesQ = useApiQuery<ListResponse<LlmRoute>>('/ai/routes');
  const modelsQ = useApiQuery<ListResponse<LlmModel>>('/ai/models');
  const provQ = useApiQuery<ListResponse<LlmProvider>>('/ai/providers');
  const models = asItems(modelsQ.data);
  const providers = useMemo(() => new Map(asItems(provQ.data).map((p) => [p.id, p])), [provQ.data]);

  return (
    <QueryState query={routesQ}>
      {(data) => {
        // the server returns one entry per task, in AiTask order
        const rows = asItems(data);
        return (
          <>
            {models.length === 0 && !modelsQ.isPending ? (
              <div className="banner banner-info">
                No models are configured yet. Add a provider and its models under <Link to="/ai/providers">LLM Providers</Link>.
              </div>
            ) : null}
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Task</th>
                    <th>Enabled</th>
                    <th>Model</th>
                    <th>Fallbacks (in order)</th>
                    <th>Temp.</th>
                    <th>Max output</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <RouteRow key={r.task} route={r} models={models} providers={providers} canWrite={canWrite} localOnly={localOnly} />
                  ))}
                </tbody>
              </table>
            </div>
          </>
        );
      }}
    </QueryState>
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
    <Drawer open onOpenChange={(o) => !o && onClose()} title="AI analysis">
      <QueryState query={q}>
        {(a) => (
          <div className="stack">
            <div className="banner banner-info">Advisory output: AI never changes incident status or approves actions.</div>
            {a.injection_suspected ? (
              <div className="banner banner-warn">Prompt-injection markers were detected in the incident data sent to the model.</div>
            ) : null}
            {a.error ? <div className="banner banner-error">{a.error}</div> : null}
            <KeyValue
              items={[
                ['Status', <Badge tone={ANALYSIS_STATUS_TONE[a.status] ?? 'neutral'}>{humanize(a.status)}</Badge>],
                ['Task', humanize(a.task)],
                ['Incident', a.incident_id ? <Link className="mono" to={`/incidents/${a.incident_id}`}>{a.incident_id}</Link> : '—'],
                ['Model', <span className="mono">{[a.provider_name, a.model].filter(Boolean).join(' / ') || '—'}</span>],
                ['Trigger', a.automatic ? 'Automatic' : a.requested_by_name ? `On demand by ${a.requested_by_name}` : 'On demand'],
                ['Verdict', a.verdict ? humanize(a.verdict) : '—'],
                ['Severity', a.severity !== null ? <SeverityBadge value={a.severity} compact /> : '—'],
                ['Confidence', formatConfidence(a.confidence)],
                ['Tokens', `${formatNumber(a.prompt_tokens)} prompt / ${formatNumber(a.completion_tokens)} completion`],
                ['Duration', a.duration_ms !== null ? `${formatNumber(a.duration_ms)} ms` : '—'],
                ['Time', <Time value={a.created_at} />],
              ]}
            />
            <div className="section-title">Result</div>
            <JsonView value={a.result} />
            <div className="section-title">Request metadata (redactions, attempts)</div>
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
    { id: 'ts', header: 'Time', cell: (a) => <Time value={a.created_at} />, sortValue: (a) => a.created_at, width: 110 },
    {
      id: 'incident',
      header: 'Incident',
      cell: (a) =>
        a.incident_id ? (
          <Link className="mono" to={`/incidents/${a.incident_id}`} onClick={(e) => e.stopPropagation()}>
            {a.incident_id.slice(0, 8)}
          </Link>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'task', header: 'Task', cell: (a) => humanize(a.task), sortValue: (a) => a.task },
    {
      id: 'status',
      header: 'Status',
      cell: (a) => (
        <div style={{ minWidth: 0 }}>
          <span className="row" style={{ gap: 4, flexWrap: 'nowrap' }}>
            <Badge tone={ANALYSIS_STATUS_TONE[a.status] ?? 'neutral'}>{humanize(a.status)}</Badge>
            {a.injection_suspected ? (
              <Badge tone="warn" title="Prompt-injection markers detected in the input">
                Injection?
              </Badge>
            ) : null}
          </span>
          {a.status !== 'ok' && a.error ? (
            <div className="small muted truncate" style={{ maxWidth: 320 }} title={a.error}>
              {a.error}
            </div>
          ) : null}
        </div>
      ),
      sortValue: (a) => a.status,
    },
    {
      id: 'trigger',
      header: 'Trigger',
      cell: (a) => (a.automatic ? <span className="muted">Automatic</span> : <span>{a.requested_by_name ?? 'On demand'}</span>),
      hideBelow: 'md',
    },
    { id: 'verdict', header: 'Verdict', cell: (a) => (a.verdict ? humanize(a.verdict) : <span className="muted">—</span>) },
    { id: 'sev', header: 'Severity', cell: (a) => (a.severity !== null && a.severity !== undefined ? <SeverityBadge value={a.severity} compact /> : <span className="muted">—</span>), hideBelow: 'md' },
    { id: 'conf', header: 'Confidence', cell: (a) => <span className="mono">{formatConfidence(a.confidence)}</span>, align: 'right', hideBelow: 'md' },
    { id: 'model', header: 'Model', cell: (a) => <span className="mono small">{[a.provider_name, a.model].filter(Boolean).join(' / ') || '—'}</span>, hideBelow: 'md' },
    {
      id: 'tokens',
      header: 'Tokens',
      cell: (a) => <span className="mono">{formatNumber((a.prompt_tokens ?? 0) + (a.completion_tokens ?? 0))}</span>,
      align: 'right',
      hideBelow: 'sm',
    },
    { id: 'dur', header: 'Duration', cell: (a) => <span className="mono">{a.duration_ms !== null && a.duration_ms !== undefined ? `${formatNumber(a.duration_ms)} ms` : '—'}</span>, align: 'right', hideBelow: 'sm' },
  ];
  return (
    <>
      <Toolbar>
        <Select
          aria-label="Status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setOffset(0);
          }}
          placeholder="Any status"
          options={['ok', 'error', 'blocked_by_policy', 'invalid_output'].map((s) => ({ value: s, label: humanize(s) }))}
        />
        <Select
          aria-label="Task"
          value={task}
          onChange={(e) => {
            setTask(e.target.value);
            setOffset(0);
          }}
          placeholder="Any task"
          options={AI_TASKS.map((t) => ({ value: t, label: humanize(t) }))}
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
              empty="No analyses match these filters."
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
      <PageHeader
        title="AI Center"
        icon={<Bot size={20} />}
        subtitle="LLM analysis is advisory: deterministic detection stays authoritative, models have no tools and never change incident status."
        actions={
          <Link className="btn btn-secondary" to="/ai/providers">
            LLM providers
          </Link>
        }
      />
      <StatusPanel />
      <Panel title="Policy" id="ai-policy">
        <QueryState query={policyQ}>{(p) => <PolicyEditor policy={p} canWrite={canWrite} canEgress={can('ai:egress')} />}</QueryState>
      </Panel>
      <Panel title="Task routing" id="ai-routes" flush>
        <div style={{ padding: '10px 14px 0' }} className="small muted">
          Each analysis task uses its primary model; fallbacks are tried in order when the primary fails or is unavailable.
        </div>
        <RoutingPanel canWrite={canWrite} localOnly={policyQ.data?.local_only ?? false} />
      </Panel>
      <Panel title="Recent analyses" id="ai-analyses">
        <AnalysesPanel />
      </Panel>
    </div>
  );
}
