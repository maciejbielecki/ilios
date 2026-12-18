import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Puzzle, Save, Settings2, Trash2, Upload } from 'lucide-react';
import { Link } from 'react-router';
import { EgressRefusalBanner, egressRefusal } from '../../components/Egress';
import { api, ApiError, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type {
  Agent,
  AgentPolicy,
  CapabilityStatus,
  EffectiveConfigResponse,
  InstalledModule,
  JsonSchema,
  ListResponse,
  ModuleCatalogEntry,
  ModuleConfig,
  ModuleManifest,
  OsFamily,
  ScopeType,
  ServerModule,
  SignatureStatus,
  SignerRevokeResult,
  SystemRecord,
  TrustedSigner,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { CapabilityBadge, HealthBadge, OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, OsSelect, SystemSelect } from '../../components/filters';
import { JsonView } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  ConfirmButton,
  Drawer,
  EmptyState,
  Field,
  InlineError,
  Input,
  KeyValue,
  Modal,
  PageHeader,
  Panel,
  Select,
  Skeleton,
  Switch,
  Tabs,
  Textarea,
  Toolbar,
} from '../../components/ui';
import { formatNumber, humanize, shortId } from '../../lib/format';
import { validateSchema, withDefaults } from '../../lib/schema';
import { useUrlState } from '../../lib/urlState';

const EMPTY_SCHEMA: JsonSchema = { type: 'object', properties: {} };
const CAP_STATUSES: CapabilityStatus[] = ['supported', 'limited', 'unavailable', 'not_implemented'];

/** Normalize catalog entries (nested `manifest` or flat). */
function catalogManifest(e: ModuleCatalogEntry): ModuleManifest {
  const m = e.manifest;
  return {
    id: m?.id ?? e.id ?? '',
    name: m?.name ?? e.name ?? m?.id ?? e.id ?? '',
    version: m?.version ?? e.version ?? '',
    description: m?.description ?? e.description ?? '',
    kind: m?.kind ?? e.kind ?? 'agent',
    platforms: m?.platforms ?? e.platforms ?? [],
    dependencies: m?.dependencies ?? [],
    config_schema: m?.config_schema ?? e.config_schema ?? EMPTY_SCHEMA,
    default_settings: m?.default_settings ?? e.default_settings ?? {},
    enabled_by_default: m?.enabled_by_default ?? false,
    capabilities: m?.capabilities ?? [],
    permissions: m?.permissions ?? [],
    docs: m?.docs ?? '',
  };
}

function osCapabilityTotals(e: ModuleCatalogEntry, os: OsFamily): Partial<Record<CapabilityStatus, number>> | null {
  const caps = e.capability_summary?.[os];
  if (!caps) return null;
  const out: Partial<Record<CapabilityStatus, number>> = {};
  for (const counts of Object.values(caps)) {
    for (const [st, n] of Object.entries(counts ?? {})) out[st as CapabilityStatus] = (out[st as CapabilityStatus] ?? 0) + (n ?? 0);
  }
  return out;
}

function CapSummary({ entry }: { entry: ModuleCatalogEntry }) {
  const rows = (['windows', 'linux'] as OsFamily[])
    .map((os) => [os, osCapabilityTotals(entry, os)] as const)
    .filter(([, t]) => t && Object.keys(t).length);
  if (rows.length === 0) return <span className="muted">—</span>;
  return (
    <div className="stack-sm" style={{ gap: 3 }}>
      {rows.map(([os, t]) => (
        <div className="row" key={os} style={{ gap: 6 }}>
          <OsBadge os={os} />
          {CAP_STATUSES.filter((s) => t?.[s]).map((s) => (
            <span key={s} className="row" style={{ gap: 2 }}>
              <CapabilityBadge status={s} />
              <span className="mono small">×{t?.[s]}</span>
            </span>
          ))}
        </div>
      ))}
    </div>
  );
}

function scopeLabel(t: string, id: string | null, systems: SystemRecord[], agents: Agent[]): string {
  if (t === 'global') return 'Global';
  if (t === 'system') return `System ${systems.find((s) => s.id === id)?.name ?? shortId(id)}`;
  const a = agents.find((x) => x.id === id);
  return `Agent ${a ? a.name || a.hostname : shortId(id)}`;
}

// ---------------------------------------------------------------------------
// Scope selector
// ---------------------------------------------------------------------------

function ScopeBar({
  scopeType,
  scopeId,
  onChange,
}: {
  scopeType: ScopeType;
  scopeId: string;
  onChange: (t: ScopeType, id: string) => void;
}) {
  return (
    <div className="row">
      <Select
        aria-label="Configuration scope"
        value={scopeType}
        onChange={(e) => onChange(e.target.value as ScopeType, '')}
        options={[
          { value: 'global', label: 'Scope: global (all agents)' },
          { value: 'system', label: 'Scope: system' },
          { value: 'agent', label: 'Scope: single agent' },
        ]}
      />
      {scopeType === 'system' ? <SystemSelect value={scopeId} onChange={(v) => onChange('system', v)} required /> : null}
      {scopeType === 'agent' ? <AgentSelect value={scopeId} onChange={(v) => onChange('agent', v)} allLabel="Select an agent" /> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Module config editor
// ---------------------------------------------------------------------------

function ModuleConfigEditor({
  entry,
  scopeType,
  scopeId,
  canWrite,
  systems,
  agents,
}: {
  entry: ModuleCatalogEntry;
  scopeType: ScopeType;
  scopeId: string | null;
  canWrite: boolean;
  systems: SystemRecord[];
  agents: Agent[];
}) {
  const toast = useToast();
  const m = catalogManifest(entry);
  const schema = m.config_schema && typeof m.config_schema === 'object' ? m.config_schema : EMPTY_SCHEMA;
  const allQ = useApiQuery<ListResponse<ModuleConfig>>('/module-configs', { limit: 500 });
  const effQ = useApiQuery<EffectiveConfigResponse>(scopeType === 'agent' && scopeId ? `/agents/${scopeId}/config` : null);
  const overrides = asItems(allQ.data).filter((c) => c.module_id === m.id);
  const here = overrides.find((c) => c.scope_type === scopeType && (scopeType === 'global' ? !c.scope_id : c.scope_id === scopeId));

  const initial = () => ({
    enabled: here?.enabled ?? m.enabled_by_default,
    settings: withDefaults(schema, here?.settings ?? m.default_settings ?? {}) as Record<string, unknown>,
  });
  const [state, setState] = useState(initial);
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const key = `${m.id}|${scopeType}|${scopeId}|${here?.id ?? ''}|${here?.updated_at ?? ''}`;
  const lastKey = useRef(key);
  useEffect(() => {
    if (lastKey.current !== key) {
      lastKey.current = key;
      setState(initial());
      setClientErrors({});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const save = useApiMutation(
    () =>
      api.put<ModuleConfig>('/module-configs', {
        scope_type: scopeType,
        scope_id: scopeType === 'global' ? null : scopeId,
        module_id: m.id,
        enabled: state.enabled,
        settings: state.settings,
      }),
    {
      invalidate: ['/module-configs', '/agents', '/module-catalog'],
      onSuccess: () => toast.success(`Configuration of ${m.name} saved`, 'Affected agents pick it up with their next heartbeat.'),
    },
  );
  const del = useApiMutation((id: string) => api.del(`/module-configs/${id}`), {
    invalidate: ['/module-configs', '/agents'],
    onSuccess: () => toast.success('Override removed', 'The value from the broader scope applies again.'),
    onError: (e) => toast.error('Could not remove override', e.message),
  });

  const serverErrors: Record<string, string> = {};
  if (save.error instanceof ApiError) {
    for (const [k, v] of Object.entries(save.error.fieldErrors())) serverErrors[k.replace(/^settings\.?/, '')] = v;
  }
  const errors = { ...serverErrors, ...clientErrors };
  const needsScopeId = scopeType !== 'global' && !scopeId;
  const effectiveSource = effQ.data?.source_scope?.[m.id];

  function submit(e: FormEvent) {
    e.preventDefault();
    const errs = validateSchema(schema, state.settings);
    setClientErrors(errs);
    if (Object.keys(errs).length === 0) save.mutate();
  }

  return (
    <div className="stack">
      <div>
        <div className="row-between">
          <div>
            <h3 style={{ fontSize: 15 }}>{m.name}</h3>
            <div className="mono small faint">
              {m.id} · v{m.version}
            </div>
          </div>
          <div className="row">
            {m.platforms.length ? m.platforms.map((p) => <OsBadge key={p} os={p} />) : <Badge tone="neutral">Cross-platform</Badge>}
          </div>
        </div>
        {m.description ? <p className="muted">{m.description}</p> : null}
      </div>

      <div className="section-title">Where this module is configured</div>
      <QueryState query={allQ} compact skeletonRows={2}>
        {() => (
          <div className="stack-sm">
            {overrides.length === 0 ? (
              <span className="muted small">No overrides anywhere — manifest defaults apply ({m.enabled_by_default ? 'enabled' : 'disabled'} by default).</span>
            ) : (
              <ul className="stack-sm" style={{ margin: 0, paddingLeft: 18 }}>
                {overrides.map((o) => (
                  <li key={o.id} className="small">
                    <strong>{scopeLabel(o.scope_type, o.scope_id, systems, agents)}</strong> — {o.enabled ? 'enabled' : 'disabled'}, updated <Time value={o.updated_at} />
                  </li>
                ))}
              </ul>
            )}
            {scopeType === 'agent' && scopeId ? (
              effQ.isError ? (
                <ErrorPanel error={effQ.error} compact />
              ) : effectiveSource ? (
                <span className="small">
                  Effective value for this agent comes from: <Badge tone="accent">{humanize(effectiveSource)}</Badge>
                </span>
              ) : null
            ) : null}
            <span className="small">
              At the selected scope:{' '}
              {here ? <Badge tone="accent">Override defined</Badge> : <Badge tone="muted">Inherited (no override here)</Badge>}
            </span>
          </div>
        )}
      </QueryState>

      {needsScopeId ? (
        <div className="banner banner-info">Select a {scopeType} above to edit its configuration.</div>
      ) : (
        <form className="stack" onSubmit={submit} noValidate>
          <Switch
            checked={state.enabled}
            disabled={!canWrite}
            onChange={(v) => setState({ ...state, enabled: v })}
            label={`Module enabled at ${scopeType} scope`}
          />
          <SchemaForm schema={schema} value={state.settings} onChange={(v) => setState({ ...state, settings: v })} errors={errors} disabled={!canWrite} idPrefix={`mc-${m.id}`} />
          <InlineError error={save.error && Object.keys(serverErrors).length === 0 ? save.error : null} />
          {canWrite ? (
            <div className="form-actions">
              {here ? (
                <ConfirmButton
                  variant="ghost"
                  icon={<Trash2 size={14} />}
                  title="Remove override"
                  message={<>Remove the {scopeType} override of <span className="mono">{m.id}</span>? The broader scope (or the manifest default) applies again.</>}
                  confirmLabel="Remove"
                  onConfirm={() => del.mutateAsync(here.id)}
                >
                  Remove override
                </ConfirmButton>
              ) : null}
              <Button variant="ghost" onClick={() => setState(initial())}>
                Reset
              </Button>
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                {here ? 'Save override' : 'Create override'}
              </Button>
            </div>
          ) : (
            <p className="small muted">Read-only: changing module configuration requires modules:write.</p>
          )}
        </form>
      )}

      <div className="section-title">Capabilities reported by agents</div>
      <CapabilityTable entry={entry} />
      {m.permissions.length ? (
        <KeyValue items={[['Required privileges', <span className="mono small">{m.permissions.join(', ')}</span>]]} />
      ) : null}
      {m.docs ? (
        <details>
          <summary className="section-title" style={{ cursor: 'pointer' }}>
            Documentation
          </summary>
          <Markdown source={m.docs} />
        </details>
      ) : null}
    </div>
  );
}

function CapabilityTable({ entry }: { entry: ModuleCatalogEntry }) {
  const sum = entry.capability_summary ?? {};
  const rows: { os: OsFamily; cap: string; counts: Partial<Record<CapabilityStatus, number>> }[] = [];
  for (const os of ['windows', 'linux'] as OsFamily[]) {
    for (const [cap, counts] of Object.entries(sum[os] ?? {})) rows.push({ os, cap, counts: counts ?? {} });
  }
  if (rows.length === 0) return <p className="muted small">No capability reports yet.</p>;
  return (
    <div className="table-wrap">
      <table className="table dense cap-matrix">
        <thead>
          <tr>
            <th>Capability</th>
            <th>OS</th>
            {CAP_STATUSES.map((s) => (
              <th key={s} style={{ textAlign: 'right' }}>
                <CapabilityBadge status={s} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.os}-${r.cap}`}>
              <td>{r.cap}</td>
              <td>
                <OsBadge os={r.os} />
              </td>
              {CAP_STATUSES.map((s) => (
                <td key={s} className="mono" style={{ textAlign: 'right' }}>
                  {r.counts[s] ? r.counts[s] : <span className="faint">0</span>}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      <p className="field-hint">Number of agents reporting each status. Per-host mechanism and detail text are on each agent’s page.</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Agent policy editor
// ---------------------------------------------------------------------------

type Tri = '' | 'true' | 'false';
interface PolicyFormState {
  heartbeat_interval_secs: string;
  batch_max_events: string;
  batch_max_delay_ms: string;
  buffer_max_mb: string;
  collect_cmdline: Tri;
  collect_raw: Tri;
  collect_usernames: Tri;
  redact_patterns: string;
  max_field_len: string;
}

function policyToForm(p: AgentPolicy['policy'] | undefined): PolicyFormState {
  const pr = (p?.privacy ?? {}) as Partial<NonNullable<AgentPolicy['policy']['privacy']>>;
  const tri = (b: boolean | undefined): Tri => (b === undefined ? '' : b ? 'true' : 'false');
  const s = (n: number | undefined) => (n === undefined || n === null ? '' : String(n));
  return {
    heartbeat_interval_secs: s(p?.heartbeat_interval_secs),
    batch_max_events: s(p?.batch_max_events),
    batch_max_delay_ms: s(p?.batch_max_delay_ms),
    buffer_max_mb: s(p?.buffer_max_mb),
    collect_cmdline: tri(pr.collect_cmdline),
    collect_raw: tri(pr.collect_raw),
    collect_usernames: tri(pr.collect_usernames),
    redact_patterns: (pr.redact_patterns ?? []).join('\n'),
    max_field_len: s(pr.max_field_len),
  };
}

function formToPolicy(f: PolicyFormState): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const num = (k: keyof PolicyFormState, target: Record<string, unknown>, name: string) => {
    if (f[k] !== '') target[name] = Number(f[k]);
  };
  num('heartbeat_interval_secs', out, 'heartbeat_interval_secs');
  num('batch_max_events', out, 'batch_max_events');
  num('batch_max_delay_ms', out, 'batch_max_delay_ms');
  num('buffer_max_mb', out, 'buffer_max_mb');
  const privacy: Record<string, unknown> = {};
  for (const k of ['collect_cmdline', 'collect_raw', 'collect_usernames'] as const) if (f[k] !== '') privacy[k] = f[k] === 'true';
  const pats = f.redact_patterns.split('\n').map((s) => s.trim()).filter(Boolean);
  if (pats.length) privacy.redact_patterns = pats;
  num('max_field_len', privacy, 'max_field_len');
  if (Object.keys(privacy).length) out.privacy = privacy;
  return out;
}

const TRI_OPTIONS = [
  { value: '', label: 'Inherit' },
  { value: 'true', label: 'Yes' },
  { value: 'false', label: 'No' },
];

function AgentPolicyEditor({ scopeType, scopeId, canWrite }: { scopeType: ScopeType; scopeId: string | null; canWrite: boolean }) {
  const toast = useToast();
  const disabledScope = scopeType !== 'global' && !scopeId;
  const q = useApiQuery<ListResponse<AgentPolicy>>(disabledScope ? null : '/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? undefined : scopeId ?? undefined });
  const current = asItems(q.data).find((p) => p.scope_type === scopeType && (scopeType === 'global' ? !p.scope_id : p.scope_id === scopeId));
  const [f, setF] = useState<PolicyFormState>(() => policyToForm(current?.policy));
  const k = `${scopeType}|${scopeId}|${current?.id ?? ''}|${current?.updated_at ?? ''}`;
  const lastK = useRef(k);
  useEffect(() => {
    if (lastK.current !== k) {
      lastK.current = k;
      setF(policyToForm(current?.policy));
    }
  }, [k, current]);
  const save = useApiMutation(
    () => api.put('/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? null : scopeId, policy: formToPolicy(f) }),
    {
      invalidate: ['/agent-policies', '/agents'],
      onSuccess: () => toast.success('Agent policy saved'),
    },
  );
  const fe: Record<string, string> = {};
  if (save.error) for (const [key, v] of Object.entries(save.error.fieldErrors())) fe[key.replace(/^policy\./, '').replace(/^privacy\./, '')] = v;

  if (disabledScope) return <div className="banner banner-info">Select a {scopeType} above to edit its agent policy.</div>;
  const dis = !canWrite;
  const numField = (key: keyof PolicyFormState, label: string, hint?: string) => (
    <Field label={label} htmlFor={`ap-${key}`} hint={hint ?? 'Empty = inherit'} error={fe[key]}>
      <Input id={`ap-${key}`} mono type="number" min={0} disabled={dis} value={f[key]} onChange={(e) => setF({ ...f, [key]: e.target.value })} />
    </Field>
  );
  return (
    <QueryState query={q} skeletonRows={4}>
      {() => (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <p className="small muted" style={{ margin: 0 }}>
            Runtime settings layered like module configuration (global → system → agent). Empty fields inherit from the broader scope.
            {current ? (
              <>
                {' '}
                Last changed <Time value={current.updated_at} />.
              </>
            ) : (
              ' No policy is defined at this scope yet.'
            )}
          </p>
          <div className="form-grid">
            {numField('heartbeat_interval_secs', 'Heartbeat interval (s)')}
            {numField('batch_max_events', 'Max events per batch')}
            {numField('batch_max_delay_ms', 'Max batch delay (ms)')}
            {numField('buffer_max_mb', 'Local buffer limit (MiB)')}
          </div>
          <div className="section-title">Privacy (enforced on the agent)</div>
          <div className="form-grid">
            <Field label="Collect command lines" htmlFor="ap-cmd">
              <Select id="ap-cmd" disabled={dis} value={f.collect_cmdline} onChange={(e) => setF({ ...f, collect_cmdline: e.target.value as Tri })} options={TRI_OPTIONS} />
            </Field>
            <Field label="Collect user names" htmlFor="ap-users" hint="When off, user names are replaced by a stable salted hash.">
              <Select id="ap-users" disabled={dis} value={f.collect_usernames} onChange={(e) => setF({ ...f, collect_usernames: e.target.value as Tri })} options={TRI_OPTIONS} />
            </Field>
            <Field label="Collect raw records" htmlFor="ap-raw">
              <Select id="ap-raw" disabled={dis} value={f.collect_raw} onChange={(e) => setF({ ...f, collect_raw: e.target.value as Tri })} options={TRI_OPTIONS} />
            </Field>
            {numField('max_field_len', 'Max field length (chars)')}
            <Field label="Redaction patterns" htmlFor="ap-redact" className="full" hint="Case-insensitive regular expressions, one per line. Empty = inherit (defaults redact passwords, tokens and URL credentials)." error={fe.redact_patterns}>
              <Textarea id="ap-redact" mono rows={4} disabled={dis} value={f.redact_patterns} onChange={(e) => setF({ ...f, redact_patterns: e.target.value })} />
            </Field>
          </div>
          <InlineError error={save.error && Object.keys(fe).length === 0 ? save.error : null} />
          {canWrite ? (
            <div className="form-actions">
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                Save agent policy
              </Button>
            </div>
          ) : null}
        </form>
      )}
    </QueryState>
  );
}

// ---------------------------------------------------------------------------
// Agent modules tab
// ---------------------------------------------------------------------------

function AgentModulesTab({ canWrite }: { canWrite: boolean }) {
  const [u, setU] = useUrlState({ scope_type: 'global', scope_id: '', os: '', module: '' });
  const scopeType = (['global', 'system', 'agent'].includes(u.scope_type) ? u.scope_type : 'global') as ScopeType;
  const scopeId = scopeType === 'global' ? null : u.scope_id || null;
  const catQ = useApiQuery<ListResponse<ModuleCatalogEntry>>('/module-catalog', { os: u.os });
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  const scopedQ = useApiQuery<ListResponse<ModuleConfig>>(scopeType !== 'global' && !scopeId ? null : '/module-configs', {
    scope_type: scopeType,
    scope_id: scopeId ?? undefined,
  });
  const systems = asItems(sysQ.data);
  const agents = asItems(agQ.data);
  const entries = asItems(catQ.data);
  const overriddenHere = useMemo(() => new Set(asItems(scopedQ.data).filter((c) => c.scope_type === scopeType).map((c) => c.module_id)), [scopedQ.data, scopeType]);
  const selected = entries.find((e) => catalogManifest(e).id === u.module) ?? null;

  const cols: Column<ModuleCatalogEntry>[] = [
    {
      id: 'name',
      header: 'Module',
      cell: (e) => {
        const m = catalogManifest(e);
        return (
          <div>
            <div>{m.name}</div>
            <div className="mono faint small">{m.id}</div>
          </div>
        );
      },
      sortValue: (e) => catalogManifest(e).id,
    },
    { id: 'version', header: 'Version', cell: (e) => <span className="mono">{catalogManifest(e).version}</span>, hideBelow: 'md' },
    { id: 'kind', header: 'Kind', cell: (e) => humanize(catalogManifest(e).kind), hideBelow: 'md' },
    {
      id: 'platforms',
      header: 'OS',
      cell: (e) => {
        const p = catalogManifest(e).platforms;
        return p.length ? <span className="row" style={{ gap: 4 }}>{p.map((o) => <OsBadge key={o} os={o} />)}</span> : <Badge tone="neutral">Any</Badge>;
      },
    },
    { id: 'agents', header: 'Agents', cell: (e) => <span className="mono">{formatNumber(e.agents_reporting)}</span>, align: 'right', sortValue: (e) => e.agents_reporting ?? 0 },
    { id: 'caps', header: 'Capabilities', cell: (e) => <CapSummary entry={e} />, hideBelow: 'sm' },
    {
      id: 'scope',
      header: 'Here',
      cell: (e) => (overriddenHere.has(catalogManifest(e).id) ? <Badge tone="accent">Override</Badge> : <span className="faint small">inherited</span>),
    },
  ];

  return (
    <div className="stack">
      <Panel>
        <div className="row-between">
          <ScopeBar scopeType={scopeType} scopeId={u.scope_id} onChange={(t, id) => setU({ scope_type: t, scope_id: id })} />
          <div style={{ flex: '0 0 auto', minWidth: 140 }}>
            <OsSelect value={u.os} onChange={(v) => setU({ os: v })} />
          </div>
        </div>
      </Panel>
      <div className="split-wide">
        <Panel title="Agent module catalog" flush>
          <QueryState
            query={catQ}
            isEmpty={(d) => asItems(d).length === 0}
            empty={<EmptyState title="No agent modules known yet">The catalog is built from the module reports of enrolled agents.</EmptyState>}
          >
            {(d) => (
              <DataTable
                columns={cols}
                rows={asItems(d)}
                rowKey={(e) => catalogManifest(e).id}
                onRowClick={(e) => setU({ module: catalogManifest(e).id })}
                activeKey={u.module || null}
              />
            )}
          </QueryState>
        </Panel>
        <Panel title="Configuration">
          {selected ? (
            <ModuleConfigEditor entry={selected} scopeType={scopeType} scopeId={scopeId} canWrite={canWrite} systems={systems} agents={agents} />
          ) : catQ.isPending ? (
            <Skeleton rows={4} />
          ) : (
            <p className="muted">Select a module to view and edit its configuration at the chosen scope.</p>
          )}
        </Panel>
      </div>
      <Panel title={`Agent runtime policy — ${scopeLabel(scopeType, scopeId, systems, agents)}`}>
        <AgentPolicyEditor scopeType={scopeType} scopeId={scopeId} canWrite={canWrite} />
      </Panel>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Server modules & plugins
// ---------------------------------------------------------------------------

const SIG_TONE: Record<SignatureStatus, 'neutral' | 'good' | 'warn' | 'bad'> = {
  builtin: 'neutral',
  verified: 'good',
  unsigned: 'warn',
  invalid: 'bad',
  untrusted_signer: 'bad',
};

function SignatureBadge({ status, signer }: { status: SignatureStatus | string; signer?: string | null }) {
  return (
    <Badge tone={SIG_TONE[status as SignatureStatus] ?? 'neutral'} title={signer ? `Signed by ${signer}` : undefined}>
      {status === 'builtin' ? 'Built-in' : humanize(status)}
    </Badge>
  );
}

/** Why the enable switch of a server module is not usable (null = usable). */
export function toggleBlockReason(m: ServerModule): string | null {
  // `toggle_supported` is derived on the server from the same rule PATCH enforces.
  if (!m.toggle_supported) {
    return m.id === 'core.server'
      ? 'The server core module cannot be disabled.'
      : 'This built-in module is always on; detection is controlled through rules and settings.';
  }
  if (m.source === 'plugin' && !m.enabled && m.signature_status !== 'verified') {
    return 'Plugins can only be enabled when their signature is verified by a trusted signer.';
  }
  return null;
}

/** Server refusal of a module action, with its code and details (missing / required_by). */
function RefusalBanner({ title, error, onDismiss }: { title: string; error: ApiError; onDismiss: () => void }) {
  const d = (error.details ?? {}) as { missing?: unknown; required_by?: unknown };
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(', ') : null);
  const missing = list(d.missing);
  const requiredBy = list(d.required_by);
  return (
    <div className="banner banner-error" role="alert">
      <div style={{ flex: 1 }}>
        <strong>{title}</strong> <span className="mono small">{error.code}</span>
        <div>{error.message}</div>
        {missing ? <div className="small">Enable first: <span className="mono">{missing}</span></div> : null}
        {requiredBy ? <div className="small">Required by: <span className="mono">{requiredBy}</span></div> : null}
      </div>
      <Button size="sm" variant="ghost" onClick={onDismiss}>
        Dismiss
      </Button>
    </div>
  );
}

function ModuleSettingsDialog({ id, canWrite, onClose }: { id: string; canWrite: boolean; onClose: () => void }) {
  // the list has no manifest: the settings schema comes from the detail
  const q = useApiQuery<ServerModule>(`/modules/${encodeURIComponent(id)}`, undefined, { placeholderData: undefined });
  return (
    <Modal open wide onOpenChange={(o) => !o && onClose()} title={`Settings — ${q.data?.name ?? id}`}>
      <QueryState query={q}>{(m) => <ModuleSettingsForm mod={m} canWrite={canWrite} onClose={onClose} />}</QueryState>
    </Modal>
  );
}

function ModuleSettingsForm({ mod, canWrite, onClose }: { mod: ServerModule; canWrite: boolean; onClose: () => void }) {
  const toast = useToast();
  const schema = mod.manifest?.config_schema ?? EMPTY_SCHEMA;
  const [settings, setSettings] = useState<Record<string, unknown>>(
    () => withDefaults(schema, mod.settings ?? mod.manifest?.default_settings ?? {}) as Record<string, unknown>,
  );
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const save = useApiMutation(() => api.patch<ServerModule>(`/modules/${encodeURIComponent(mod.id)}`, { settings }), {
    invalidate: ['/modules'],
    onSuccess: () => {
      toast.success(`Settings of ${mod.name} saved`);
      onClose();
    },
  });
  const refusal = egressRefusal(save.error);
  const serverErrors: Record<string, string> = {};
  if (save.error && !refusal) for (const [k, v] of Object.entries(save.error.fieldErrors())) serverErrors[k.replace(/^settings\.?/, '')] = v;
  // the server reports schema mismatches as one message under "settings"
  const settingsError = serverErrors[''];
  delete serverErrors[''];
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        const errs = validateSchema(schema, settings);
        setClientErrors(errs);
        if (Object.keys(errs).length === 0) save.mutate();
      }}
    >
      {Object.keys(schema.properties ?? {}).length === 0 ? <p className="muted">This module declares no settings.</p> : null}
      <SchemaForm schema={schema} value={settings} onChange={setSettings} errors={{ ...serverErrors, ...clientErrors }} disabled={!canWrite} secretMode="edit" idPrefix={`sm-${mod.id}`} />
      {settingsError ? (
        <div className="banner banner-error" role="alert">
          {settingsError}
        </div>
      ) : null}
      {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
      <InlineError error={save.error && !refusal && Object.keys(save.error.fieldErrors()).length === 0 ? save.error : null} />
      {canWrite ? (
        <div className="form-actions">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={save.isPending}>
            Save
          </Button>
        </div>
      ) : null}
    </form>
  );
}

function ModuleDetailDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApiQuery<ServerModule>(`/modules/${encodeURIComponent(id)}`, undefined, { placeholderData: undefined });
  return (
    <Drawer open onOpenChange={(o) => !o && onClose()} title={<span className="mono">{id}</span>}>
      <QueryState query={q}>
        {(m) => (
          <div className="stack">
            {m.description ? <p className="muted" style={{ margin: 0 }}>{m.description}</p> : null}
            <KeyValue
              items={[
                ['Name', m.name],
                ['Version', <span className="mono">{m.version}</span>],
                ['Kind', humanize(m.kind)],
                ['Source', humanize(m.source)],
                ['Enabled', m.enabled ? 'Yes' : 'No'],
                ['Running', m.source === 'plugin' ? (m.running ? 'Loaded in the sandbox' : 'Not loaded') : null],
                ['Plugin kind', m.plugin?.plugin_kind ? <span className="mono">{String(m.plugin.plugin_kind)}</span> : null],
                ['Signature', <SignatureBadge status={m.signature_status} signer={m.signer_name} />],
                ['Signer', m.signer_name],
                ['Package SHA-256', m.sha256 ? <span className="mono break small">{m.sha256}</span> : null],
                ['Health', <HealthBadge state={m.health?.state} detail={m.health?.detail} />],
                ['Health detail', m.health?.detail],
                ['Enable switch', toggleBlockReason({ ...m, enabled: true }) === null ? 'Supported' : 'Not supported (always on)'],
                ['Settings', m.id === 'ai.analysis' ? 'The AI policy (AI center)' : m.settings_supported ? 'Editable here' : 'None here (configured in their own pages)'],
                ['Installed', <Time value={m.installed_at} absolute />],
                ['Updated', <Time value={m.updated_at} absolute />],
              ]}
            />
            {m.manifest?.docs ? <Markdown source={m.manifest.docs} /> : null}
            {m.manifest?.config_schema && Object.keys(m.manifest.config_schema.properties ?? {}).length ? (
              <>
                <div className="section-title">Settings schema</div>
                <JsonView value={m.manifest.config_schema} />
              </>
            ) : null}
            <div className="section-title">Manifest</div>
            <JsonView value={m.manifest} />
          </div>
        )}
      </QueryState>
    </Drawer>
  );
}

function ServerModulesTab({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const [f, setF] = useUrlState({ kind: '', source: '', smod: '' });
  const q = useApiQuery<ServerModule[]>('/modules', { kind: f.kind, source: f.source });
  const [settingsFor, setSettingsFor] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [refusal, setRefusal] = useState<{ title: string; error: ApiError } | null>(null);
  const [installed, setInstalled] = useState<InstalledModule | null>(null);

  const toggle = useApiMutation(
    (v: { id: string; enabled: boolean }) => api.patch<ServerModule>(`/modules/${encodeURIComponent(v.id)}`, { enabled: v.enabled }),
    {
      invalidate: ['/modules'],
      onSuccess: (m) => {
        setRefusal(null);
        toast.success(`${m.name} ${m.enabled ? 'enabled' : 'disabled'}`);
      },
      onError: (e, v) => setRefusal({ title: `Could not ${v.enabled ? 'enable' : 'disable'} ${v.id}`, error: e }),
    },
  );
  const del = useApiMutation((id: string) => api.del(`/modules/${encodeURIComponent(id)}`), {
    invalidate: ['/modules', '/modules/signers'],
    onSuccess: () => {
      setRefusal(null);
      toast.success('Plugin removed');
    },
    onError: (e, id) => setRefusal({ title: `Could not remove ${id}`, error: e }),
  });
  const upload = useApiMutation(
    (f: File) => {
      const fd = new FormData();
      fd.append('file', f);
      return api.upload<InstalledModule>('/modules/install', fd);
    },
    {
      invalidate: ['/modules', '/modules/signers'],
      onSuccess: (m) => {
        setInstalled(m);
        toast.success(`Plugin ${m.id} installed (disabled)`);
        setFile(null);
        if (fileRef.current) fileRef.current.value = '';
      },
    },
  );
  const uploadFieldError = upload.error?.fieldErrors().file;

  const kinds = Array.from(new Set((q.data ?? []).map((m) => m.kind))).sort();
  const cols: Column<ServerModule>[] = [
    {
      id: 'name',
      header: 'Module',
      cell: (m) => (
        <div>
          <button type="button" className="th-sort" style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--link)' }} onClick={() => setF({ smod: m.id })}>
            {m.name}
          </button>
          <div className="mono faint small">{m.id}</div>
        </div>
      ),
      sortValue: (m) => m.id,
    },
    { id: 'version', header: 'Version', cell: (m) => <span className="mono">{m.version}</span>, hideBelow: 'md' },
    { id: 'kind', header: 'Kind', cell: (m) => humanize(m.kind), sortValue: (m) => m.kind },
    {
      id: 'source',
      header: 'Source',
      cell: (m) => (
        <span className="row" style={{ gap: 4 }}>
          <Badge tone={m.source === 'plugin' ? 'info' : 'neutral'}>{humanize(m.source)}</Badge>
          {m.source === 'plugin' && m.running ? <Badge tone="good">Running</Badge> : null}
        </span>
      ),
    },
    { id: 'sig', header: 'Signature', cell: (m) => <SignatureBadge status={m.signature_status} signer={m.signer_name} />, hideBelow: 'md' },
    { id: 'health', header: 'Health', cell: (m) => <HealthBadge state={m.health?.state} detail={m.health?.detail} /> },
    {
      id: 'enabled',
      header: 'Enabled',
      cell: (m) => {
        const reason = toggleBlockReason(m);
        return (
          <span title={reason ?? undefined}>
            <Switch
              checked={m.enabled}
              disabled={!canWrite || reason !== null || (toggle.isPending && toggle.variables?.id === m.id)}
              onChange={(v) => toggle.mutate({ id: m.id, enabled: v })}
              label={<span className="sr-only">Enable {m.name}</span>}
            />
          </span>
        );
      },
    },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (m) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 4, justifyContent: 'flex-end' }}>
          {m.id === 'ai.analysis' ? (
            <Link className="btn btn-sm" to="/ai" title="The ai.analysis settings are the AI policy">
              AI policy
            </Link>
          ) : m.settings_supported ? (
            <Button size="sm" icon={<Settings2 size={13} />} onClick={() => setSettingsFor(m.id)}>
              Settings
            </Button>
          ) : null}
          {canWrite && m.source === 'plugin' ? (
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title="Remove plugin" message={<>Remove plugin <span className="mono">{m.id}</span> and its package?</>} confirmLabel="Remove" onConfirm={() => del.mutateAsync(m.id)}>
              Remove
            </ConfirmButton>
          ) : null}
        </span>
      ),
    },
  ];

  return (
    <div className="stack">
      {canWrite ? (
        <Panel title="Install plugin">
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (file) upload.mutate(file);
            }}
          >
            <div className="row">
              <input
                ref={fileRef}
                type="file"
                aria-label="Plugin package"
                className="input"
                style={{ maxWidth: 380, paddingTop: 4 }}
                onChange={(e) => {
                  setFile(e.target.files?.[0] ?? null);
                  upload.reset();
                  setInstalled(null);
                }}
              />
              <Button type="submit" variant="primary" icon={<Upload size={14} />} disabled={!file} loading={upload.isPending}>
                Upload
              </Button>
            </div>
            <span className="small muted">
              Packages are verified against trusted signers and stored disabled. Only plugins with a verified signature can be enabled; they run in a WebAssembly sandbox.
            </span>
            {upload.error ? (
              <div className="banner banner-error" role="alert">
                <div>
                  <strong>Upload rejected</strong> <span className="mono small">{upload.error.code}</span>
                  <div>{uploadFieldError ?? upload.error.message}</div>
                </div>
              </div>
            ) : null}
            {installed ? (
              <div className={`banner ${installed.signature_status === 'verified' ? 'banner-info' : 'banner-warn'}`} role="status">
                Installed <span className="mono">{installed.id}</span> {installed.version} (disabled) — signature: <SignatureBadge status={installed.signature_status} signer={installed.signer_name} />
                {installed.signature_status !== 'verified' ? ' It cannot be enabled until a trusted signer verifies it.' : null}
              </div>
            ) : null}
          </form>
        </Panel>
      ) : null}
      {refusal ? <RefusalBanner title={refusal.title} error={refusal.error} onDismiss={() => setRefusal(null)} /> : null}
      <Panel title="Server modules & plugins" flush>
        <div style={{ padding: '12px 14px 0' }}>
          <Toolbar>
            <Select aria-label="Kind" value={f.kind} onChange={(e) => setF({ kind: e.target.value })} placeholder="Any kind" options={Array.from(new Set([...kinds, ...(f.kind ? [f.kind] : [])])).map((k) => ({ value: k, label: humanize(k) }))} />
            <Select aria-label="Source" value={f.source} onChange={(e) => setF({ source: e.target.value })} placeholder="Built-in and plugins" options={[{ value: 'builtin', label: 'Built-in' }, { value: 'plugin', label: 'Plugins' }]} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => <DataTable columns={cols} rows={d} rowKey={(m) => m.id} activeKey={f.smod || null} empty="No server modules match." />}
        </QueryState>
      </Panel>
      {settingsFor ? <ModuleSettingsDialog id={settingsFor} canWrite={canWrite} onClose={() => setSettingsFor(null)} /> : null}
      {f.smod ? <ModuleDetailDrawer id={f.smod} onClose={() => setF({ smod: '' })} /> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Trusted signers
// ---------------------------------------------------------------------------

function SignersTab({ canManage }: { canManage: boolean }) {
  const toast = useToast();
  const q = useApiQuery<TrustedSigner[]>('/modules/signers');
  const [form, setForm] = useState({ name: '', public_key: '' });
  const add = useApiMutation(() => api.post<TrustedSigner>('/modules/signers', { name: form.name.trim(), public_key: form.public_key.trim() }), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (s) => {
      toast.success('Trusted signer added', `Key id ${s.key_id}. Installed plugins were re-verified.`);
      setForm({ name: '', public_key: '' });
    },
  });
  const revoke = useApiMutation((id: string) => api.del<SignerRevokeResult>(`/modules/signers/${id}`), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (r) =>
      toast.success('Signer revoked', r?.disabled_plugins?.length ? `Disabled plugins: ${r.disabled_plugins.join(', ')}` : 'No enabled plugin was signed by this key.'),
    onError: (e) => toast.error('Could not revoke signer', e.message),
  });
  const fe = add.error?.fieldErrors() ?? {};
  const cols: Column<TrustedSigner>[] = [
    {
      id: 'name',
      header: 'Name',
      cell: (s) => (
        <div>
          <strong>{s.name}</strong>
          {s.added_by_name ? <div className="small faint">added by {s.added_by_name}</div> : null}
        </div>
      ),
      sortValue: (s) => s.name,
    },
    { id: 'kid', header: 'Key id', cell: (s) => <span className="mono small">{s.key_id || '—'}</span> },
    { id: 'key', header: 'Ed25519 public key', cell: (s) => <span className="mono small break">{s.public_key}</span>, hideBelow: 'md' },
    { id: 'plugins', header: 'Plugins', align: 'right', cell: (s) => formatNumber(s.plugin_count), sortValue: (s) => s.plugin_count },
    { id: 'added', header: 'Added', cell: (s) => <Time value={s.added_at} />, hideBelow: 'md' },
    { id: 'state', header: 'State', cell: (s) => (s.revoked_at ? <Badge tone="bad">Revoked <Time value={s.revoked_at} /></Badge> : <Badge tone="good">Trusted</Badge>) },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (s) =>
        canManage && !s.revoked_at ? (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title="Revoke signer" message={<>Revoke <strong>{s.name}</strong>? Enabled plugins signed by this key are disabled and can no longer be enabled.</>} confirmLabel="Revoke" onConfirm={() => revoke.mutateAsync(s.id)}>
            Revoke
          </ConfirmButton>
        ) : null,
    },
  ];
  return (
    <div className="stack">
      <Panel title="Trusted plugin signers" flush>
        <QueryState query={q}>{(d) => <DataTable columns={cols} rows={d} rowKey={(s) => s.id} empty="No trusted signers. Unsigned or untrusted plugins cannot be enabled." />}</QueryState>
      </Panel>
      {canManage ? (
        <Panel title="Add trusted signer">
          <form
            className="form-grid"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Field label="Name" htmlFor="sg-name" required error={fe.name}>
              <Input id="sg-name" maxLength={128} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Public key (base64 Ed25519)" htmlFor="sg-key" required error={fe.public_key}>
              <Input id="sg-key" mono value={form.public_key} onChange={(e) => setForm({ ...form, public_key: e.target.value })} />
            </Field>
            <div className="full form-actions">
              <InlineError error={add.error && Object.keys(fe).length === 0 ? add.error : null} />
              <Button type="submit" variant="primary" loading={add.isPending} disabled={!form.name.trim() || !form.public_key.trim()}>
                Add signer
              </Button>
            </div>
          </form>
        </Panel>
      ) : (
        <p className="small muted">Adding or revoking signers requires the pki:manage permission.</p>
      )}
    </div>
  );
}

export default function ModulesPage() {
  const { can } = useAuth();
  const canWrite = can('modules:write');
  const [u, setU] = useUrlState({ tab: 'agent' });
  return (
    <div className="stack">
      <PageHeader
        title="Modules"
        icon={<Puzzle size={20} />}
        subtitle="Agent collectors with their real per-host capabilities, layered configuration (global → system → agent), server modules and signed plugins."
      />
      <Tabs
        value={u.tab}
        onValueChange={(v) => setU({ tab: v })}
        tabs={[
          { value: 'agent', label: 'Agent modules', content: <AgentModulesTab canWrite={canWrite} /> },
          { value: 'server', label: 'Server modules & plugins', content: <ServerModulesTab canWrite={canWrite} /> },
          { value: 'signers', label: 'Trusted signers', content: <SignersTab canManage={can('pki:manage')} /> },
        ]}
      />
    </div>
  );
}
