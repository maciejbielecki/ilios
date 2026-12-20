import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { Pencil, Plug, Plus, RefreshCw, Trash2, X } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type {
  AiStatusResponse,
  ListResponse,
  LlmModel,
  LlmProvider,
  ProviderKind,
  ProviderTestResult,
  ProviderWriteBody,
  RefreshModelsResult,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, Time } from '../../components/badges';
import { EgressRefusalBanner, egressRefusal } from '../../components/Egress';
import { DataTable, type Column } from '../../components/DataTable';
import { EmptyState } from '../../components/ui';
import { ErrorDetail } from '../../components/ErrorDetail';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  Checkbox,
  ConfirmButton,
  Field,
  IconButton,
  InlineError,
  Input,
  KeyValue,
  Modal,
  Panel,
  Select,
  Switch,
  Textarea,
} from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { AiHeader } from './AiHeader';
import { providersSummary } from './aiFlow';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';

// ---------------------------------------------------------------------------
// Provider form
// ---------------------------------------------------------------------------

export interface ProviderForm {
  name: string;
  kind: string;
  base_url: string;
  api_key: string;
  clear_key: boolean;
  is_local: boolean;
  /** Admin override (ai:egress): trust `is_local` without the address check. */
  trusted_endpoint: boolean;
  timeout_secs: string;
  max_retries: string;
  headers: { k: string; v: string }[];
  replace_headers: boolean;
  settings: string;
}

export function initialForm(p: LlmProvider | null, kinds: ProviderKind[]): ProviderForm {
  if (p) {
    return {
      name: p.name,
      kind: p.kind,
      base_url: p.base_url ?? '',
      api_key: '',
      clear_key: false,
      is_local: p.is_local,
      trusted_endpoint: p.trusted_endpoint ?? false,
      timeout_secs: String(p.timeout_secs ?? 60),
      max_retries: String(p.max_retries ?? 2),
      headers: [],
      replace_headers: false,
      settings: p.settings && Object.keys(p.settings).length ? JSON.stringify(p.settings, null, 2) : '',
    };
  }
  const k = kinds[0];
  return {
    name: '',
    kind: k?.kind ?? '',
    base_url: k?.default_base_url ?? '',
    api_key: '',
    clear_key: false,
    is_local: k?.is_local_default ?? false,
    trusted_endpoint: false,
    timeout_secs: '60',
    max_retries: '2',
    headers: [],
    replace_headers: true,
    settings: '',
  };
}

/**
 * Build the POST/PATCH body. The server denies unknown fields; on edit only
 * changed fields are sent. Secrets: `api_key` omitted = keep, `""` = clear;
 * `extra_headers` replaces the whole stored map (`{}` clears it).
 */
export function providerBody(f: ProviderForm, provider: LlmProvider | null): ProviderWriteBody | string {
  let settings: Record<string, unknown> = {};
  if (f.settings.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(f.settings);
    } catch {
      return 'Settings must be valid JSON.';
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return 'Settings must be a JSON object.';
    settings = parsed as Record<string, unknown>;
  }
  const headers: Record<string, string> = {};
  for (const { k, v } of f.headers) if (k.trim()) headers[k.trim()] = v;
  const timeout = Number(f.timeout_secs);
  const retries = Number(f.max_retries);
  if (!provider) {
    const body: ProviderWriteBody = {
      name: f.name.trim(),
      kind: f.kind,
      is_local: f.is_local,
      timeout_secs: timeout,
      max_retries: retries,
    };
    if (f.base_url.trim()) body.base_url = f.base_url.trim();
    if (f.trusted_endpoint) body.trusted_endpoint = true;
    if (f.api_key) body.api_key = f.api_key;
    if (Object.keys(headers).length) body.extra_headers = headers;
    if (Object.keys(settings).length) body.settings = settings;
    return body;
  }
  const body: ProviderWriteBody = {};
  if (f.name.trim() !== provider.name) body.name = f.name.trim();
  if (f.base_url.trim() !== (provider.base_url ?? '')) body.base_url = f.base_url.trim();
  if (f.is_local !== provider.is_local) body.is_local = f.is_local;
  // only sent when changed: a different value without ai:egress is 403
  if (f.trusted_endpoint !== (provider.trusted_endpoint ?? false)) body.trusted_endpoint = f.trusted_endpoint;
  if (timeout !== provider.timeout_secs) body.timeout_secs = timeout;
  if (retries !== provider.max_retries) body.max_retries = retries;
  if (JSON.stringify(settings) !== JSON.stringify(provider.settings ?? {})) body.settings = settings;
  if (f.api_key) body.api_key = f.api_key;
  else if (f.clear_key) body.api_key = '';
  if (f.replace_headers) body.extra_headers = headers;
  return body;
}

function ProviderDialog({
  open,
  onOpenChange,
  provider,
  kinds,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  provider: LlmProvider | null;
  kinds: ProviderKind[];
}) {
  const toast = useToast();
  const { can } = useAuth();
  const canEgress = can('ai:egress');
  const [f, setF] = useState<ProviderForm>(() => initialForm(provider, kinds));
  const [localErr, setLocalErr] = useState<string | null>(null);
  const [confirmTrust, setConfirmTrust] = useState(false);
  const editing = provider !== null;
  const kind = kinds.find((k) => k.kind === f.kind);
  // a URL change by a user without ai:egress drops the stored trust (server rule)
  const trustWillReset = editing && provider.trusted_endpoint && !canEgress && f.base_url.trim() !== (provider.base_url ?? '');

  const save = useApiMutation(
    (body: ProviderWriteBody) =>
      editing ? api.patch<LlmProvider>(`/ai/providers/${provider.id}`, body) : api.post<LlmProvider>('/ai/providers', body),
    {
      invalidate: ['/ai/providers', '/ai/models', '/ai/routes', '/ai/status'],
      onSuccess: () => {
        toast.success(editing ? 'Provider updated' : 'Provider created');
        onOpenChange(false);
      },
    },
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    setLocalErr(null);
    const body = providerBody(f, provider);
    if (typeof body === 'string') {
      setLocalErr(body);
      return;
    }
    if (editing && Object.keys(body).length === 0) {
      onOpenChange(false);
      return;
    }
    save.mutate(body);
  }

  const refusal = egressRefusal(save.error);
  const fe = refusal ? {} : (save.error?.fieldErrors() ?? {});

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      wide
      title={editing ? `Edit provider ${provider.name}` : 'Add LLM provider'}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" form="provider-form" loading={save.isPending} disabled={!f.name.trim() || !f.kind}>
            {editing ? 'Save' : 'Create'}
          </Button>
        </>
      }
    >
      <form id="provider-form" className="form-grid" onSubmit={submit}>
        <Field label="Name" htmlFor="pf-name" required error={fe.name}>
          <Input id="pf-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
        </Field>
        <Field label="Kind" htmlFor="pf-kind" required error={fe.kind} hint={editing ? 'The kind cannot be changed after creation.' : kind?.notes}>
          <Select
            id="pf-kind"
            value={f.kind}
            disabled={editing}
            onChange={(e) => {
              const k = kinds.find((x) => x.kind === e.target.value);
              setF({ ...f, kind: e.target.value, base_url: k?.default_base_url ?? f.base_url, is_local: k?.is_local_default ?? f.is_local });
            }}
            options={(editing && !kinds.some((k) => k.kind === f.kind) ? [{ value: f.kind, label: f.kind }] : []).concat(
              kinds.map((k) => ({ value: k.kind, label: `${k.label}${k.is_local_default ? ' (local)' : ''}` })),
            )}
          />
        </Field>
        <Field label="Endpoint (base URL)" htmlFor="pf-url" className="full" error={fe.base_url} hint={kind?.default_base_url ? `Default: ${kind.default_base_url}` : 'Custom or self-hosted endpoint.'}>
          <Input id="pf-url" mono value={f.base_url} onChange={(e) => setF({ ...f, base_url: e.target.value })} placeholder={kind?.default_base_url} />
        </Field>
        {trustWillReset ? (
          <div className="full banner banner-warn" role="note">
            This provider&apos;s endpoint is marked trusted by an administrator. Saving a different URL removes that trust: the new address must then pass
            the local-address check (or an administrator must trust it again).
          </div>
        ) : null}
        <Field
          label="API key"
          htmlFor="pf-key"
          className="full"
          error={fe.api_key}
          hint={
            editing && provider.has_api_key
              ? 'A key is stored. Leave empty to keep it. Keys are write-only and never shown again.'
              : kind?.needs_api_key
                ? 'This provider kind requires an API key. Write-only.'
                : 'Optional. Write-only.'
          }
        >
          <Input
            id="pf-key"
            mono
            type="password"
            autoComplete="new-password"
            value={f.api_key}
            disabled={f.clear_key}
            placeholder={editing && provider.has_api_key ? 'Stored — leave empty to keep' : ''}
            onChange={(e) => setF({ ...f, api_key: e.target.value })}
          />
        </Field>
        {editing && provider.has_api_key ? (
          <div className="full">
            <Checkbox checked={f.clear_key} onChange={(v) => setF({ ...f, clear_key: v, api_key: '' })} label="Remove the stored API key" />
          </div>
        ) : null}
        <Field label="Timeout (seconds)" htmlFor="pf-timeout" error={fe.timeout_secs}>
          <Input id="pf-timeout" mono type="number" min={1} value={f.timeout_secs} onChange={(e) => setF({ ...f, timeout_secs: e.target.value })} />
        </Field>
        <Field label="Max retries" htmlFor="pf-retries" error={fe.max_retries}>
          <Input id="pf-retries" mono type="number" min={0} value={f.max_retries} onChange={(e) => setF({ ...f, max_retries: e.target.value })} />
        </Field>
        <div className="full stack-sm">
          <Switch
            checked={f.is_local}
            onChange={(v) => setF({ ...f, is_local: v })}
            label="Local provider"
            hint="Runs inside your own infrastructure. Accepted only for loopback or private-network addresses (checked by the server, also before every request), unless the endpoint is trusted. Only local providers are used when local-only AI mode is on."
          />
          {fe.is_local ? (
            <div className="field-error" role="alert">
              {fe.is_local}
            </div>
          ) : null}
        </div>
        <div className="full stack-sm">
          {canEgress ? (
            <Switch
              checked={f.trusted_endpoint}
              onChange={(v) => (v ? setConfirmTrust(true) : setF({ ...f, trusted_endpoint: false }))}
              label="Trusted endpoint (administrator override)"
              hint="Treat this endpoint as local although its address is outside the private ranges, e.g. a GPU host reached through a VPN with public addressing. Not possible for a hosted service on its default endpoint."
            />
          ) : (
            <p className="field-hint" style={{ margin: 0 }}>
              Trusted endpoint: <strong>{f.trusted_endpoint ? 'yes' : 'no'}</strong>. Marking an endpoint outside the private address ranges as local
              is reserved for administrators (ai:egress).
            </p>
          )}
          {fe.trusted_endpoint ? (
            <div className="field-error" role="alert">
              {fe.trusted_endpoint}
            </div>
          ) : null}
        </div>
        <div className="full stack-sm">
          <div className="section-title">Extra HTTP headers</div>
          {editing && provider.extra_header_names.length > 0 ? (
            <p className="field-hint">
              Stored: <span className="mono">{provider.extra_header_names.join(', ')}</span> (values are write-only)
            </p>
          ) : null}
          {editing ? (
            <Checkbox
              checked={f.replace_headers}
              onChange={(v) => setF({ ...f, replace_headers: v })}
              label={provider.has_extra_headers ? 'Replace the stored headers (write-only; current values are not shown)' : 'Set extra headers'}
            />
          ) : null}
          {!editing || f.replace_headers ? (
            <>
              {f.headers.map((h, i) => (
                <div className="row" key={i} style={{ flexWrap: 'nowrap' }}>
                  <Input aria-label="Header name" mono placeholder="Header-Name" value={h.k} onChange={(e) => setF({ ...f, headers: f.headers.map((x, j) => (j === i ? { ...x, k: e.target.value } : x)) })} />
                  <Input
                    aria-label="Header value"
                    mono
                    type="password"
                    autoComplete="off"
                    placeholder="value"
                    value={h.v}
                    onChange={(e) => setF({ ...f, headers: f.headers.map((x, j) => (j === i ? { ...x, v: e.target.value } : x)) })}
                  />
                  <IconButton label="Remove header" onClick={() => setF({ ...f, headers: f.headers.filter((_, j) => j !== i) })}>
                    <X size={14} />
                  </IconButton>
                </div>
              ))}
              <div>
                <Button size="sm" icon={<Plus size={14} />} onClick={() => setF({ ...f, headers: [...f.headers, { k: '', v: '' }] })}>
                  Add header
                </Button>
              </div>
              {editing && f.headers.length === 0 ? (
                <p className="field-hint">Saving with no rows removes all stored headers. The stored map is replaced as a whole.</p>
              ) : null}
            </>
          ) : null}
        </div>
        <Field
          label="Kind-specific settings (JSON)"
          htmlFor="pf-settings"
          className="full"
          error={fe.settings}
          hint={
            <>
              Optional JSON object. The accepted keys are listed in the settings schema of the{' '}
              <Link to={`/modules?tab=server&smod=ai.${f.kind}`}>ai.{f.kind || 'kind'}</Link> module manifest.
            </>
          }
        >
          <Textarea id="pf-settings" mono rows={4} value={f.settings} onChange={(e) => setF({ ...f, settings: e.target.value })} />
        </Field>
        <div className="full">
          {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
          <InlineError error={localErr ?? (save.error && !refusal && (Object.keys(fe).length === 0 || fe.provider) ? save.error : null)} />
        </div>
      </form>
      <Modal
        open={confirmTrust}
        onOpenChange={setConfirmTrust}
        title="Trust this endpoint as local?"
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmTrust(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setF({ ...f, trusted_endpoint: true });
                setConfirmTrust(false);
              }}
            >
              Trust endpoint
            </Button>
          </>
        }
      >
        <div className="stack-sm">
          <p style={{ margin: 0 }}>
            You assert that <span className="mono break">{f.base_url.trim() || kind?.default_base_url || 'this endpoint'}</span> is inside your own
            infrastructure. The server then skips its local-address checks for this provider.
          </p>
          <p style={{ margin: 0 }}>
            While it is marked local, it receives the data the policy allows for <strong>local</strong> providers (for example command lines, user names, IPs
            and host names) and stays usable in local-only mode.
          </p>
          <p className="small muted" style={{ margin: 0 }}>
            The change is audited. It takes effect when you save the provider; a later URL change by a user without ai:egress removes the trust.
          </p>
        </div>
      </Modal>
    </Modal>
  );
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

function ModelDialog({
  open,
  onOpenChange,
  providerId,
  model,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  providerId: string;
  model: LlmModel | null;
}) {
  const toast = useToast();
  const [f, setF] = useState({
    model: model?.model ?? '',
    display_name: model?.display_name ?? '',
    context_tokens: model?.context_tokens?.toString() ?? '',
    max_output_tokens: model?.max_output_tokens?.toString() ?? '',
  });
  const num = (s: string) => (s.trim() === '' ? null : Number(s));
  const save = useApiMutation(
    () =>
      model
        ? api.patch(`/ai/models/${model.id}`, { display_name: f.display_name, context_tokens: num(f.context_tokens), max_output_tokens: num(f.max_output_tokens) })
        : api.post('/ai/models', {
            provider_id: providerId,
            model: f.model.trim(),
            display_name: f.display_name || undefined,
            context_tokens: num(f.context_tokens) ?? undefined,
            max_output_tokens: num(f.max_output_tokens) ?? undefined,
          }),
    {
      invalidate: ['/ai/models', '/ai/routes'],
      onSuccess: () => {
        toast.success(model ? 'Model updated' : 'Model added');
        onOpenChange(false);
      },
    },
  );
  const fe = save.error?.fieldErrors() ?? {};
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={model ? `Edit model ${model.model}` : 'Add model manually'}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={save.isPending} disabled={!f.model.trim()} onClick={() => save.mutate()}>
            Save
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Model id" htmlFor="mf-model" required className="full" error={fe.model} hint="The provider-side model identifier.">
          <Input id="mf-model" mono value={f.model} disabled={!!model} onChange={(e) => setF({ ...f, model: e.target.value })} />
        </Field>
        <Field label="Display name" htmlFor="mf-name" className="full" error={fe.display_name}>
          <Input id="mf-name" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
        </Field>
        <Field label="Context tokens" htmlFor="mf-ctx" error={fe.context_tokens}>
          <Input id="mf-ctx" mono type="number" min={1} value={f.context_tokens} onChange={(e) => setF({ ...f, context_tokens: e.target.value })} />
        </Field>
        <Field label="Max output tokens" htmlFor="mf-out" error={fe.max_output_tokens}>
          <Input id="mf-out" mono type="number" min={1} value={f.max_output_tokens} onChange={(e) => setF({ ...f, max_output_tokens: e.target.value })} />
        </Field>
        <div className="full">
          <InlineError error={save.error && Object.keys(fe).length === 0 ? save.error : null} />
        </div>
      </div>
    </Modal>
  );
}

function ModelsTable({ provider, models, canWrite }: { provider: LlmProvider; models: LlmModel[]; canWrite: boolean }) {
  const toast = useToast();
  const [edit, setEdit] = useState<LlmModel | null>(null);
  const [adding, setAdding] = useState(false);
  const patch = useApiMutation((v: { id: string; enabled: boolean }) => api.patch(`/ai/models/${v.id}`, { enabled: v.enabled }), {
    invalidate: ['/ai/models', '/ai/routes'],
    onError: (e) => toast.error('Could not update model', e.message),
  });
  const del = useApiMutation((id: string) => api.del(`/ai/models/${id}`), {
    invalidate: ['/ai/models', '/ai/routes'],
    onSuccess: () => toast.success('Model removed'),
    onError: (e) => toast.error('Could not remove model', e.message),
  });

  const cols: Column<LlmModel>[] = [
    {
      id: 'model',
      header: 'Model',
      cell: (m) => (
        <div>
          <span className="mono">{m.model}</span>
          {m.display_name && m.display_name !== m.model ? <div className="small muted">{m.display_name}</div> : null}
        </div>
      ),
      sortValue: (m) => m.model,
    },
    { id: 'ctx', header: 'Context', cell: (m) => <span className="mono">{formatNumber(m.context_tokens)}</span>, align: 'right', sortValue: (m) => m.context_tokens ?? 0 },
    { id: 'out', header: 'Max output', cell: (m) => <span className="mono">{formatNumber(m.max_output_tokens)}</span>, align: 'right' },
    { id: 'avail', header: 'Available', cell: (m) => <BoolBadge value={m.available} yes="Available" no="Unavailable" /> },
    { id: 'checked', header: 'Checked', cell: (m) => <Time value={m.last_checked_at} />, hideBelow: 'md' },
    {
      id: 'enabled',
      header: 'Enabled',
      cell: (m) => (
        <Switch checked={m.enabled} disabled={!canWrite || patch.isPending} onChange={(v) => patch.mutate({ id: m.id, enabled: v })} label={<span className="sr-only">Enable {m.model}</span>} />
      ),
    },
    {
      id: 'actions',
      header: '',
      cell: (m) =>
        canWrite ? (
          <span className="row" style={{ flexWrap: 'nowrap', gap: 2 }}>
            <IconButton label="Edit token limits" onClick={() => setEdit(m)}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={14} />}
              title="Remove model"
              message={<>Remove <span className="mono">{m.model}</span>? Routes that use it lose this model.</>}
              confirmLabel="Remove"
              onConfirm={() => del.mutateAsync(m.id)}
            >
              Remove
            </ConfirmButton>
          </span>
        ) : null,
      align: 'right',
    },
  ];

  return (
    <div className="stack-sm">
      <div className="row-between">
        <div className="section-title" style={{ margin: 0 }}>
          Models ({models.length})
        </div>
        {canWrite ? (
          <Button size="sm" icon={<Plus size={14} />} onClick={() => setAdding(true)}>
            Add model
          </Button>
        ) : null}
      </div>
      <DataTable columns={cols} rows={models} rowKey={(m) => m.id} dense empty="No models yet. Use “Refresh models” to discover them, or add one manually." />
      {adding ? <ModelDialog open onOpenChange={setAdding} providerId={provider.id} model={null} /> : null}
      {edit ? <ModelDialog open onOpenChange={(o) => !o && setEdit(null)} providerId={provider.id} model={edit} /> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Provider card
// ---------------------------------------------------------------------------

function ProviderCard({
  provider,
  kinds,
  models,
  canWrite,
  localOnly,
  breaker,
  onEdit,
}: {
  provider: LlmProvider;
  kinds: ProviderKind[];
  models: LlmModel[];
  canWrite: boolean;
  /** Local-only AI mode is on (from `/ai/status`). */
  localOnly: boolean;
  breaker: AiStatusResponse['breakers'][string] | undefined;
  onEdit: () => void;
}) {
  const toast = useToast();
  const [result, setResult] = useState<ProviderTestResult | null>(null);
  const [refreshed, setRefreshed] = useState<RefreshModelsResult | null>(null);
  const kind = kinds.find((k) => k.kind === provider.kind);
  // the server refuses (409 local_only_mode) to contact a non-local provider in local-only mode
  const blocked = localOnly && !provider.is_local;
  const blockedReason = 'Local-only AI mode is on: non-local providers are never contacted (not even for tests).';
  const toggle = useApiMutation((enabled: boolean) => api.patch(`/ai/providers/${provider.id}`, { enabled }), {
    invalidate: ['/ai/providers', '/ai/routes', '/ai/status'],
    onError: (e) => toast.error('Could not update provider', e.message),
  });
  const test = useApiMutation(() => api.post<ProviderTestResult>(`/ai/providers/${provider.id}/test`), {
    invalidate: ['/ai/providers', '/ai/status'],
    onMutate: () => setResult(null),
    onSuccess: (r) => setResult(r),
  });
  const refresh = useApiMutation(() => api.post<RefreshModelsResult>(`/ai/providers/${provider.id}/refresh-models`), {
    invalidate: ['/ai/models', '/ai/routes', '/ai/providers'],
    onMutate: () => setRefreshed(null),
    onSuccess: (r) => setRefreshed(r),
  });
  const callError = test.error ?? refresh.error;
  const del = useApiMutation(() => api.del(`/ai/providers/${provider.id}`), {
    invalidate: ['/ai/providers', '/ai/models', '/ai/routes', '/ai/status'],
    onSuccess: () => toast.success('Provider deleted'),
    onError: (e) => toast.error('Could not delete provider', e.message),
  });

  return (
    <Panel
      title={
        <span className="row" style={{ textTransform: 'none', letterSpacing: 0 }}>
          <span className="ai-provider-name">{provider.name}</span>
          <Badge tone="neutral">{kind?.label ?? provider.kind}</Badge>
          {provider.is_local ? <Badge tone="accent">Local</Badge> : <Badge tone="info">External</Badge>}
          {provider.trusted_endpoint ? (
            <Badge tone="warn" title="An administrator declared this endpoint local; the server skips its local-address checks.">
              Trusted endpoint
            </Badge>
          ) : null}
          {!provider.enabled ? <Badge tone="muted">Disabled</Badge> : null}
          {blocked ? (
            <Badge tone="warn" title={blockedReason}>
              Blocked by local-only mode
            </Badge>
          ) : null}
          {breaker?.open ? (
            <Badge tone="bad" title={`${breaker.consecutive_failures} consecutive failures`}>
              Circuit open
            </Badge>
          ) : null}
        </span>
      }
      actions={
        canWrite ? (
          <>
            <Switch checked={provider.enabled} disabled={toggle.isPending} onChange={(v) => toggle.mutate(v)} label={<span className="small">Enabled</span>} />
            <Button
              size="sm"
              icon={<Plug size={14} />}
              loading={test.isPending}
              disabled={blocked}
              title={blocked ? blockedReason : 'Send a test request to the provider'}
              onClick={() => test.mutate()}
            >
              Test
            </Button>
            <Button
              size="sm"
              icon={<RefreshCw size={14} />}
              loading={refresh.isPending}
              disabled={blocked}
              title={blocked ? blockedReason : 'Discover the models the provider offers'}
              onClick={() => refresh.mutate()}
            >
              Refresh models
            </Button>
            <IconButton label="Edit provider" onClick={onEdit}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={14} />}
              title="Delete provider"
              message={<>Delete <strong>{provider.name}</strong> and all its models? Task routes using them fall back or stop.</>}
              confirmLabel="Delete"
              onConfirm={() => del.mutateAsync()}
            >
              Delete
            </ConfirmButton>
          </>
        ) : null
      }
    >
      <div className="stack">
        <KeyValue
          cols={2}
          items={[
            [
              'Endpoint',
              <span className="mono break">
                {provider.effective_base_url || provider.base_url || '—'}
                {!provider.base_url && provider.effective_base_url ? <span className="muted small"> (kind default)</span> : null}
              </span>,
            ],
            [
              'API key',
              provider.has_api_key ? (
                <Badge tone="good">Configured (write-only)</Badge>
              ) : kind?.needs_api_key ? (
                <Badge tone="warn">Missing — required by this kind</Badge>
              ) : (
                <span className="muted">None</span>
              ),
            ],
            [
              'Locality',
              !provider.is_local ? (
                <span className="muted">External (third-party data policy applies)</span>
              ) : provider.trusted_endpoint ? (
                <span>Local — trusted endpoint (address check skipped by administrator override)</span>
              ) : (
                <span>Local — address checked by the server before every request</span>
              ),
            ],
            ['Timeout / retries', <span className="mono">{provider.timeout_secs}s / {provider.max_retries}</span>],
            [
              'Extra headers',
              provider.has_extra_headers ? (
                <span>
                  <Badge tone="neutral">Configured</Badge> <span className="mono small">{provider.extra_header_names.join(', ')}</span>
                </span>
              ) : (
                <span className="muted">None</span>
              ),
            ],
            [
              'Last test',
              provider.last_test_at ? (
                <span className="row" style={{ gap: 6 }}>
                  <BoolBadge value={provider.last_test_ok} yes="OK" no="Failed" />
                  <Time value={provider.last_test_at} />
                  {provider.last_test_detail ? (
                    provider.last_test_ok === false ? (
                      <ErrorDetail raw={provider.last_test_detail} compact />
                    ) : (
                      <span className="small muted">{provider.last_test_detail}</span>
                    )
                  ) : null}
                </span>
              ) : (
                <span className="muted">Never tested</span>
              ),
            ],
          ]}
        />
        {blocked && canWrite ? <div className="banner banner-warn">{blockedReason} Turn local-only mode off in Analysis settings to test it.</div> : null}
        {result ? (
          <div className={`banner ${result.ok ? 'banner-good' : result.error_kind === 'blocked_by_policy' ? 'banner-warn' : 'banner-error'}`} role="status">
            <strong>{result.ok ? 'Connection OK' : result.error_kind === 'blocked_by_policy' ? 'Blocked by policy — not contacted' : 'Connection failed'}</strong>
            {result.error_kind ? <span className="mono"> · {result.error_kind}</span> : null}
            {/* a blocked test never contacted the provider; its latency is a placeholder 0 */}
            {result.latency_ms !== null && result.error_kind !== 'blocked_by_policy' ? <span className="mono"> · {formatNumber(result.latency_ms)} ms</span> : null}
            {result.models_found !== null ? <span> · models found: {formatNumber(result.models_found)}</span> : null}
            {result.detail ? (
              result.ok ? (
                <div className="small break">{result.detail}</div>
              ) : (
                <ErrorDetail raw={result.detail} tone={result.error_kind === 'blocked_by_policy' ? 'warn' : 'bad'} />
              )
            ) : null}
          </div>
        ) : null}
        {refreshed ? (
          <div className="banner banner-good" role="status">
            <strong>Model list refreshed</strong> · {formatNumber(refreshed.found)} found, {formatNumber(refreshed.added)} new,{' '}
            {formatNumber(refreshed.marked_unavailable)} marked unavailable
          </div>
        ) : null}
        {callError ? (
          <div className="banner banner-error" role="alert">
            <strong>{callError.code === 'local_only_mode' ? 'Refused by local-only mode' : callError.code === 'provider_error' ? 'Provider error' : 'Request failed'}</strong>
            <ErrorDetail raw={callError.message} />
          </div>
        ) : null}
        <ModelsTable provider={provider} models={models} canWrite={canWrite} />
      </div>
    </Panel>
  );
}

function ProvidersLead({ providers, status }: { providers: LlmProvider[]; status: AiStatusResponse | undefined }) {
  const s = providersSummary(providers, status);
  return <Summary tone={s.tone}>{s.text}</Summary>;
}

export default function ProvidersPage() {
  const { can } = useAuth();
  const canWrite = can('ai:write');
  const provQ = useApiQuery<ListResponse<LlmProvider>>('/ai/providers');
  const kindsQ = useApiQuery<ListResponse<ProviderKind>>('/ai/provider-kinds', undefined, { staleTime: Infinity });
  const modelsQ = useApiQuery<ListResponse<LlmModel>>('/ai/models');
  const statusQ = useApiQuery<AiStatusResponse>('/ai/status');
  const localOnly = statusQ.data?.local_only ?? false;
  const [dialog, setDialog] = useState<{ provider: LlmProvider | null } | null>(null);
  const kinds = asItems(kindsQ.data);
  const models = asItems(modelsQ.data);

  return (
    <div className="stack">
      <AiHeader
        actions={
          <>
            <PageGuideTrigger id="page-ai-providers" />
            {canWrite ? (
              <Button variant="primary" icon={<Plus size={14} />} disabled={kinds.length === 0} onClick={() => setDialog({ provider: null })} title={kinds.length === 0 ? 'Provider catalog not loaded' : undefined}>
                Add provider
              </Button>
            ) : null}
          </>
        }
        lead={
          <>
        {provQ.data ? <ProvidersLead providers={asItems(provQ.data)} status={statusQ.data} /> : null}
        <PageGuide id="page-ai-providers" title="How providers and models work">
          <p>
            A provider is the service that runs a language model: a program on your own network, such as Ollama, or an external API. Models are what the provider offers; the
            task routing on the Analysis settings tab says which model answers which task.
          </p>
          <p className="small muted">API keys and headers are encrypted at rest and never shown again.</p>
          <FlowDiagram
            label="Setting up a provider"
            layout="pipeline"
            nodes={[
              { id: 'add', label: 'Add the provider', sublabel: 'its kind and address' },
              { id: 'test', label: 'Test it', sublabel: 'ILIOS connects and lists its models' },
              { id: 'models', label: 'Its models appear', sublabel: 'turn on the ones you want' },
              { id: 'route', label: 'Route tasks to a model', sublabel: 'on the Analysis settings tab', to: '/ai' },
            ]}
          />
        </PageGuide>
          </>
        }
      />
      {kindsQ.isError ? (
        <div className="banner banner-warn">The provider catalog (/ai/provider-kinds) could not be loaded: {kindsQ.error.message}</div>
      ) : null}
      {modelsQ.isError ? <div className="banner banner-warn">Models could not be loaded: {modelsQ.error.message}</div> : null}
      {localOnly ? (
        <div className="banner banner-info">
          Local-only AI mode is on: only providers marked <strong>Local</strong> are used, tested or queried. Change it in the{' '}
          <Link to="/ai">Analysis settings</Link> policy.
        </div>
      ) : null}
      <QueryState
        query={provQ}
        isEmpty={(d) => asItems(d).length === 0}
        empty={
          <Panel>
            <EmptyState title="No providers configured">
              Add a local runtime (e.g. Ollama, LM Studio, vLLM) or an external API. Nothing is sent anywhere until a provider is
              configured and AI analysis is enabled.
            </EmptyState>
          </Panel>
        }
      >
        {(d) => (
          <div className="stack">
            {asItems(d).map((p) => (
              <ProviderCard
                key={p.id}
                provider={p}
                kinds={kinds}
                models={models.filter((m) => m.provider_id === p.id)}
                canWrite={canWrite}
                localOnly={localOnly}
                breaker={statusQ.data?.breakers?.[p.id] ?? undefined}
                onEdit={() => setDialog({ provider: p })}
              />
            ))}
          </div>
        )}
      </QueryState>
      {dialog ? <ProviderDialog open onOpenChange={(o) => !o && setDialog(null)} provider={dialog.provider} kinds={kinds} /> : null}
    </div>
  );
}
