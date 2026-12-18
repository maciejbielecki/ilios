import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { Pencil, Plus, Send, Trash2, Webhook } from 'lucide-react';
import { api, ApiError, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import {
  DELIVERY_ONLY_TRIGGERS,
  DELIVERY_STATUSES,
  NOTIFICATION_TRIGGERS,
  SEVERITIES,
  type ChannelKind,
  type ChannelTestResult,
  type ChannelWriteBody,
  type DeliveryStatus,
  type JsonSchema,
  type ListResponse,
  type NotificationChannel,
  type NotificationDelivery,
  type NotificationPolicy,
  type Page,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { useSystems } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  CheckboxGroup,
  ConfirmButton,
  Field,
  IconButton,
  InlineError,
  Input,
  Modal,
  PageHeader,
  Panel,
  Select,
  Switch,
  Tabs,
  Textarea,
  Toolbar,
} from '../../components/ui';
import { formatDuration, humanize } from '../../lib/format';
import { cleanForSubmit, isSecret, schemaKind, SECRET_MASK, validateSchema, withDefaults } from '../../lib/schema';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { useUrlState } from '../../lib/urlState';

const EMPTY_SCHEMA: JsonSchema = { type: 'object', properties: {} };

function useChannelKinds() {
  const q = useApiQuery<ListResponse<ChannelKind>>('/notifications/channel-kinds', undefined, { staleTime: Infinity });
  return { ...q, kinds: asItems(q.data) };
}

function useChannels() {
  const q = useApiQuery<ListResponse<NotificationChannel>>('/notifications/channels', { limit: 500 });
  return { ...q, channels: asItems(q.data) };
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

/** Secret fields with a stored value: the masked config carries `"********"` for them. */
export function storedSecretPaths(schema: JsonSchema, config: Record<string, unknown>): Set<string> {
  const out = new Set<string>();
  for (const [k, p] of Object.entries(schema.properties ?? {})) {
    if (isSecret(p) && config[k] !== undefined && config[k] !== null && config[k] !== '') out.add(k);
  }
  return out;
}

/**
 * Form value for editing a channel: the masked config without the masked
 * secret strings (they start empty = keep). Secret maps (webhook headers)
 * keep their names with masked values, which the map editor treats as "keep".
 */
export function editableConfig(schema: JsonSchema, config: Record<string, unknown>): Record<string, unknown> {
  const out = { ...config };
  for (const [k, p] of Object.entries(schema.properties ?? {})) if (isSecret(p) && schemaKind(p) !== 'map') delete out[k];
  return out;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * `config` for `PATCH /notifications/channels/{id}`. The server merges
 * shallowly: omitted keys are kept, `null` removes a key, a secret given as
 * `"********"` (also per entry of a secret map) keeps the stored value.
 * So: unchanged keys are omitted, cleared keys are sent as `null`, untouched
 * secrets are omitted, removed secrets are `null`.
 */
export function channelConfigPatch(
  schema: JsonSchema,
  stored: Record<string, unknown>,
  form: Record<string, unknown>,
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  const keys = new Set([...Object.keys(schema.properties ?? {}), ...Object.keys(stored), ...Object.keys(form)]);
  for (const k of keys) {
    const p = schema.properties?.[k];
    const v = form[k];
    const had = stored[k] !== undefined && stored[k] !== null;
    const cleared = v === undefined || v === null || v === '';
    if (p && isSecret(p) && schemaKind(p) !== 'map') {
      if (v === null) {
        if (had) patch[k] = null;
      } else if (typeof v === 'string' && v !== '' && v !== SECRET_MASK) {
        patch[k] = v;
      }
      continue;
    }
    if (cleared) {
      if (had) patch[k] = null;
      continue;
    }
    if (!same(v, stored[k])) patch[k] = v;
  }
  return patch;
}

function ChannelDialog({
  channel,
  kinds,
  onClose,
}: {
  channel: NotificationChannel | null;
  kinds: ChannelKind[];
  onClose: () => void;
}) {
  const toast = useToast();
  const editing = channel !== null;
  const [kind, setKind] = useState(channel?.kind ?? kinds[0]?.kind ?? '');
  const kindInfo = kinds.find((k) => k.kind === kind);
  const schema = kindInfo?.config_schema ?? EMPTY_SCHEMA;
  const schemaDescription = kindInfo?.description;
  const [name, setName] = useState(channel?.name ?? '');
  const [enabled, setEnabled] = useState(channel?.enabled ?? true);
  // editing: the stored (masked) config as is (no schema defaults: those would silently add keys)
  const [config, setConfig] = useState<Record<string, unknown>>(() =>
    channel ? editableConfig(schema, channel.config ?? {}) : (withDefaults(schema, {}) as Record<string, unknown>),
  );
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const stored = useMemo(() => (channel ? storedSecretPaths(schema, channel.config ?? {}) : new Set<string>()), [channel, schema]);

  const save = useApiMutation(
    (body: ChannelWriteBody) =>
      editing ? api.patch(`/notifications/channels/${channel.id}`, body) : api.post('/notifications/channels', body),
    {
      invalidate: ['/notifications/channels'],
      onSuccess: () => {
        toast.success(editing ? 'Channel updated' : 'Channel created');
        onClose();
      },
    },
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    const errs = validateSchema(schema, config, { secretsOptional: editing });
    setClientErrors(errs);
    if (Object.keys(errs).length) return;
    if (!editing) {
      save.mutate({ name: name.trim(), kind, enabled, config: cleanForSubmit(schema, config) as Record<string, unknown> });
      return;
    }
    const body: ChannelWriteBody = {};
    if (name.trim() !== channel.name) body.name = name.trim();
    if (enabled !== channel.enabled) body.enabled = enabled;
    const patch = channelConfigPatch(schema, channel.config ?? {}, config);
    if (Object.keys(patch).length) body.config = patch;
    if (Object.keys(body).length === 0) {
      onClose();
      return;
    }
    save.mutate(body);
  }

  const serverErrors = save.error instanceof ApiError ? save.error.fieldErrors() : {};
  // the server reports channel configuration problems as one message under "config"
  const mapped: Record<string, string> = {};
  for (const [k, v] of Object.entries(serverErrors)) mapped[k.replace(/^config\./, '')] = v;
  const configError = mapped.config;
  const errors = { ...mapped, ...clientErrors };

  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      wide
      title={editing ? `Edit channel ${channel.name}` : 'Add notification channel'}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" form="channel-form" loading={save.isPending} disabled={!name.trim() || !kind}>
            {editing ? 'Save' : 'Create'}
          </Button>
        </>
      }
    >
      <form id="channel-form" className="stack" onSubmit={submit} noValidate>
        <div className="form-grid">
          <Field label="Name" htmlFor="ch-name" required error={mapped.name}>
            <Input id="ch-name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="Kind" htmlFor="ch-kind" required>
            <Select
              id="ch-kind"
              value={kind}
              disabled={editing}
              onChange={(e) => {
                const k = e.target.value;
                setKind(k);
                const s = kinds.find((x) => x.kind === k)?.config_schema ?? EMPTY_SCHEMA;
                setConfig(withDefaults(s, {}) as Record<string, unknown>);
                setClientErrors({});
              }}
              options={kinds.map((k) => ({ value: k.kind, label: k.label }))}
            />
          </Field>
          <div className="full">
            <Switch checked={enabled} onChange={setEnabled} label="Enabled" />
          </div>
        </div>
        <div className="section-title">Configuration</div>
        {schemaDescription ? <p className="small muted" style={{ margin: 0 }}>{schemaDescription}</p> : null}
        {editing ? (
          <p className="small muted" style={{ margin: 0 }}>
            Secret fields are write-only: leave them empty to keep the stored value, or tick “Remove the stored value”.
          </p>
        ) : null}
        <SchemaForm
          schema={schema}
          value={config}
          onChange={setConfig}
          errors={errors}
          secretMode={editing ? 'edit' : 'create'}
          storedSecrets={stored}
          allowSecretRemoval={editing}
          idPrefix="ch"
        />
        {configError ? (
          <div className="banner banner-error" role="alert">
            {configError}
          </div>
        ) : null}
        <InlineError error={save.error && Object.keys(serverErrors).length === 0 ? save.error : null} />
      </form>
    </Modal>
  );
}

type TestOutcome = ChannelTestResult | { ok: false; detail: string; attempts: null; error_code: string; delivery_id: null };

function ChannelsTab({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const { kinds, isError: kindsError, error: kindsErr } = useChannelKinds();
  const q = useChannels();
  const [dialog, setDialog] = useState<{ channel: NotificationChannel | null } | null>(null);
  const [results, setResults] = useState<Record<string, TestOutcome>>({});
  const toggle = useApiMutation((v: { id: string; enabled: boolean }) => api.patch(`/notifications/channels/${v.id}`, { enabled: v.enabled }), {
    invalidate: ['/notifications/channels'],
    onError: (e) => toast.error('Could not update channel', e.message),
  });
  const test = useApiMutation((id: string) => api.post<ChannelTestResult>(`/notifications/channels/${id}/test`), {
    invalidate: ['/notifications/channels', '/notifications/deliveries'],
    onSuccess: (r, id) => setResults((m) => ({ ...m, [id]: r })),
    onError: (e, id) => setResults((m) => ({ ...m, [id]: { ok: false, detail: e.message, attempts: null, error_code: e.code, delivery_id: null } })),
  });
  const del = useApiMutation((id: string) => api.del(`/notifications/channels/${id}`), {
    invalidate: ['/notifications/channels', '/notifications/policies'],
    onSuccess: () => toast.success('Channel deleted'),
    onError: (e) => toast.error('Could not delete channel', e.message),
  });
  const kindLabel = (k: string) => kinds.find((x) => x.kind === k)?.label ?? k;

  const cols: Column<NotificationChannel>[] = [
    { id: 'name', header: 'Name', cell: (c) => <strong>{c.name}</strong>, sortValue: (c) => c.name },
    { id: 'kind', header: 'Kind', cell: (c) => <Badge tone="neutral">{kindLabel(c.kind)}</Badge>, sortValue: (c) => c.kind },
    {
      id: 'enabled',
      header: 'Enabled',
      cell: (c) => (
        <Switch checked={c.enabled} disabled={!canWrite} onChange={(v) => toggle.mutate({ id: c.id, enabled: v })} label={<span className="sr-only">Enable {c.name}</span>} />
      ),
    },
    {
      id: 'test',
      header: 'Last test',
      cell: (c) => {
        const r = results[c.id];
        if (r) {
          return (
            <span className="row" style={{ gap: 6 }} role="status">
              <BoolBadge value={r.ok} yes="Test delivered" no="Test failed" />
              {r.error_code ? <span className="mono small">{r.error_code}</span> : null}
              {r.attempts !== null ? <span className="small muted">{r.attempts} attempt{r.attempts === 1 ? '' : 's'}</span> : null}
              <span className="small muted">{r.detail}</span>
            </span>
          );
        }
        return c.last_test_at ? (
          <span className="row" style={{ gap: 6 }}>
            <BoolBadge value={c.last_test_ok} yes="OK" no="Failed" />
            <Time value={c.last_test_at} />
            {c.last_test_detail ? <span className="small muted truncate" style={{ maxWidth: 260 }} title={c.last_test_detail}>{c.last_test_detail}</span> : null}
          </span>
        ) : (
          <span className="muted">Never</span>
        );
      },
    },
    {
      id: 'last',
      header: 'Last delivery',
      hideBelow: 'md',
      cell: (c) =>
        c.last_delivery_status ? (
          <span className="row" style={{ gap: 6 }}>
            <Badge tone={c.last_delivery_status === 'sent' ? 'good' : 'bad'}>{humanize(c.last_delivery_status)}</Badge>
            {c.last_sent_at ? (
              <span className="small muted">
                last sent <Time value={c.last_sent_at} />
              </span>
            ) : null}
          </span>
        ) : (
          <span className="muted">None yet</span>
        ),
    },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (c) =>
        canWrite ? (
          <span className="row" style={{ flexWrap: 'nowrap', gap: 4, justifyContent: 'flex-end' }}>
            <Button
              size="sm"
              icon={<Send size={13} />}
              loading={test.isPending && test.variables === c.id}
              title="Send a test message through this channel (recorded in the delivery log)"
              onClick={() => test.mutate(c.id)}
            >
              Test
            </Button>
            <IconButton label="Edit channel" onClick={() => setDialog({ channel: c })} disabled={kinds.length === 0}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={14} />}
              title="Delete channel"
              message={<>Delete channel <strong>{c.name}</strong>? Policies referencing it stop delivering to it.</>}
              confirmLabel="Delete"
              onConfirm={() => del.mutateAsync(c.id)}
            >
              Delete
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];

  return (
    <Panel
      title="Channels"
      flush
      actions={
        canWrite ? (
          <Button variant="primary" size="sm" icon={<Plus size={14} />} disabled={kinds.length === 0} onClick={() => setDialog({ channel: null })}>
            Add channel
          </Button>
        ) : null
      }
    >
      {kindsError ? <div className="banner banner-warn" style={{ margin: 12 }}>Channel types could not be loaded: {kindsErr?.message}</div> : null}
      <QueryState query={q}>
        {(d) => (
          <DataTable
            columns={cols}
            rows={asItems(d)}
            rowKey={(c) => c.id}
            empty="No channels yet. Add Telegram, Discord, Slack, Matrix, e-mail, Gotify, ntfy or a webhook."
          />
        )}
      </QueryState>
      {dialog ? <ChannelDialog channel={dialog.channel} kinds={kinds} onClose={() => setDialog(null)} /> : null}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

interface PolicyForm {
  name: string;
  enabled: boolean;
  triggers: string[];
  min_severity: string;
  system_ids: string[];
  categories: string;
  channel_ids: string[];
  throttle_window_secs: string;
  throttle_max: string;
  dedup_window_secs: string;
}

function toForm(p: NotificationPolicy | null): PolicyForm {
  return {
    name: p?.name ?? '',
    enabled: p?.enabled ?? true,
    triggers: p?.triggers ?? ['incident_created'],
    min_severity: normalizeSeverity(p?.min_severity ?? 'medium'),
    system_ids: p?.system_ids ?? [],
    categories: (p?.categories ?? []).join('\n'),
    channel_ids: p?.channel_ids ?? [],
    throttle_window_secs: String(p?.throttle_window_secs ?? 300),
    throttle_max: String(p?.throttle_max ?? 10),
    dedup_window_secs: String(p?.dedup_window_secs ?? 900),
  };
}

function PolicyDialog({ policy, channels, onClose }: { policy: NotificationPolicy | null; channels: NotificationChannel[]; onClose: () => void }) {
  const toast = useToast();
  const { systems } = useSystems();
  const [f, setF] = useState<PolicyForm>(() => toForm(policy));
  const save = useApiMutation(
    (body: Record<string, unknown>) => (policy ? api.patch(`/notifications/policies/${policy.id}`, body) : api.post('/notifications/policies', body)),
    {
      invalidate: ['/notifications/policies'],
      onSuccess: () => {
        toast.success(policy ? 'Policy updated' : 'Policy created');
        onClose();
      },
    },
  );
  const fe = save.error?.fieldErrors() ?? {};
  function submit(e: FormEvent) {
    e.preventDefault();
    save.mutate({
      name: f.name.trim(),
      enabled: f.enabled,
      triggers: f.triggers,
      min_severity: f.min_severity,
      system_ids: f.system_ids,
      categories: f.categories.split('\n').map((s) => s.trim()).filter(Boolean),
      channel_ids: f.channel_ids,
      throttle_window_secs: Number(f.throttle_window_secs),
      throttle_max: Number(f.throttle_max),
      dedup_window_secs: Number(f.dedup_window_secs),
    });
  }
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      wide
      title={policy ? `Edit policy ${policy.name}` : 'New notification policy'}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" form="policy-form" loading={save.isPending} disabled={!f.name.trim() || f.triggers.length === 0}>
            Save
          </Button>
        </>
      }
    >
      <form id="policy-form" className="form-grid" onSubmit={submit}>
        <Field label="Name" htmlFor="np-name" required error={fe.name}>
          <Input id="np-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
        </Field>
        <Field label="Minimum severity" htmlFor="np-sev" error={fe.min_severity}>
          <Select id="np-sev" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: `≥ ${SEVERITY_LABEL[s]}` }))} />
        </Field>
        <div className="full">
          <Switch checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label="Enabled" />
        </div>
        <Field label="Triggers" className="full" required error={fe.triggers}>
          <CheckboxGroup options={NOTIFICATION_TRIGGERS.map((t) => ({ value: t, label: humanize(t) }))} value={f.triggers} onChange={(v) => setF({ ...f, triggers: v })} />
        </Field>
        <Field label="Channels" className="full" error={fe.channel_ids} hint={channels.length === 0 ? 'No channels configured yet.' : undefined}>
          <CheckboxGroup
            options={channels.map((c) => ({ value: c.id, label: `${c.name} (${c.kind})${c.enabled ? '' : ' — disabled'}` }))}
            value={f.channel_ids}
            onChange={(v) => setF({ ...f, channel_ids: v })}
          />
        </Field>
        <Field label="Systems" className="full" hint="None selected = all systems." error={fe.system_ids}>
          <CheckboxGroup options={systems.map((s) => ({ value: s.id, label: s.name }))} value={f.system_ids} onChange={(v) => setF({ ...f, system_ids: v })} columns={3} />
        </Field>
        <Field label="Incident categories" htmlFor="np-cat" className="full" hint="One per line, e.g. credential_access. Empty = all categories." error={fe.categories}>
          <Textarea id="np-cat" mono rows={3} value={f.categories} onChange={(e) => setF({ ...f, categories: e.target.value })} />
        </Field>
        <Field label="Throttle window (s)" htmlFor="np-tw" error={fe.throttle_window_secs} hint="Per channel, 0–86400. Excess notifications are summarised in one digest.">
          <Input id="np-tw" mono type="number" min={0} max={86400} value={f.throttle_window_secs} onChange={(e) => setF({ ...f, throttle_window_secs: e.target.value })} />
        </Field>
        <Field label="Max notifications per window" htmlFor="np-tm" error={fe.throttle_max} hint="0 disables throttling.">
          <Input id="np-tm" mono type="number" min={0} max={10000} value={f.throttle_max} onChange={(e) => setF({ ...f, throttle_max: e.target.value })} />
        </Field>
        <Field label="Deduplication window (s)" htmlFor="np-dd" error={fe.dedup_window_secs} hint="Repeated notifications for the same incident are held back. 0 disables deduplication.">
          <Input id="np-dd" mono type="number" min={0} max={604800} value={f.dedup_window_secs} onChange={(e) => setF({ ...f, dedup_window_secs: e.target.value })} />
        </Field>
        <div className="full">
          <InlineError error={save.error && Object.keys(fe).length === 0 ? save.error : null} />
        </div>
      </form>
    </Modal>
  );
}

function PoliciesTab({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const q = useApiQuery<ListResponse<NotificationPolicy>>('/notifications/policies', { limit: 500 });
  const { channels } = useChannels();
  const { systems } = useSystems();
  const [dialog, setDialog] = useState<{ policy: NotificationPolicy | null } | null>(null);
  const toggle = useApiMutation((v: { id: string; enabled: boolean }) => api.patch(`/notifications/policies/${v.id}`, { enabled: v.enabled }), {
    invalidate: ['/notifications/policies'],
    onError: (e) => toast.error('Could not update policy', e.message),
  });
  const del = useApiMutation((id: string) => api.del(`/notifications/policies/${id}`), {
    invalidate: ['/notifications/policies'],
    onSuccess: () => toast.success('Policy deleted'),
    onError: (e) => toast.error('Could not delete policy', e.message),
  });
  const chName = (id: string) => channels.find((c) => c.id === id)?.name ?? id.slice(0, 8);
  const sysName = (id: string) => systems.find((s) => s.id === id)?.name ?? id.slice(0, 8);

  const cols: Column<NotificationPolicy>[] = [
    { id: 'name', header: 'Name', cell: (p) => <strong>{p.name}</strong>, sortValue: (p) => p.name },
    {
      id: 'enabled',
      header: 'Enabled',
      cell: (p) => <Switch checked={p.enabled} disabled={!canWrite} onChange={(v) => toggle.mutate({ id: p.id, enabled: v })} label={<span className="sr-only">Enable {p.name}</span>} />,
    },
    { id: 'triggers', header: 'Triggers', cell: (p) => <span className="small">{(p.triggers ?? []).map(humanize).join(', ')}</span> },
    { id: 'sev', header: 'Min. severity', cell: (p) => <SeverityBadge value={p.min_severity} compact /> },
    { id: 'channels', header: 'Channels', cell: (p) => (p.channel_ids?.length ? <span className="small">{p.channel_ids.map(chName).join(', ')}</span> : <Badge tone="warn">None</Badge>) },
    { id: 'systems', header: 'Systems', cell: (p) => <span className="small">{p.system_ids?.length ? p.system_ids.map(sysName).join(', ') : 'All'}</span>, hideBelow: 'md' },
    {
      id: 'throttle',
      header: 'Throttle / dedup',
      cell: (p) => (
        <span className="mono small">
          {p.throttle_max === 0 ? 'no throttle' : `${p.throttle_max}/${formatDuration(p.throttle_window_secs)}`} ·{' '}
          {p.dedup_window_secs === 0 ? 'no dedup' : formatDuration(p.dedup_window_secs)}
        </span>
      ),
      hideBelow: 'md',
    },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (p) =>
        canWrite ? (
          <span className="row" style={{ flexWrap: 'nowrap', gap: 4, justifyContent: 'flex-end' }}>
            <IconButton label="Edit policy" onClick={() => setDialog({ policy: p })}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title="Delete policy" message={<>Delete policy <strong>{p.name}</strong>?</>} confirmLabel="Delete" onConfirm={() => del.mutateAsync(p.id)}>
              Delete
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];
  return (
    <Panel
      title="Policies"
      flush
      actions={
        canWrite ? (
          <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setDialog({ policy: null })}>
            New policy
          </Button>
        ) : null
      }
    >
      <QueryState query={q}>
        {(d) => <DataTable columns={cols} rows={asItems(d)} rowKey={(p) => p.id} empty="No policies. Without a policy no notification is sent." />}
      </QueryState>
      {dialog ? <PolicyDialog policy={dialog.policy} channels={channels} onClose={() => setDialog(null)} /> : null}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------

const DELIVERY_TONE: Record<DeliveryStatus, 'good' | 'bad' | 'warn' | 'neutral' | 'info' | 'muted'> = {
  sent: 'good',
  failed: 'bad',
  throttled: 'warn',
  deduplicated: 'muted',
  test: 'neutral',
};
const PAGE = 100;

function DeliveriesTab() {
  const [f, setF] = useUrlState({ d_status: '', d_channel: '', d_trigger: '', d_offset: '0' });
  const { channels } = useChannels();
  const offset = Number(f.d_offset) || 0;
  const q = useApiQuery<Page<NotificationDelivery>>('/notifications/deliveries', {
    status: f.d_status,
    channel_id: f.d_channel,
    trigger: f.d_trigger,
    limit: PAGE,
    offset,
  });
  const cols: Column<NotificationDelivery>[] = [
    { id: 'ts', header: 'Time', cell: (d) => <Time value={d.ts} />, width: 110 },
    { id: 'status', header: 'Status', cell: (d) => <Badge tone={DELIVERY_TONE[d.status] ?? 'neutral'}>{humanize(d.status)}</Badge> },
    { id: 'channel', header: 'Channel', cell: (d) => <span>{d.channel_name || '—'} <span className="faint small">{d.channel_kind}</span></span> },
    {
      id: 'trigger',
      header: 'Trigger',
      cell: (d) => (
        <span>
          {humanize(d.trigger)}
          {d.policy_name ? <div className="small faint">{d.policy_name}</div> : null}
        </span>
      ),
    },
    { id: 'subject', header: 'Subject', cell: (d) => <span className="truncate" title={d.subject}>{d.subject || '—'}</span>, hideBelow: 'md' },
    {
      id: 'incident',
      header: 'Incident',
      cell: (d) =>
        d.incident_id ? (
          <Link className="mono" to={`/incidents/${d.incident_id}`}>
            {d.incident_ref ?? d.incident_id.slice(0, 8)}
          </Link>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'attempts', header: 'Attempts', cell: (d) => <span className="mono">{d.attempts}</span>, align: 'right', hideBelow: 'sm' },
    { id: 'error', header: 'Error', cell: (d) => (d.error ? <span className="small" style={{ color: 'var(--bad)' }} title={d.error}>{d.error}</span> : <span className="muted">—</span>) },
  ];
  return (
    <Panel title="Delivery log" flush>
      <div style={{ padding: '12px 14px 0' }}>
        <Toolbar>
          <Select aria-label="Status" value={f.d_status} onChange={(e) => setF({ d_status: e.target.value, d_offset: '0' })} placeholder="Any status" options={DELIVERY_STATUSES.map((s) => ({ value: s, label: humanize(s) }))} />
          <Select aria-label="Channel" value={f.d_channel} onChange={(e) => setF({ d_channel: e.target.value, d_offset: '0' })} placeholder="Any channel" options={channels.map((c) => ({ value: c.id, label: c.name }))} />
          <Select
            aria-label="Trigger"
            value={f.d_trigger}
            onChange={(e) => setF({ d_trigger: e.target.value, d_offset: '0' })}
            placeholder="Any trigger"
            options={[...NOTIFICATION_TRIGGERS, ...DELIVERY_ONLY_TRIGGERS].map((t) => ({ value: t, label: humanize(t) }))}
          />
        </Toolbar>
      </div>
      <QueryState query={q}>
        {(d) => (
          <>
            <DataTable columns={cols} rows={d.items} rowKey={(x) => x.id} empty="No deliveries match these filters." />
            <Pager total={d.total} limit={PAGE} offset={offset} onOffset={(o) => setF({ d_offset: String(o) })} />
          </>
        )}
      </QueryState>
    </Panel>
  );
}

export default function IntegrationsPage() {
  const { can } = useAuth();
  const canWrite = can('integrations:write');
  const [f, setF] = useUrlState({ tab: 'channels' });
  return (
    <div className="stack">
      <PageHeader
        title="Integrations"
        icon={<Webhook size={20} />}
        subtitle="Notification channels, the policies that route incidents to them, and the delivery log."
      />
      <Tabs
        value={f.tab}
        onValueChange={(v) => setF({ tab: v })}
        tabs={[
          { value: 'channels', label: 'Channels', content: <ChannelsTab canWrite={canWrite} /> },
          { value: 'policies', label: 'Policies', content: <PoliciesTab canWrite={canWrite} /> },
          { value: 'deliveries', label: 'Delivery log', content: <DeliveriesTab /> },
        ]}
      />
    </div>
  );
}
