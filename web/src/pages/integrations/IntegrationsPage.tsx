import { useMemo, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { Bell, Pencil, Plus, Send, Trash2, X } from 'lucide-react';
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
  type JsonSchema,
  type ListResponse,
  type NotificationChannel,
  type NotificationDelivery,
  type NotificationPolicy,
  type Page,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, SeverityBadge, Time } from '../../components/badges';
import { ErrorDetail } from '../../components/ErrorDetail';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { useSystems } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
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
  Toolbar,
} from '../../components/ui';
import { humanize } from '../../lib/format';
import { useKnownTab } from '../agents/useKnownTab';
import { MaintenanceNotice } from '../../components/MaintenanceNotice';
import { MaintenanceTab } from './MaintenanceTab';
import { SummaryTab } from './SummaryTab';
import { cleanForSubmit, isSecret, schemaKind, SECRET_MASK, validateSchema, withDefaults } from '../../lib/schema';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { useUrlState } from '../../lib/urlState';
import { activePoliciesByChannel, describeThrottle, isUnusedChannel, kindAudience, neverSent, deliveryStatusLabel, deliveryTone, deliveryWord, policyScope, triggerLabel, useLastFailures } from './notify';
import { BaseUrlNotice } from './BaseUrlNotice';
import { RoutingOverview } from './RoutingOverview';
import '../../styles/ai.css';
import { t, tc, tn } from '../../i18n';
import { T } from '../../i18n/T';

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
  onCreated,
}: {
  channel: NotificationChannel | null;
  kinds: ChannelKind[];
  onClose: () => void;
  /** Called with the new channel after a successful create (not on edit). */
  onCreated?: (c: NotificationChannel) => void;
}) {
  const toast = useToast();
  const editing = channel !== null;
  const [kind, setKind] = useState(channel?.kind ?? '');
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
      editing ? api.patch<NotificationChannel>(`/notifications/channels/${channel.id}`, body) : api.post<NotificationChannel>('/notifications/channels', body),
    {
      invalidate: ['/notifications/channels'],
      onSuccess: (res) => {
        if (editing) toast.success(t('Channel updated'));
        else onCreated?.(res);
        onClose();
      },
    },
  );

  function chooseKind(k: string) {
    setKind(k);
    const info = kinds.find((x) => x.kind === k);
    setConfig(withDefaults(info?.config_schema ?? EMPTY_SCHEMA, {}) as Record<string, unknown>);
    setClientErrors({});
    if (!name.trim() && info) setName(info.label);
  }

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
      title={editing ? t('Edit channel {name}', { name: channel.name }) : t('Add notification channel')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" type="submit" form="channel-form" loading={save.isPending} disabled={!name.trim() || !kind}>
            {editing ? t('Save') : t('Create')}
          </Button>
        </>
      }
    >
      <form id="channel-form" className="stack" onSubmit={submit} noValidate>
        {!editing && !kind ? (
          <fieldset className="kind-chooser">
            <legend className="section-title">{t('Where should notifications go?')}</legend>
            <p className="small muted" style={{ margin: '0 0 8px' }}>
              {t('Choose a type of channel. You can only set it now: to change it later, add a new channel.')}
            </p>
            <div className="kind-grid" role="radiogroup" aria-label={t('Channel type')}>
              {kinds.map((k) => (
                <button key={k.kind} type="button" role="radio" aria-checked={false} className="kind-card" onClick={() => chooseKind(k.kind)}>
                  <strong>{k.label}</strong>
                  <span className="small muted">{kindAudience(k.kind, k.description)}</span>
                </button>
              ))}
            </div>
            {kinds.length === 0 ? <p className="small muted">{t('No channel types are available.')}</p> : null}
          </fieldset>
        ) : (
          <>
        <div className="form-grid">
          <Field label={t('Name')} htmlFor="ch-name" required error={mapped.name}>
            <Input id="ch-name" value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label={t('Kind')} htmlFor="ch-kind" required>
            {editing ? (
              <Select id="ch-kind" value={kind} disabled options={kinds.map((k) => ({ value: k.kind, label: k.label }))} />
            ) : (
              <div className="row" style={{ gap: 8 }}>
                <Input id="ch-kind" readOnly value={kindInfo?.label ?? kind} />
                <Button size="sm" variant="ghost" onClick={() => setKind('')}>
                  {t('Change type')}
                </Button>
              </div>
            )}
          </Field>
          <div className="full">
            <Switch checked={enabled} onChange={setEnabled} label={t('Enabled')} />
          </div>
        </div>
        <div className="section-title">{t('Configuration')}</div>
        {schemaDescription ? <p className="small muted" style={{ margin: 0 }}>{schemaDescription}</p> : null}
        {editing ? (
          <p className="small muted" style={{ margin: 0 }}>
            {t('Secret fields are write-only: leave them empty to keep the stored value, or tick “Remove the stored value”.')}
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
          </>
        )}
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
  const channels = q.channels;
  const [dialog, setDialog] = useState<{ channel: NotificationChannel | null } | null>(null);
  const [results, setResults] = useState<Record<string, TestOutcome>>({});
  const policiesQ = useApiQuery<ListResponse<NotificationPolicy>>('/notifications/policies', { limit: 500 });
  const policies = asItems(policiesQ.data);
  const byChannel = useMemo(() => activePoliciesByChannel(policies), [policies]);
  const failures = useLastFailures();
  const [created, setCreated] = useState<NotificationChannel | null>(null);
  const [policyDialog, setPolicyDialog] = useState<{ channelIds: string[] } | null>(null);
  const noActivePolicy = policiesQ.data !== undefined && !policies.some((p) => p.enabled);
  const toggle = useApiMutation((v: { id: string; enabled: boolean }) => api.patch(`/notifications/channels/${v.id}`, { enabled: v.enabled }), {
    invalidate: ['/notifications/channels'],
    onError: (e) => toast.error(t('Could not update channel'), e.message),
  });
  const test = useApiMutation((id: string) => api.post<ChannelTestResult>(`/notifications/channels/${id}/test`), {
    invalidate: ['/notifications/channels', '/notifications/deliveries'],
    onSuccess: (r, id) => setResults((m) => ({ ...m, [id]: r })),
    onError: (e, id) => setResults((m) => ({ ...m, [id]: { ok: false, detail: e.message, attempts: null, error_code: e.code, delivery_id: null } })),
  });
  const del = useApiMutation((id: string) => api.del(`/notifications/channels/${id}`), {
    invalidate: ['/notifications/channels', '/notifications/policies'],
    onSuccess: () => toast.success(t('Channel deleted')),
    onError: (e) => toast.error(t('Could not delete channel'), e.message),
  });
  const kindLabel = (k: string) => kinds.find((x) => x.kind === k)?.label ?? k;

  const cols: Column<NotificationChannel>[] = [
    {
      id: 'name',
      header: t('Name'),
      cell: (c) => (
        <div>
          <strong>{c.name}</strong>
          <div className="small faint">{kindLabel(c.kind)}</div>
        </div>
      ),
      sortValue: (c) => c.name,
    },
    {
      id: 'enabled',
      header: t('Enabled'),
      cell: (c) => (
        <Switch checked={c.enabled} disabled={!canWrite} onChange={(v) => toggle.mutate({ id: c.id, enabled: v })} label={<span className="sr-only">{t('Enable channel {name}', { name: c.name })}</span>} aria-label={t('Enable channel {name}', { name: c.name })} />
      ),
    },
    {
      id: 'usedby',
      header: t('Used by'),
      cell: (c) => {
        const used = byChannel.get(c.id) ?? [];
        return (
          <div className="notif-used-by">
            {used.length ? <span className="small">{used.map((p) => p.name).join(', ')}</span> : null}
            {isUnusedChannel(c, byChannel) && policiesQ.data !== undefined ? (
              <Badge tone="warn" title={t('No enabled policy sends to this channel, so nothing is delivered to it. Enable a policy that uses it, or create a new policy.')}>
                {t('Not used by any active policy')}
              </Badge>
            ) : null}
            {!used.length && !c.enabled ? <span className="muted">—</span> : null}
          </div>
        );
      },
    },
    {
      id: 'test',
      header: t('Last test'),
      cell: (c) => {
        const r = results[c.id];
        if (r) {
          return (
            <div role="status">
              <span className="row" style={{ gap: 6 }}>
                <BoolBadge value={r.ok} yes={t('Test delivered')} no={t('Test failed')} />
                {r.attempts !== null ? <span className="small muted">{tn(r.attempts, '{n} attempt', '{n} attempts')}</span> : null}
              </span>
              {r.ok ? <span className="small muted">{r.detail}</span> : <ErrorDetail raw={r.error_code ? `${r.detail}\n${t('(code: {code})', { code: r.error_code })}` : r.detail} compact />}
            </div>
          );
        }
        return c.last_test_at ? (
          <div>
            <span className="row" style={{ gap: 6 }}>
              <BoolBadge value={c.last_test_ok} yes={t('OK')} no={t('Failed')} />
              <Time value={c.last_test_at} />
            </span>
            {c.last_test_detail ? (
              c.last_test_ok === false ? <ErrorDetail raw={c.last_test_detail} compact /> : <span className="small muted">{c.last_test_detail}</span>
            ) : null}
          </div>
        ) : (
          <span className="muted">{t('Never')}</span>
        );
      },
    },
    {
      id: 'last',
      header: t('Deliveries'),
      hideBelow: 'lg',
      // `last_sent_at` is the last SUCCESSFUL delivery; the newest failure comes from the delivery log
      cell: (c) => {
        const failedAt = failures.get(c.id);
        if (!c.last_delivery_status && !failedAt) return <span className="muted">{t('None yet')}</span>;
        return (
          <span className="notif-used-by">
            <Badge tone={c.last_delivery_status === 'sent' ? 'good' : 'bad'}>{c.last_delivery_status === 'sent' ? t('Last attempt ok') : t('Last attempt failed')}</Badge>
            <span className="small muted">
              {c.last_sent_at ? <><T text="delivered {time}" values={{ time: <Time value={c.last_sent_at} /> }} /></> : t('never delivered')}
              {c.last_delivery_status === 'failed' && failedAt ? <>; <T text="failed {time}" values={{ time: <Time value={failedAt} /> }} /></> : null}
            </span>
          </span>
        );
      },
    },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (c) =>
        canWrite ? (
          <span className="row" style={{ gap: 4, justifyContent: 'flex-end' }}>
            <Button
              size="sm"
              icon={<Send size={13} />}
              loading={test.isPending && test.variables === c.id}
              title={t('Send a test message through this channel (recorded in the delivery log)')}
              onClick={() => test.mutate(c.id)}
            >
              {t('Test')}
            </Button>
            <IconButton label={t('Edit channel')} onClick={() => setDialog({ channel: c })} disabled={kinds.length === 0}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={14} />}
              title={t('Delete channel')}
              message={<><T text="Delete channel {name}? Policies referencing it stop delivering to it." values={{ name: <strong>{c.name}</strong> }} /></>}
              confirmLabel={t('Delete')}
              onConfirm={() => del.mutateAsync(c.id)}
            >
              {t('Delete')}
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];

  return (
    <Panel
      title={t('Channels')}
      flush
      actions={
        canWrite ? (
          <Button variant="primary" size="sm" icon={<Plus size={14} />} disabled={kinds.length === 0} onClick={() => setDialog({ channel: null })}>
            {t('Add channel')}
          </Button>
        ) : null
      }
    >
      {kindsError ? <div className="banner banner-warn" style={{ margin: 12 }}>{t('Channel types could not be loaded: {message}', { message: kindsErr?.message })}</div> : null}
      {created ? (
        <div className="banner banner-good notif-banner" role="status">
          <span>
            <T text="Channel {name} created. Nothing is sent to it until a policy routes notifications to it." values={{ name: <strong>{created.name}</strong> }} />
          </span>
          <span className="row">
            {canWrite ? (
              <Button
                size="sm"
                variant="primary"
                onClick={() => {
                  setPolicyDialog({ channelIds: [created.id] });
                  setCreated(null);
                }}
              >
                {t('Create a policy for this channel')}
              </Button>
            ) : null}
            <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
              {t('Dismiss')}
            </Button>
          </span>
        </div>
      ) : null}
      {noActivePolicy && (q.data ? asItems(q.data).length > 0 : false) && !created ? (
        <div className="banner banner-warn notif-banner" role="alert">
          <span>{t('No notification will be sent until a policy routes incidents to a channel.')}</span>
          {canWrite ? (
            <Button size="sm" onClick={() => setPolicyDialog({ channelIds: [] })}>
              {t('Create a policy')}
            </Button>
          ) : null}
        </div>
      ) : null}
      <QueryState query={q}>
        {(d) => (
          <DataTable
            columns={cols}
            rows={asItems(d)}
            rowKey={(c) => c.id}
            empty={t('No channels yet. Add Telegram, Discord, Slack, Matrix, e-mail, Gotify, ntfy or a webhook.')}
          />
        )}
      </QueryState>
      {dialog ? <ChannelDialog channel={dialog.channel} kinds={kinds} onClose={() => setDialog(null)} onCreated={setCreated} /> : null}
      {policyDialog ? <PolicyDialog policy={null} channels={channels} initialChannelIds={policyDialog.channelIds} onClose={() => setPolicyDialog(null)} /> : null}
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
  categories: string[];
  channel_ids: string[];
  throttle_window_secs: string;
  throttle_max: string;
  dedup_window_secs: string;
}

/** A typed category as the id the server knows: trimmed, lower case, words joined by "_". */
function categoryId(text: string): string {
  return text.trim().toLowerCase().replace(/\s+/g, '_');
}

/** Incident categories the rules produce out of the box (MITRE ATT&CK tactics), offered as suggestions. */
const KNOWN_CATEGORIES = [
  'initial_access', 'execution', 'persistence', 'privilege_escalation', 'defense_evasion', 'credential_access',
  'discovery', 'lateral_movement', 'collection', 'command_and_control', 'exfiltration', 'impact',
];

const NUMBER_RULES = {
  throttle_window_secs: { label: t('throttle window'), min: 0, max: 86400 },
  throttle_max: { label: 'maximum', min: 0, max: 10000 },
  dedup_window_secs: { label: t('deduplication window'), min: 0, max: 604800 },
} as const;

/** English inline message for an out-of-range or non-integer number, or null when it is fine. */
function numberError(text: string, min: number, max: number): string | null {
  const txt = text.trim();
  const n = Number(txt);
  if (txt === '' || !Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) return t('Enter a whole number between {min} and {max}.', { min, max });
  return null;
}

/**
 * Removable chips plus a text box: Enter or a comma adds the typed id, Backspace
 * on an empty box removes the last chip. Suggestions come from a datalist.
 */
function CategoryChips({ id, value, onChange, suggestions }: { id: string; value: string[]; onChange: (v: string[]) => void; suggestions: readonly string[] }) {
  const [text, setText] = useState('');
  const listId = `${id}-list`;
  const add = (raw: string) => {
    const parts = raw.split(',').map(categoryId).filter(Boolean);
    if (parts.length) onChange([...value, ...parts.filter((c, i) => !value.includes(c) && parts.indexOf(c) === i)]);
    setText('');
  };
  return (
    <div className="chip-input">
      {value.length > 0 ? (
        <ul className="row notif-categories" aria-label={t('Selected categories')}>
          {value.map((c) => (
            <li key={c} className="cat-chip" title={c}>
              <span>{humanize(c)}</span>
              <button type="button" className="cat-chip-remove" aria-label={t('Remove {name}', { name: humanize(c) })} onClick={() => onChange(value.filter((x) => x !== c))}>
                <X size={12} aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      <Input
        id={id}
        aria-label={t('Incident categories')}
        mono
        list={listId}
        autoComplete="off"
        placeholder={t('Type a category, press Enter')}
        value={text}
        onChange={(e) => {
          const v = e.target.value;
          if (v.includes(',')) add(v);
          else setText(v);
        }}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault(); // Enter adds a chip; it does not submit the form
            if (text.trim()) add(text);
          } else if (e.key === 'Backspace' && text === '' && value.length > 0) {
            onChange(value.slice(0, -1));
          }
        }}
        onBlur={() => text.trim() && add(text)}
      />
      {suggestions.filter((c) => !value.includes(c)).length > 0 ? (
        <ul className="notif-suggest" aria-label={t('Categories you can add')}>
          {suggestions.filter((c) => !value.includes(c)).slice(0, 16).map((c) => (
            <li key={c} style={{ listStyle: 'none' }}>
              <button type="button" title={c} onClick={() => onChange([...value, c])}>
                + {humanize(c)}
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      <datalist id={listId}>
        {suggestions.filter((c) => !value.includes(c)).map((c) => (
          <option key={c} value={c} label={humanize(c)} />
        ))}
      </datalist>
    </div>
  );
}

/** A server field message as a sentence: capital first letter, closing full stop. */
function sentence(msg: string): string {
  const txt = msg.trim();
  if (!txt) return txt;
  const cap = txt.charAt(0).toUpperCase() + txt.slice(1);
  return /[.!?…]$/.test(cap) ? cap : `${cap}.`;
}

function toForm(p: NotificationPolicy | null): PolicyForm {
  return {
    name: p?.name ?? '',
    enabled: p?.enabled ?? true,
    triggers: p?.triggers ?? ['incident_created', 'incident_escalated', 'agent_offline', 'system_health'],
    min_severity: normalizeSeverity(p?.min_severity ?? 'medium'),
    system_ids: p?.system_ids ?? [],
    categories: p?.categories ?? [],
    channel_ids: p?.channel_ids ?? [],
    throttle_window_secs: String(p?.throttle_window_secs ?? 300),
    throttle_max: String(p?.throttle_max ?? 10),
    dedup_window_secs: String(p?.dedup_window_secs ?? 900),
  };
}

function PolicyDialog({
  policy,
  channels,
  onClose,
  initialChannelIds,
  trigger,
}: {
  policy: NotificationPolicy | null;
  channels: NotificationChannel[];
  onClose: () => void;
  /** Channels preselected in a new policy. */
  initialChannelIds?: string[];
  /** A trigger to tick on top of the stored ones; in a new policy the only one. */
  trigger?: string;
}) {
  const toast = useToast();
  const { systems } = useSystems();
  const policiesQ = useApiQuery<ListResponse<NotificationPolicy>>('/notifications/policies', { limit: 500 });
  const incidentsQ = useApiQuery<ListResponse<{ category: string | null }>>('/incidents', { limit: 200 });
  const categorySuggestions = useMemo(() => {
    const used = [...asItems(incidentsQ.data).map((i) => i.category), ...asItems(policiesQ.data).flatMap((p) => p.categories ?? [])];
    return Array.from(new Set([...KNOWN_CATEGORIES, ...used.filter((c): c is string => !!c)])).sort();
  }, [incidentsQ.data, policiesQ.data]);
  const [f, setF] = useState<PolicyForm>(() => {
    const base = toForm(policy);
    const triggers = !trigger ? base.triggers : policy ? [...new Set([...base.triggers, trigger])] : [trigger];
    return { ...base, triggers, channel_ids: policy || !initialChannelIds?.length ? base.channel_ids : initialChannelIds };
  });
  const save = useApiMutation(
    (body: Record<string, unknown>) => (policy ? api.patch(`/notifications/policies/${policy.id}`, body) : api.post('/notifications/policies', body)),
    {
      invalidate: ['/notifications/policies'],
      onSuccess: () => {
        toast.success(policy ? t('Policy updated') : t('Policy created'));
        onClose();
      },
    },
  );
  const [clientErr, setClientErr] = useState<Record<string, string>>({});
  const [advOpen, setAdvOpen] = useState(false);
  const fe = { ...Object.fromEntries(Object.entries(save.error?.fieldErrors() ?? {}).map(([k, v]) => [k, sentence(v)])), ...clientErr };
  const advError = ['throttle_window_secs', 'throttle_max', 'dedup_window_secs'].some((k) => k in fe);
  const inVain = f.triggers.map((txt) => neverSent(txt, f)).filter((x): x is string => x !== null);
  const clearErr = (k: string) =>
    setClientErr((e) => {
      if (!(k in e)) return e;
      const copy = { ...e };
      delete copy[k];
      return copy;
    });
  function submit(e: FormEvent) {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (f.triggers.length === 0) errs.triggers = t('Choose at least one trigger.');
    if (f.channel_ids.length === 0) errs.channel_ids = t('Choose at least one channel.');
    for (const [k, r] of Object.entries(NUMBER_RULES)) {
      const m = numberError(f[k as keyof typeof NUMBER_RULES], r.min, r.max);
      if (m) errs[k] = m;
    }
    setClientErr(errs);
    if (Object.keys(errs).length) return;
    save.mutate({
      name: f.name.trim(),
      enabled: f.enabled,
      triggers: f.triggers,
      min_severity: f.min_severity,
      system_ids: f.system_ids,
      categories: f.categories,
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
      title={policy ? t('Edit policy {name}', { name: policy.name }) : t('New notification policy')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" type="submit" form="policy-form" loading={save.isPending} disabled={!f.name.trim()}>
            {t('Save')}
          </Button>
        </>
      }
    >
      <form id="policy-form" className="form-grid" onSubmit={submit} noValidate>
        <Field label={t('Name')} htmlFor="np-name" required error={fe.name}>
          <Input id="np-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
        </Field>
        <Field label={t('Minimum severity')} htmlFor="np-sev" error={fe.min_severity} hint={t('Messages about less severe incidents are not sent.')}>
          <Select id="np-sev" value={f.min_severity} onChange={(e) => setF({ ...f, min_severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: `≥ ${SEVERITY_LABEL[s]}` }))} />
        </Field>
        <div className="full">
          <Switch checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} label={tc('policy', 'Enabled')} />
        </div>
        <Field label={t('Triggers')} className="full" required error={fe.triggers}>
          <div className="notif-check-grid">
            <CheckboxGroup options={NOTIFICATION_TRIGGERS.map((txt) => ({ value: txt, label: triggerLabel(txt) }))} value={f.triggers} onChange={(v) => {
              setF({ ...f, triggers: v });
              clearErr('triggers');
            }} />
          </div>
        </Field>
        {f.triggers.includes('agent_offline') ? (
          <p className="field-hint full" style={{ margin: 0 }}>
            {t('You are told about every offline computer, whatever the minimum severity is. Computers marked as often switched off are left out; you mark a computer on its page.')}
          </p>
        ) : null}
        {f.triggers.includes('system_health') ? (
          <p className="field-hint full" style={{ margin: 0 }}>
            {t('You are told when a part of ILIOS, such as its database or its disk, has had a problem for a minute, and when it works again.')}
          </p>
        ) : null}
        {inVain.length > 0 ? (
          <div className="banner banner-warn full" role="status">
            {inVain.map((text) => (
              <div key={text}>{text}</div>
            ))}
          </div>
        ) : null}
        <Field label={t('Channels')} className="full" required error={fe.channel_ids} hint={channels.length === 0 ? t('No channels configured yet.') : undefined}>
          <div className="notif-check-grid">
            <CheckboxGroup
              options={channels.map((c) => ({ value: c.id, label: c.enabled ? `${c.name} (${c.kind})` : t('{name} ({kind}) — disabled', { name: c.name, kind: c.kind }) }))}
              value={f.channel_ids}
              onChange={(v) => {
                setF({ ...f, channel_ids: v });
                clearErr('channel_ids');
              }}
            />
          </div>
        </Field>
        <Field label={t('Systems')} className="full" hint={t('None selected = all systems.')} error={fe.system_ids}>
          <div className="notif-check-grid">
            <CheckboxGroup options={systems.map((s) => ({ value: s.id, label: s.name }))} value={f.system_ids} onChange={(v) => setF({ ...f, system_ids: v })} />
          </div>
        </Field>
        <Field label={t('Incident categories')} htmlFor="np-cat" className="full" hint={t('Pick the categories to cover (or type one and press Enter). Empty = all categories.')} error={fe.categories}>
          <CategoryChips id="np-cat" value={f.categories} onChange={(v) => setF({ ...f, categories: v })} suggestions={categorySuggestions} />
        </Field>
        <details className="full notif-advanced" open={advOpen || advError} onToggle={(e) => setAdvOpen(e.currentTarget.open)}>
          <summary>
            <span className="notif-advanced-title">{t('Advanced: limits and repeats')}</span>
            <span className="small muted">{describeThrottle(Number(f.throttle_max) || 0, Number(f.throttle_window_secs) || 0, Number(f.dedup_window_secs) || 0).text}</span>
          </summary>
          <div className="form-grid notif-advanced-body">
          <Field label={t('Throttle window (s)')} htmlFor="np-tw" error={fe.throttle_window_secs} hint={t('Per channel, 0–86400. Excess notifications are summarised in one digest.')}>
          <Input id="np-tw" mono type="number" inputMode="numeric" min={0} max={86400} value={f.throttle_window_secs} onChange={(e) => {
            setF({ ...f, throttle_window_secs: e.target.value });
            clearErr('throttle_window_secs');
          }} />
          </Field>
          <Field label={t('Max notifications per window')} htmlFor="np-tm" error={fe.throttle_max} hint={t('0 disables throttling.')}>
          <Input id="np-tm" mono type="number" inputMode="numeric" min={0} max={10000} value={f.throttle_max} onChange={(e) => {
            setF({ ...f, throttle_max: e.target.value });
            clearErr('throttle_max');
          }} />
          </Field>
          <Field label={t('Deduplication window (s)')} htmlFor="np-dd" error={fe.dedup_window_secs} hint={t('Repeated notifications for the same incident are held back. 0 disables deduplication.')}>
          <Input id="np-dd" mono type="number" inputMode="numeric" min={0} max={604800} value={f.dedup_window_secs} onChange={(e) => {
            setF({ ...f, dedup_window_secs: e.target.value });
            clearErr('dedup_window_secs');
          }} />
          </Field>
          </div>
        </details>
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
    onError: (e) => toast.error(t('Could not update policy'), e.message),
  });
  const del = useApiMutation((id: string) => api.del(`/notifications/policies/${id}`), {
    invalidate: ['/notifications/policies'],
    onSuccess: () => toast.success(t('Policy deleted')),
    onError: (e) => toast.error(t('Could not delete policy'), e.message),
  });
  const chName = (id: string) => channels.find((c) => c.id === id)?.name ?? id.slice(0, 8);
  const sysName = (id: string) => systems.find((s) => s.id === id)?.name ?? id.slice(0, 8);

  // Width budget, fixed table layout (styles/ai.css `.policies-tbl`). Widths include the 20px cell padding;
  // the wrapper is 987px @1280, 1147px @1440, 1307px @1600 and loses 15px to its scrollbar once virtualised.
  //   Enabled 92, Triggers 140, From severity 120, Channels 110, Limits 208, actions 130 = 800 (always visible).
  //   Scope 160 is shown from 1440px (hide-lg) -> 960. Name has no width: it takes the rest, never less than 170.
  //   table min-width: 800 + 170 = 970 below 1440, 960 + 170 = 1130 from 1440 (<= 972 / 1132, the virtualised wrappers).
  //   Name: 187 @1280, 187 @1440, 347 @1600 (172 / 172 / 332 virtualised). Below 1440 Scope moves under the name.
  const cols: Column<NotificationPolicy>[] = [
    {
      id: 'name',
      header: t('Name'),
      className: 'cell-grow',
      sortValue: (p) => p.name,
      cell: (p) => {
        const sc = policyScope(p, sysName);
        return (
          <div title={`${p.name}\n${sc.title}`}>
            <strong className="truncate">{p.name}</strong>
            {/* the Scope column is hidden below 1440px: this line stands in for it there and is display:none from 1440px up */}
            <span className="policy-scope-line small muted">{sc.text}</span>
          </div>
        );
      },
    },
    {
      id: 'enabled',
      header: tc('policy', 'Enabled'),
      width: 92,
      nowrap: true,
      cell: (p) => <Switch checked={p.enabled} disabled={!canWrite} onChange={(v) => toggle.mutate({ id: p.id, enabled: v })} label={<span className="sr-only">{t('Enable policy {name}', { name: p.name })}</span>} aria-label={t('Enable policy {name}', { name: p.name })} />,
    },
    {
      id: 'triggers',
      header: t('Triggers'),
      width: 140,
      cell: (p) => {
        const txt = (p.triggers ?? []).map(triggerLabel).join(', ');
        return <span className="small notif-clamp" title={txt}>{txt}</span>;
      },
    },
    { id: 'sev', header: t('From severity'), width: 120, nowrap: true, cell: (p) => <SeverityBadge value={p.min_severity} compact /> },
    {
      id: 'channels',
      header: t('Channels'),
      width: 110,
      cell: (p) => {
        if (!p.channel_ids?.length) return <Badge tone="warn">{t('None')}</Badge>;
        const names = p.channel_ids.map(chName);
        // each name is one unbreakable, ellipsised unit: lines only break between names
        return (
          <span className="small notif-clamp" title={names.join(', ')}>
            {names.map((n, i) => (
              <span key={i}>
                {i > 0 ? ', ' : null}
                <span className="notif-nm">{n}</span>
              </span>
            ))}
          </span>
        );
      },
    },
    {
      id: 'scope',
      header: t('Scope'),
      width: 160,
      nowrap: true,
      hideBelow: 'lg',
      cell: (p) => {
        const sc = policyScope(p, sysName);
        return <span className="small truncate" style={{ display: 'block', maxWidth: 140 }} title={sc.title}>{sc.text}</span>;
      },
    },
    {
      id: 'throttle',
      header: t('Limits'),
      width: 208,
      cell: (p) => {
        const entry = describeThrottle(p.throttle_max, p.throttle_window_secs, p.dedup_window_secs);
        return (
          <span className="small notif-throttle">
            <span>{entry.limit}</span>
            <span className="muted">{entry.repeats}</span>
          </span>
        );
      },
    },
    {
      id: 'actions',
      header: '',
      width: 130,
      align: 'right',
      cell: (p) =>
        canWrite ? (
          <span className="row" style={{ gap: 4, justifyContent: 'flex-end' }}>
            <IconButton label={t('Edit policy')} onClick={() => setDialog({ policy: p })}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title={t('Delete policy')} message={<><T text="Delete policy {name}?" values={{ name: <strong>{p.name}</strong> }} /></>} confirmLabel={t('Delete')} onConfirm={() => del.mutateAsync(p.id)}>
              {t('Delete')}
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];
  return (
    <Panel
      title={t('Policies')}
      flush
      actions={
        canWrite ? (
          <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setDialog({ policy: null })}>
            {t('New policy')}
          </Button>
        ) : null
      }
    >
      <QueryState query={q}>
        {(d) => (
          <div className="policies-tbl">
            <DataTable columns={cols} rows={asItems(d)} rowKey={(p) => p.id} empty={t('No policies. Without a policy no notification is sent.')} />
          </div>
        )}
      </QueryState>
      {dialog ? <PolicyDialog policy={dialog.policy} channels={channels} onClose={() => setDialog(null)} /> : null}
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------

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
  }, {
    // a message that is still on its way changes without anybody doing anything
    refetchInterval: (query) => (query.state.data?.items.some((d) => d.status === 'queued') ? 15_000 : false),
  });
  const cols: Column<NotificationDelivery>[] = [
    { id: 'ts', header: t('Time'), cell: (d) => <Time value={d.ts} />, width: 110 },
    { id: 'status', header: t('Status'), cell: (d) => (
        <span>
          <Badge tone={deliveryTone(d)}>{deliveryWord(d)}</Badge>
          {d.status === 'queued' && d.attempts > 0 ? <div className="small faint">{t('Attempts so far: {attempts}', { attempts: d.attempts })}</div> : null}
        </span>
      ),
    },
    { id: 'channel', header: t('Channel'), cell: (d) => <span>{d.channel_name || '—'} <span className="faint small">{d.channel_kind}</span></span> },
    {
      id: 'trigger',
      header: t('Trigger'),
      cell: (d) => (
        <span>
          {triggerLabel(d.trigger)}
          {d.policy_name ? <div className="small faint">{d.policy_name}</div> : null}
        </span>
      ),
    },
    { id: 'subject', header: t('Subject'), cell: (d) => <span className="truncate" title={d.subject}>{d.subject || '—'}</span>, hideBelow: 'xl' },
    {
      id: 'incident',
      header: t('Incident'),
      cell: (d) =>
        d.incident_id ? (
          <Link className="mono" to={`/incidents/${d.incident_id}`}>
            {d.incident_ref ?? d.incident_id.slice(0, 8)}
          </Link>
        ) : (
          <span className="muted">—</span>
        ),
    },
    { id: 'attempts', header: t('Attempts'), cell: (d) => <span className="mono">{d.attempts}</span>, align: 'right', hideBelow: 'xl' },
    { id: 'error', header: t('Error'), cell: (d) => (d.error ? <ErrorDetail raw={d.error} tone={d.status === 'queued' || d.status === 'sent' ? 'warn' : 'bad'} compact /> : <span className="muted">—</span>) },
  ];
  return (
    <Panel title={t('Delivery log')} flush>
      <div style={{ padding: '12px 14px 0' }}>
        <Toolbar>
          <Select aria-label={t('Status')} value={f.d_status} onChange={(e) => setF({ d_status: e.target.value, d_offset: '0' })} placeholder={t('Any status')} options={DELIVERY_STATUSES.map((s) => ({ value: s, label: deliveryStatusLabel(s) }))} />
          <Select aria-label={t('Channel')} value={f.d_channel} onChange={(e) => setF({ d_channel: e.target.value, d_offset: '0' })} placeholder={t('Any channel')} options={channels.map((c) => ({ value: c.id, label: c.name }))} />
          <Select
            aria-label={t('Trigger')}
            value={f.d_trigger}
            onChange={(e) => setF({ d_trigger: e.target.value, d_offset: '0' })}
            placeholder={t('Any trigger')}
            options={[...NOTIFICATION_TRIGGERS, ...DELIVERY_ONLY_TRIGGERS].map((txt) => ({ value: txt, label: triggerLabel(txt) }))}
          />
        </Toolbar>
      </div>
      <QueryState query={q}>
        {(d) => (
          <>
            {d.items.some((x) => x.status === 'queued' && x.attempts > 0) ? (
              <p className="small" style={{ margin: '0 14px 10px' }}>
                {t('Some channels do not accept messages at the moment. You need not send them again: ILIOS repeats them by itself at growing intervals of up to 30 minutes, for one day unless the settings say otherwise.')}
              </p>
            ) : null}
            <DataTable columns={cols} rows={d.items} rowKey={(x) => x.id} empty={t('No deliveries match these filters.')} />
            <Pager total={d.total} limit={PAGE} offset={offset} onOffset={(o) => setF({ d_offset: String(o) })} />
          </>
        )}
      </QueryState>
    </Panel>
  );
}

const GUIDE = 'page-notifications';

/** "How this works": two sentences and the three stages, with what exists today as the numbers. */
function NotificationsGuide() {
  const policiesQ = useApiQuery<ListResponse<NotificationPolicy>>('/notifications/policies', { limit: 500 });
  const channelsQ = useApiQuery<ListResponse<NotificationChannel>>('/notifications/channels', { limit: 500 });
  const policies = asItems(policiesQ.data);
  const channels = asItems(channelsQ.data);
  const loaded = policiesQ.data !== undefined && channelsQ.data !== undefined;
  const activePolicies = policies.filter((p) => p.enabled).length;
  return (
    <PageGuide id={GUIDE} title={t('How notifications work')}>
      <p>{t('A policy says when to tell someone; a channel says how. Nothing is sent until a policy points at a channel.')}</p>
      <FlowDiagram
        label={t('From an event to a message')}
        layout="pipeline"
        nodes={[
          { id: 'event', label: t('Something happens'), sublabel: t('an incident is created or escalated, an agent goes offline, an action needs approval') },
          { id: 'policy', label: t('A policy decides'), sublabel: t('which events, from which severity, for which systems; it also limits floods'), value: loaded ? t('{n} on', { n: activePolicies }) : undefined, to: '?tab=policies' },
          { id: 'channel', label: t('A channel delivers'), sublabel: t('e-mail, a chat, a push message or a webhook'), value: loaded ? channels.length : undefined, to: '?tab=channels' },
        ]}
      />
    </PageGuide>
  );
}

type PageDialog = { type: 'policy'; policy: NotificationPolicy | null; channelIds?: string[]; trigger?: string } | { type: 'channel'; channel: NotificationChannel | null } | null;

export default function IntegrationsPage() {
  const { can } = useAuth();
  const canWrite = can('integrations:write');
  const [f, setF] = useUrlState({ tab: 'channels', sel: '' });
  const tab = useKnownTab(f.tab, ['channels', 'policies', 'summary', 'maintenance', 'deliveries'], (v) => setF({ tab: v }));
  const { kinds } = useChannelKinds();
  const { channels } = useChannels();
  const [dialog, setDialog] = useState<PageDialog>(null);
  const createdRef = useRef<string | null>(null);
  return (
    <div className="stack notif-tables">
      <PageHeader
        title={t('Notifications')}
        icon={<Bell size={20} />}
        subtitle={t('Where alerts are sent (channels), which events go where (policies), when messages wait (maintenance), and what was delivered (delivery log).')}
        actions={<PageGuideTrigger id={GUIDE} />}
      />
      <BaseUrlNotice />
      {tab === 'maintenance' ? null : <MaintenanceNotice />}
      {/* the picture is about channels and policies; it would push the summary and maintenance below the fold */}
      {tab === 'summary' || tab === 'maintenance' ? (
        <NotificationsGuide />
      ) : (
        <RoutingOverview
          guide={<NotificationsGuide />}
          canWrite={canWrite}
          sel={f.sel}
          onSelect={(sel) => setF({ sel })}
          onNewChannel={() => setDialog({ type: 'channel', channel: null })}
          onNewPolicy={() => setDialog({ type: 'policy', policy: null })}
          onAddHealth={(policy, channelIds) => setDialog({ type: 'policy', policy, channelIds, trigger: 'system_health' })}
          onEditPolicy={(policy) => setDialog({ type: 'policy', policy })}
          onEditChannel={(channel) => setDialog({ type: 'channel', channel })}
        />
      )}
      <Tabs
        value={tab}
        onValueChange={(v) => setF({ tab: v })}
        tabs={[
          { value: 'channels', label: t('Channels'), content: <ChannelsTab canWrite={canWrite} /> },
          { value: 'policies', label: t('Policies'), content: <PoliciesTab canWrite={canWrite} /> },
          { value: 'summary', label: t('Summary'), content: <SummaryTab canWrite={canWrite} channels={channels} /> },
          { value: 'maintenance', label: t('Maintenance'), content: <MaintenanceTab />, hidden: !can('rules:read') },
          { value: 'deliveries', label: t('Delivery log'), content: <DeliveriesTab /> },
        ]}
      />
      {dialog?.type === 'channel' ? (
        <ChannelDialog
          channel={dialog.channel}
          kinds={kinds}
          onClose={() => {
            // a channel made here is useless without a policy: go straight to one that sends to it
            const next = createdRef.current;
            createdRef.current = null;
            setDialog(next ? { type: 'policy', policy: null, channelIds: [next] } : null);
          }}
          onCreated={(c) => {
            createdRef.current = c.id;
          }}
        />
      ) : null}
      {dialog?.type === 'policy' ? <PolicyDialog policy={dialog.policy} channels={channels} initialChannelIds={dialog.channelIds} trigger={dialog.trigger} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}
