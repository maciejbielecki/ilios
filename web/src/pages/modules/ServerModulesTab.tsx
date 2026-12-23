// Modules, Advanced, "Server modules & plugins".

import { useRef, useState } from 'react';
import { Settings2, Trash2, Upload } from 'lucide-react';
import { Link } from 'react-router';
import { egressRefusal, EgressRefusalBanner } from '../../components/Egress';
import { api, ApiError } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { InstalledModule, ServerModule, SignatureStatus } from '../../api/types';
import { HealthBadge, Time } from '../../components/badges';
import { type Column, DataTable } from '../../components/DataTable';
import { JsonView } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { InSummarySlot } from './SummarySlot';
import { Summary } from '../../components/Summary';
import { QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Drawer, InlineError, KeyValue, Modal, Panel, Select, Switch, Toolbar } from '../../components/ui';
import { humanize } from '../../lib/format';
import { validateSchema, withDefaults } from '../../lib/schema';
import { useUrlState } from '../../lib/urlState';
import { EMPTY_SCHEMA } from './health';
import { moduleName } from './dataSources';
import { t, tc, tid, tServer } from '../../i18n';
import { T } from '../../i18n/T';

const SIG_TONE: Record<SignatureStatus, 'neutral' | 'good' | 'warn' | 'bad'> = {
  builtin: 'neutral',
  verified: 'good',
  unsigned: 'warn',
  invalid: 'bad',
  untrusted_signer: 'bad',
};

function SignatureBadge({ status, signer }: { status: SignatureStatus | string; signer?: string | null }) {
  return (
    <Badge tone={SIG_TONE[status as SignatureStatus] ?? 'neutral'} title={signer ? t('Signed by {signer}', { signer }) : undefined}>
      {tid(`signature.${status}`, status === 'builtin' ? 'Built-in' : humanize(status))}
    </Badge>
  );
}

const moduleKind = (kind: string) => tid(`moduleKind.${kind}`, humanize(kind));
const moduleSource = (source: string) => tid(`moduleSource.${source}`, humanize(source));

/** Why the enable switch of a server module is not usable (null = usable). */
export function toggleBlockReason(m: ServerModule): string | null {
  // `toggle_supported` is derived on the server from the same rule PATCH enforces.
  if (!m.toggle_supported) {
    return m.id === 'core.server'
      ? t('The server core module cannot be disabled.')
      : t('This built-in module is always on; detection is controlled through rules and settings.');
  }
  if (m.source === 'plugin' && !m.enabled && m.signature_status !== 'verified') {
    return t('Plugins can only be enabled when their signature is verified by a trusted signer.');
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
        <div>{tServer(error.message)}</div>
        {missing ? <div className="small"><T text="Enable first: {modules}" values={{ modules: <span className="mono">{missing}</span> }} /></div> : null}
        {requiredBy ? <div className="small"><T text="Required by: {modules}" values={{ modules: <span className="mono">{requiredBy}</span> }} /></div> : null}
      </div>
      <Button size="sm" variant="ghost" onClick={onDismiss}>
        {t('Dismiss')}
      </Button>
    </div>
  );
}

function ModuleSettingsDialog({ id, canWrite, onClose }: { id: string; canWrite: boolean; onClose: () => void }) {
  // the list has no manifest: the settings schema comes from the detail
  const q = useApiQuery<ServerModule>(`/modules/${encodeURIComponent(id)}`, undefined, { placeholderData: undefined });
  return (
    <Modal open wide onOpenChange={(o) => !o && onClose()} title={t('Settings — {name}', { name: moduleName(id, q.data?.name) })}>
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
      toast.success(t('Settings of {name} saved', { name: moduleName(mod.id, mod.name) }));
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
      {Object.keys(schema.properties ?? {}).length === 0 ? <p className="muted">{t('This module declares no settings.')}</p> : null}
      <SchemaForm schema={schema} value={settings} onChange={setSettings} errors={{ ...serverErrors, ...clientErrors }} disabled={!canWrite} secretMode="edit" idPrefix={`sm-${mod.id}`} />
      {settingsError ? (
        <div className="banner banner-error" role="alert">
          {tServer(settingsError)}
        </div>
      ) : null}
      {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
      <InlineError error={save.error && !refusal && Object.keys(save.error.fieldErrors()).length === 0 ? save.error : null} />
      {canWrite ? (
        <div className="form-actions">
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={save.isPending}>
            {t('Save')}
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
            {m.description ? <p className="muted" style={{ margin: 0 }}>{tServer(m.description)}</p> : null}
            <KeyValue
              items={[
                [t('Name'), moduleName(m.id, m.name)],
                [t('Version'), <span className="mono">{m.version}</span>],
                [t('Kind'), moduleKind(m.kind)],
                [t('Source'), moduleSource(m.source)],
                [t('Enabled'), m.enabled ? t('Yes') : t('No')],
                [t('Running'), m.source === 'plugin' ? (m.running ? t('Loaded in the sandbox') : t('Not loaded')) : null],
                [t('Plugin kind'), m.plugin?.plugin_kind ? <span className="mono">{String(m.plugin.plugin_kind)}</span> : null],
                [t('Signature'), <SignatureBadge status={m.signature_status} signer={m.signer_name} />],
                [t('Signer'), m.signer_name],
                [t('Package SHA-256'), m.sha256 ? <span className="mono break small">{m.sha256}</span> : null],
                [t('Health'), <HealthBadge state={m.health?.state} detail={m.health?.detail} />],
                [t('Health detail'), m.health?.detail ? tServer(m.health.detail) : null],
                [t('Enable switch'), toggleBlockReason({ ...m, enabled: true }) === null ? tc('switch', 'Supported') : t('Not supported (always on)')],
                [t('Settings'), m.id === 'ai.analysis' ? t('The AI policy (AI center)') : m.settings_supported ? t('Editable here') : t('None here (configured in their own pages)')],
                [t('Installed'), <Time value={m.installed_at} absolute />],
                [t('Updated'), <Time value={m.updated_at} absolute />],
              ]}
            />
            {m.manifest?.docs ? <Markdown source={m.manifest.docs} /> : null}
            {m.manifest?.config_schema && Object.keys(m.manifest.config_schema.properties ?? {}).length ? (
              <>
                <div className="section-title">{t('Settings schema')}</div>
                <JsonView value={m.manifest.config_schema} />
              </>
            ) : null}
            <div className="section-title">{t('Manifest')}</div>
            <JsonView value={m.manifest} />
          </div>
        )}
      </QueryState>
    </Drawer>
  );
}

export function ServerModulesTab({ canWrite }: { canWrite: boolean }) {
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
        const name = moduleName(m.id, m.name);
        toast.success(m.enabled ? t('{name} enabled', { name }) : t('{name} disabled', { name }));
      },
      onError: (e, v) => setRefusal({ title: v.enabled ? t('Could not enable {id}', { id: v.id }) : t('Could not disable {id}', { id: v.id }), error: e }),
    },
  );
  const del = useApiMutation((id: string) => api.del(`/modules/${encodeURIComponent(id)}`), {
    invalidate: ['/modules', '/modules/signers'],
    onSuccess: () => {
      setRefusal(null);
      toast.success(t('Plugin removed'));
    },
    onError: (e, id) => setRefusal({ title: t('Could not remove {id}', { id }), error: e }),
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
        toast.success(t('Plugin {id} installed (disabled)', { id: m.id }));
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
      header: t('Module'),
      cell: (m) => (
        <div>
          <button type="button" className="th-sort" style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--link)' }} onClick={() => setF({ smod: m.id })}>
            {moduleName(m.id, m.name)}
          </button>
          <div className="mono faint small">{m.id}</div>
        </div>
      ),
      sortValue: (m) => m.id,
    },
    { id: 'version', header: t('Version'), cell: (m) => <span className="mono">{m.version}</span>, hideBelow: 'md' },
    { id: 'kind', header: t('Kind'), cell: (m) => moduleKind(m.kind), sortValue: (m) => m.kind },
    {
      id: 'source',
      header: t('Source'),
      cell: (m) => (
        <span className="row" style={{ gap: 4 }}>
          <Badge tone={m.source === 'plugin' ? 'info' : 'neutral'}>{moduleSource(m.source)}</Badge>
          {m.source === 'plugin' && m.running ? <Badge tone="good">{t('Running')}</Badge> : null}
        </span>
      ),
    },
    { id: 'sig', header: t('Signature'), cell: (m) => <SignatureBadge status={m.signature_status} signer={m.signer_name} />, hideBelow: 'md' },
    { id: 'health', header: t('Health'), cell: (m) => <HealthBadge state={m.health?.state} detail={m.health?.detail} /> },
    {
      id: 'enabled',
      header: t('Enabled'),
      cell: (m) => {
        const reason = toggleBlockReason(m);
        return (
          <span title={reason ?? undefined}>
            <Switch
              checked={m.enabled}
              disabled={!canWrite || reason !== null || (toggle.isPending && toggle.variables?.id === m.id)}
              onChange={(v) => toggle.mutate({ id: m.id, enabled: v })}
              label={<span className="sr-only">{t('Enable {name}', { name: moduleName(m.id, m.name) })}</span>}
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
            <Link className="btn btn-sm" to="/ai" title={t('The ai.analysis settings are the AI policy')}>
              {t('AI policy')}
            </Link>
          ) : m.settings_supported ? (
            <Button size="sm" icon={<Settings2 size={13} />} onClick={() => setSettingsFor(m.id)}>
              {t('Settings')}
            </Button>
          ) : null}
          {canWrite && m.source === 'plugin' ? (
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title={t('Remove plugin')} message={<T text="Remove plugin {id} and its package?" values={{ id: <span className="mono">{m.id}</span> }} />} confirmLabel={t('Remove')} onConfirm={() => del.mutateAsync(m.id)}>
              {t('Remove')}
            </ConfirmButton>
          ) : null}
        </span>
      ),
    },
  ];

  return (
    <div className="stack">
      {q.data ? (
        <InSummarySlot>
          <Summary tone="neutral">{t('{on} of {total} server modules are on. They run on the server (detection, notifications, AI); the data sources on hosts are under Agent modules.', { on: q.data.filter((m) => m.enabled).length, total: q.data.length })}</Summary>
        </InSummarySlot>
      ) : null}
      {canWrite ? (
        <Panel title={t('Install plugin')}>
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
                aria-label={t('Plugin package')}
                className="input"
                style={{ maxWidth: 380, paddingTop: 4 }}
                onChange={(e) => {
                  setFile(e.target.files?.[0] ?? null);
                  upload.reset();
                  setInstalled(null);
                }}
              />
              <Button type="submit" variant="primary" icon={<Upload size={14} />} disabled={!file} loading={upload.isPending}>
                {t('Upload')}
              </Button>
            </div>
            <p className="small muted" style={{ margin: 0 }}>
              {t('Packages are verified against trusted signers and stored disabled. Only plugins with a verified signature can be enabled; they run in a WebAssembly sandbox.')}
            </p>
            {upload.error ? (
              <div className="banner banner-error" role="alert">
                <div>
                  <strong>{t('Upload rejected')}</strong> <span className="mono small">{upload.error.code}</span>
                  <div>{tServer(uploadFieldError ?? upload.error.message)}</div>
                </div>
              </div>
            ) : null}
            {installed ? (
              <div className={`banner ${installed.signature_status === 'verified' ? 'banner-info' : 'banner-warn'}`} role="status">
                <T text="Installed {id} {version} (disabled) — signature:" values={{ id: <span className="mono">{installed.id}</span>, version: installed.version }} />{' '}<SignatureBadge status={installed.signature_status} signer={installed.signer_name} />
                {installed.signature_status !== 'verified' ? <>{' '}{t('It cannot be enabled until a trusted signer verifies it.')}</> : null}
              </div>
            ) : null}
          </form>
        </Panel>
      ) : null}
      {refusal ? <RefusalBanner title={refusal.title} error={refusal.error} onDismiss={() => setRefusal(null)} /> : null}
      <Panel title={t('Server modules & plugins')} flush>
        <div style={{ padding: '12px 14px 0' }}>
          <Toolbar>
            <Select aria-label={t('Kind')} value={f.kind} onChange={(e) => setF({ kind: e.target.value })} placeholder={t('Any kind')} options={Array.from(new Set([...kinds, ...(f.kind ? [f.kind] : [])])).map((k) => ({ value: k, label: moduleKind(k) }))} />
            <Select aria-label={t('Source')} value={f.source} onChange={(e) => setF({ source: e.target.value })} placeholder={t('Built-in and plugins')} options={[{ value: 'builtin', label: t('Built-in') }, { value: 'plugin', label: t('Plugins') }]} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => <DataTable columns={cols} rows={d} rowKey={(m) => m.id} activeKey={f.smod || null} empty={t('No server modules match.')} />}
        </QueryState>
      </Panel>
      {settingsFor ? <ModuleSettingsDialog id={settingsFor} canWrite={canWrite} onClose={() => setSettingsFor(null)} /> : null}
      {f.smod ? <ModuleDetailDrawer id={f.smod} onClose={() => setF({ smod: '' })} /> : null}
    </div>
  );
}
