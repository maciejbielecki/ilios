// Modules, Advanced, "Trusted signers".

import { useState } from 'react';
import { Trash2 } from 'lucide-react';
import { api } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { SignerRevokeResult, TrustedSigner } from '../../api/types';
import { Time } from '../../components/badges';
import { type Column, DataTable } from '../../components/DataTable';
import { InSummarySlot } from './SummarySlot';
import { Summary } from '../../components/Summary';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Field, InlineError, Input, Panel } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { t, tn } from '../../i18n';
import { T } from '../../i18n/T';

export function SignersTab({ canManage }: { canManage: boolean }) {
  const toast = useToast();
  const q = useApiQuery<TrustedSigner[]>('/modules/signers');
  const [form, setForm] = useState({ name: '', public_key: '' });
  const add = useApiMutation(() => api.post<TrustedSigner>('/modules/signers', { name: form.name.trim(), public_key: form.public_key.trim() }), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (s) => {
      toast.success(t('Trusted signer added'), t('Key id {keyId}. Installed plugins were re-verified.', { keyId: s.key_id }));
      setForm({ name: '', public_key: '' });
    },
  });
  const revoke = useApiMutation((id: string) => api.del<SignerRevokeResult>(`/modules/signers/${id}`), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (r) =>
      toast.success(t('Signer revoked'), r?.disabled_plugins?.length ? t('Disabled plugins: {plugins}', { plugins: r.disabled_plugins.join(', ') }) : t('No enabled plugin was signed by this key.')),
    onError: (e) => toast.error(t('Could not revoke signer'), e.message),
  });
  const fe = add.error?.fieldErrors() ?? {};
  const cols: Column<TrustedSigner>[] = [
    {
      id: 'name',
      header: t('Name'),
      cell: (s) => (
        <div>
          <strong>{s.name}</strong>
          {s.added_by_name ? <div className="small faint">{t('added by {name}', { name: s.added_by_name })}</div> : null}
        </div>
      ),
      sortValue: (s) => s.name,
    },
    { id: 'kid', header: t('Key id'), cell: (s) => <span className="mono small">{s.key_id || '—'}</span> },
    { id: 'key', header: t('Ed25519 public key'), cell: (s) => <span className="mono small break">{s.public_key}</span>, hideBelow: 'md' },
    { id: 'plugins', header: t('Plugins'), align: 'right', cell: (s) => formatNumber(s.plugin_count), sortValue: (s) => s.plugin_count },
    { id: 'added', header: t('Added'), cell: (s) => <Time value={s.added_at} />, hideBelow: 'md' },
    { id: 'state', header: t('State'), cell: (s) => (s.revoked_at ? <Badge tone="bad"><T text="Revoked {time}" values={{ time: <Time value={s.revoked_at} /> }} /></Badge> : <Badge tone="good">{t('Trusted')}</Badge>) },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (s) =>
        canManage && !s.revoked_at ? (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title={t('Revoke signer')} message={<T text="Revoke {name}? Enabled plugins signed by this key are disabled and can no longer be enabled." values={{ name: <strong>{s.name}</strong> }} />} confirmLabel={t('Revoke')} onConfirm={() => revoke.mutateAsync(s.id)}>
            {t('Revoke')}
          </ConfirmButton>
        ) : null,
    },
  ];
  return (
    <div className="stack">
      <InSummarySlot>
        <Summary tone="neutral">{q.data ? tn(q.data.length, '{n} signer is trusted: plugins signed by anyone else are not enabled.', '{n} signers are trusted: plugins signed by anyone else are not enabled.') : t('Plugins must be signed by a trusted signer before they can be enabled.')}</Summary>
      </InSummarySlot>
      <Panel title={t('Trusted plugin signers')} flush>
        <QueryState query={q}>{(d) => <DataTable columns={cols} rows={d} rowKey={(s) => s.id} empty={t('No trusted signers. Unsigned or untrusted plugins cannot be enabled.')} />}</QueryState>
      </Panel>
      {canManage ? (
        <Panel title={t('Add trusted signer')}>
          <form
            className="form-grid"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Field label={t('Name')} htmlFor="sg-name" required error={fe.name}>
              <Input id="sg-name" maxLength={128} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label={t('Public key (base64 Ed25519)')} htmlFor="sg-key" required error={fe.public_key}>
              <Input id="sg-key" mono value={form.public_key} onChange={(e) => setForm({ ...form, public_key: e.target.value })} />
            </Field>
            <div className="full form-actions">
              <InlineError error={add.error && Object.keys(fe).length === 0 ? add.error : null} />
              <Button type="submit" variant="primary" loading={add.isPending} disabled={!form.name.trim() || !form.public_key.trim()}>
                {t('Add signer')}
              </Button>
            </div>
          </form>
        </Panel>
      ) : (
        <p className="small muted">{t('Adding or revoking signers requires the pki:manage permission.')}</p>
      )}
    </div>
  );
}
