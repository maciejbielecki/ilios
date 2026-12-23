import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { KeyRound, Pencil, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { passkeyOptions, WEB_ADDRESS_SETTING, type Passkey, type PasskeyList } from '../../api/login';
import { useAuth } from '../../auth/AuthContext';
import { createPasskey, passkeysSupported } from '../../auth/passkeys';
import { PasskeyProblemHelp } from '../../auth/PasskeyProblemHelp';
import { Badge, Button, ConfirmButton, Field, IconButton, Input, Modal, Panel } from '../../components/ui';
import { Time } from '../../components/badges';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { t, tServer } from '../../i18n';
import { RecoveryCodes } from './RecoveryCodes';

/** A name to start with: what the browser says it runs on. */
export function deviceName(userAgent = navigator.userAgent): string {
  const known: [RegExp, string][] = [[/iPhone/, 'iPhone'], [/iPad/, 'iPad'], [/Android/, 'Android'], [/Windows/, 'Windows'], [/Mac OS/, 'Mac'], [/Linux/, 'Linux']];
  return known.find(([re]) => re.test(userAgent))?.[1] ?? '';
}

function AddPasskeyDialog({ onClose, onAdded }: { onClose: () => void; onAdded?: () => void }) {
  const auth = useAuth();
  const toast = useToast();
  const [name, setName] = useState(deviceName);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const saved = useApiMutation((credential: unknown) => api.post<{ recovery_codes?: string[] }>('/auth/passkeys', { name: name.trim(), credential }), { invalidate: ['/auth/passkeys', '/auth/methods'] });

  const done = async () => {
    onClose();
    await auth.refresh();
    onAdded?.();
  };

  async function submit(e: FormEvent) {
    e.preventDefault();
    e.stopPropagation();
    setBusy(true);
    setError(null);
    try {
      const r = await saved.mutateAsync(await createPasskey(await passkeyOptions.register()));
      toast.success(t('Passkey added'));
      // shown once: the dialog stays until they are saved
      if (r?.recovery_codes?.length) setCodes(r.recovery_codes);
      else await done();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onOpenChange={(o) => !o && !codes && !busy && onClose()}
      title={codes ? t('Recovery codes') : t('Add a passkey')}
      footer={
        codes ? undefined : (
          <>
            <Button variant="ghost" onClick={onClose} disabled={busy}>
              {t('Cancel')}
            </Button>
            <Button type="submit" form="passkey-form" variant="primary" loading={busy} disabled={!name.trim()}>
              {t('Continue')}
            </Button>
          </>
        )
      }
    >
      {codes ? (
        <RecoveryCodes codes={codes} onSaved={() => void done()} />
      ) : (
        <form id="passkey-form" className="form-stack" onSubmit={submit}>
          <Field label={t('Name')} htmlFor="passkey-name" required hint={t('So that you recognise it later, for example the device it is on.')}>
            <Input id="passkey-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} autoFocus />
          </Field>
          <p className="muted" style={{ margin: 0 }}>
            {t('Your browser then asks where to keep the passkey: on this device, on your phone or on a security key.')}
          </p>
          {error ? (
            <div className="inline-error" role="alert">
              {errorMessage(error)}
              <PasskeyProblemHelp error={error} />
            </div>
          ) : null}
        </form>
      )}
    </Modal>
  );
}

function RenameDialog({ passkey, onClose }: { passkey: Passkey; onClose: () => void }) {
  const [name, setName] = useState(passkey.name);
  const save = useApiMutation(() => api.patch(`/auth/passkeys/${passkey.id}`, { name: name.trim() }), { invalidate: ['/auth/passkeys'], onSuccess: onClose });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('Rename the passkey')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button type="submit" form="passkey-rename" variant="primary" loading={save.isPending} disabled={!name.trim()}>
            {t('Save')}
          </Button>
        </>
      }
    >
      <form
        id="passkey-rename"
        className="form-stack"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Field label={t('Name')} htmlFor="passkey-new-name" required error={save.error ? errorMessage(save.error) : null}>
          <Input id="passkey-new-name" value={name} maxLength={64} onChange={(e) => setName(e.target.value)} autoFocus />
        </Field>
      </form>
    </Modal>
  );
}

/** The passkeys of the signed-in person, with the buttons to rename and remove them. */
export function PasskeyRows({ items }: { items: readonly Passkey[] }) {
  const auth = useAuth();
  const toast = useToast();
  const [renaming, setRenaming] = useState<Passkey | null>(null);
  const remove = useApiMutation((id: string) => api.del<{ mfa_enabled: boolean }>(`/auth/passkeys/${id}`), {
    invalidate: ['/auth/passkeys', '/auth/methods'],
    onSuccess: async (r) => {
      toast.success(t('Passkey removed'), r?.mfa_enabled === false ? t('Two-step sign-in is now off for your account.') : undefined);
      await auth.refresh();
    },
    onError: (e) => toast.error(t('Could not remove the passkey'), errorMessage(e)),
  });
  // the server turns the second step off with its last means
  const last = items.length === 1 && auth.me?.second_factors?.includes('totp') === false;
  return (
    <>
      <ul className="passkey-list">
        {items.map((p) => (
          <li key={p.id} className="row-between">
            <div className="grow">
              <div>
                <strong>{p.name}</strong> {p.usable ? null : <Badge tone="warn">{t('Does not work now')}</Badge>}
              </div>
              <div className="small muted">
                {t('Added')} <Time value={p.created_at} />
                {' · '}
                {p.last_used_at ? (
                  <>
                    {t('last used')} <Time value={p.last_used_at} />
                  </>
                ) : (
                  t('not used yet')
                )}
              </div>
              {p.usable ? null : <div className="small">{t('It was made for the address {address}. ILIOS now has another one, so add a new passkey and remove this one.', { address: p.address })}</div>}
            </div>
            <div className="row">
              <IconButton label={t('Rename {name}', { name: p.name })} onClick={() => setRenaming(p)}>
                <Pencil size={14} />
              </IconButton>
              <ConfirmButton
                size="sm"
                variant="ghost"
                icon={<Trash2 size={13} />}
                title={t('Remove the passkey')}
                message={
                  <>
                    {t('Remove “{name}”? Nobody can sign in to your account with it any more. You can also delete it on the device itself.', { name: p.name })}
                    {last ? <p>{t('It is your only second step. Without it your password alone is enough to sign in, and your recovery codes stop working.')}</p> : null}
                  </>
                }
                confirmLabel={t('Remove')}
                onConfirm={() => remove.mutateAsync(p.id)}
              >
                {t('Remove')}
              </ConfirmButton>
            </div>
          </li>
        ))}
      </ul>
      {renaming ? <RenameDialog passkey={renaming} onClose={() => setRenaming(null)} /> : null}
    </>
  );
}

/** `onAdded` is called when a passkey was added and the recovery codes, if there were any, are saved. */
export function PasskeysPanel({ onAdded }: { onAdded?: () => void }) {
  const { can } = useAuth();
  const [adding, setAdding] = useState(false);
  const q = useApiQuery<PasskeyList>('/auth/passkeys');
  const supported = passkeysSupported();
  const why = q.data?.unavailable ? tServer(q.data.unavailable) : null;
  const items = asItems(q.data);
  const add = (
    <Button size={items.length ? 'sm' : undefined} variant="primary" icon={<KeyRound size={14} aria-hidden />} disabled={!q.data || !!why || !supported} onClick={() => setAdding(true)}>
      {t('Add a passkey')}
    </Button>
  );
  return (
    <Panel title={t('Passkeys')} actions={items.length ? add : undefined}>
      <QueryState query={q}>
        {() => (
          <div className="stack-sm">
            <p className="muted" style={{ margin: 0 }}>
              {t('With a passkey you sign in with the fingerprint, face or PIN of your device instead of typing a password. A false sign-in page cannot steal it.')}
            </p>
            {why ? (
              <div className="banner banner-warn" role="note">
                <div>
                  <strong>{t('No passkey can be added yet.')}</strong> {why}
                  {can('settings:write') ? (
                    <>
                      {' '}
                      <Link to={WEB_ADDRESS_SETTING}>{t('Open settings')}</Link>
                    </>
                  ) : null}
                </div>
              </div>
            ) : !supported ? (
              <div className="banner banner-warn" role="note">
                {t('This browser cannot use passkeys. Update it, or use another one.')}
              </div>
            ) : null}
            {items.length ? <PasskeyRows items={items} /> : <div>{add}</div>}
          </div>
        )}
      </QueryState>
      {adding ? <AddPasskeyDialog onClose={() => setAdding(false)} onAdded={onAdded} /> : null}
    </Panel>
  );
}

/** After a password change: passkeys stay valid, also one that somebody else may have added. */
export function PasskeyCheck({ onDone }: { onDone: () => void }) {
  const q = useApiQuery<PasskeyList>('/auth/passkeys');
  return (
    <div className="stack-sm">
      <p style={{ margin: 0 }}>{t('Your new password is set. These passkeys still let their owner in without it. Remove every one that you do not know.')}</p>
      <QueryState query={q}>{(d) => (d.items.length ? <PasskeyRows items={d.items} /> : <p className="muted">{t('There are no passkeys any more.')}</p>)}</QueryState>
      <div className="form-actions">
        <Button variant="primary" onClick={onDone}>
          {t('I know all of them')}
        </Button>
      </div>
    </div>
  );
}
