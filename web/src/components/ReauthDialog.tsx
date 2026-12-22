// "Confirm your password": the server asks for it before sensitive changes (error code `reauth_required`). Any request
// that gets this answer waits here and is sent again after the confirmation; pages need no code of their own.

import { useEffect, useRef, useState, type FormEvent } from 'react';
import { api, ApiError, errorMessage, setReauthHandler } from '../api/client';
import { Button, Field, Input, Modal } from './ui';
import { t } from '../i18n';

export function ReauthDialog() {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needsCode, setNeedsCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const answer = useRef<((confirmed: boolean) => void) | null>(null);

  const finish = (confirmed: boolean) => {
    setOpen(false);
    setPassword('');
    setCode('');
    setError(null);
    answer.current?.(confirmed);
    answer.current = null;
  };

  useEffect(() => {
    setReauthHandler(
      (refusal) =>
        new Promise<boolean>((resolve) => {
          answer.current = resolve;
          setNeedsCode(refusal.details?.code_required === true);
          setOpen(true);
        }),
    );
    return () => {
      setReauthHandler(null);
      answer.current?.(false);
      answer.current = null;
    };
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    // the dialog can sit inside another form (portals bubble through React)
    e.stopPropagation();
    setBusy(true);
    setError(null);
    try {
      await api.post('/auth/confirm', { password, code: (needsCode && code.trim()) || undefined }, { skipAuthRedirect: true, skipReauth: true });
      finish(true);
    } catch (err) {
      // two-step sign-in may have been turned on after the question was asked
      if (err instanceof ApiError && err.fieldErrors().code) setNeedsCode(true);
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onOpenChange={(o) => !o && finish(false)}
      title={t('Confirm your password')}
      description={t('This change affects who can use ILIOS, so the server wants to be sure it is you.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => finish(false)}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" type="submit" form="reauth-form" loading={busy} disabled={!password || (needsCode && !code.trim())}>
            {t('Confirm')}
          </Button>
        </>
      }
    >
      <form id="reauth-form" className="form-stack" onSubmit={submit}>
        <Field label={t('Password')} htmlFor="reauth-pass" required>
          <Input id="reauth-pass" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </Field>
        {needsCode ? (
          <Field label={t('Code from your authenticator app')} htmlFor="reauth-code" hint={t('A code works only once. If you have just signed in with it, wait for the next one. A recovery code works too.')}>
            <Input id="reauth-code" mono autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        ) : null}
        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
      </form>
    </Modal>
  );
}
