// "Confirm that it is you": the server asks for it before sensitive changes (error code `reauth_required`). Any request
// that gets this answer waits here and is sent again after the confirmation; pages need no code of their own.
// Password (with a code when the account has a second factor), a passkey, or a new sign-in at the login provider.
// The last one leaves the console, so nothing can wait for it: the way back (`?sso=`, `?sso_error=`) ends here, too.

import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { KeyRound, LogIn } from 'lucide-react';
import { api, ApiError, errorMessage, setReauthHandler } from '../api/client';
import { passkeyOptions, useAuthMethods } from '../api/login';
import { useAuth } from '../auth/AuthContext';
import { askForPasskey, passkeysSupported } from '../auth/passkeys';
import { PasskeyProblemHelp } from '../auth/PasskeyProblemHelp';
import { ssoErrorText, startSso, withoutSso } from '../auth/sso';
import { useToast } from './Toasts';
import { Button, Field, Input, Modal } from './ui';
import { t } from '../i18n';

type Way = 'password' | 'passkey' | 'provider';

/** After the way back from the provider: the server knows the person already and waits only for the second factor. */
type Question = { codeRequired: boolean; onlyFactor?: boolean };

export function ReauthDialog() {
  const { me } = useAuth();
  const loc = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const [question, setQuestion] = useState<Question | null>(null);
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needsCode, setNeedsCode] = useState(false);
  /** the passkey answered without a PIN, fingerprint or face check: the server wants the password with it */
  const [together, setTogether] = useState(false);
  const [busy, setBusy] = useState<Way | null>(null);
  const [error, setError] = useState<{ text: string; cause?: unknown } | null>(null);
  const answer = useRef<((confirmed: boolean) => void) | null>(null);

  const hasPassword = me?.has_password !== false;
  const factors = me?.second_factors;
  const canPasskey = !!factors?.includes('passkey') && passkeysSupported();
  const linked = !!me?.sso?.linked;
  const methods = useAuthMethods({ enabled: !!question && linked });
  const provider = linked && !question?.onlyFactor ? (methods.data?.sso ?? null) : null;

  const ask = (q: Question) => {
    setPassword('');
    setCode('');
    setTogether(false);
    setError(null);
    setNeedsCode(q.codeRequired);
    setQuestion(q);
  };

  const finish = (confirmed: boolean) => {
    if (confirmed && question?.onlyFactor) toast.success(t('Confirmed'), t('Now repeat what you wanted to do.'));
    setQuestion(null);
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
          ask({ codeRequired: refusal.details?.code_required === true });
        }),
    );
    return () => {
      setReauthHandler(null);
      answer.current?.(false);
      answer.current = null;
    };
  }, []);

  // back from the login provider
  const { pathname, search } = loc;
  useEffect(() => {
    const sp = new URLSearchParams(search);
    const [result, failed] = [sp.get('sso'), sp.get('sso_error')];
    if (result === null && failed === null) return;
    navigate(pathname + withoutSso(search), { replace: true });
    if (failed !== null) toast.push({ tone: 'error', title: t('The login provider did not help'), body: ssoErrorText(failed) }, 0);
    else if (result === 'linked') toast.success(t('Your account is linked with the login provider'));
    else if (result === 'confirmed') toast.success(t('Confirmed'), t('Now repeat what you wanted to do.'));
    else if (result === 'second_factor') ask({ codeRequired: true, onlyFactor: true });
  }, [pathname, search, navigate, toast]);

  async function attempt(way: Way, run: () => Promise<void>) {
    setBusy(way);
    setError(null);
    try {
      await run();
    } catch (err) {
      const fields = err instanceof ApiError ? err.fieldErrors() : {};
      // two-step sign-in may have been turned on after the question was asked
      if (fields.code) setNeedsCode(true);
      if (way === 'passkey' && fields.password) {
        setTogether(true);
        setError({ text: t('Your passkey was accepted, but it did not ask for a PIN, fingerprint or face. Type your password as well, then use the passkey once more.') });
      } else if (err instanceof ApiError && err.code === 'sso_confirm_required') {
        setError({ text: t('Your account has no password in ILIOS. Sign in at the login provider again.') });
      } else {
        setError({ text: errorMessage(err), cause: err });
      }
    } finally {
      setBusy(null);
    }
  }

  const confirm = (body: Record<string, unknown>) => api.post('/auth/confirm', body, { skipAuthRedirect: true, skipReauth: true });

  const withPasskey = () =>
    void attempt('passkey', async () => {
      // a passkey answers one question only, so each attempt fetches a new one
      const passkey = await askForPasskey(await passkeyOptions.confirm());
      await confirm(together && password ? { password, passkey } : { passkey });
      finish(true);
    });

  const atProvider = () => void attempt('provider', () => startSso('confirm', pathname + withoutSso(search)));

  function submit(e: FormEvent) {
    e.preventDefault();
    // the dialog can sit inside another form (portals bubble through React)
    e.stopPropagation();
    if (together && !code.trim()) return withPasskey();
    void attempt('password', async () => {
      await confirm({ password: asksPassword ? password : undefined, code: (needsCode && code.trim()) || undefined });
      finish(true);
    });
  }

  const onlyFactor = !!question?.onlyFactor;
  const asksPassword = hasPassword && !onlyFactor;
  const byApp = !factors || factors.includes('totp');
  // without a password the provider or a passkey answers; a code alone says too little
  const asksCode = needsCode && (asksPassword || onlyFactor);
  const typed = asksPassword || asksCode;
  const ready = (!asksPassword || !!password) && (!asksCode || !!code.trim() || (together && !!password));
  const others = canPasskey || !!provider;

  return (
    <Modal
      open={!!question}
      onOpenChange={(o) => !o && finish(false)}
      title={others || !typed ? t('Confirm that it is you') : onlyFactor ? t('One more step') : t('Confirm your password')}
      description={onlyFactor ? t('The login provider confirmed your sign-in. ILIOS still needs your second step.') : t('This change affects who can use ILIOS, so the server wants to be sure it is you.')}
      footer={
        <>
          <Button variant="ghost" onClick={() => finish(false)}>
            {t('Cancel')}
          </Button>
          {typed ? (
            <Button variant="primary" type="submit" form="reauth-form" loading={busy === 'password'} disabled={!ready || !!busy}>
              {t('Confirm')}
            </Button>
          ) : null}
        </>
      }
    >
      <form id="reauth-form" className="form-stack" onSubmit={submit}>
        {asksPassword ? (
          <Field label={t('Password')} htmlFor="reauth-pass" required>
            <Input id="reauth-pass" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
          </Field>
        ) : null}
        {asksCode ? (
          <Field
            label={byApp ? t('Code from your authenticator app') : t('Recovery code')}
            htmlFor="reauth-code"
            hint={byApp ? t('A code works only once. If you have just signed in with it, wait for the next one. A recovery code works too.') : t('Each recovery code works only once. A passkey is the better choice here.')}
          >
            <Input id="reauth-code" mono autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        ) : null}
        {!typed && !others && !methods.isFetching ? (
          <p className="muted" style={{ margin: 0 }}>
            {t('Your account has no password in ILIOS, and this browser offers neither a passkey nor the login provider. Sign out and sign in again: that counts as a confirmation too.')}
          </p>
        ) : null}
        {error ? (
          <div className="inline-error" role="alert">
            {error.text}
            <PasskeyProblemHelp error={error.cause} />
          </div>
        ) : null}
        {others ? (
          <div className="stack-sm">
            {typed ? <span className="muted small">{t('Or, instead of typing:')}</span> : null}
            <div className="row" style={{ flexWrap: 'wrap' }}>
              {canPasskey ? (
                <Button icon={<KeyRound size={14} aria-hidden />} loading={busy === 'passkey'} disabled={!!busy || (together && !password)} onClick={withPasskey}>
                  {t('Use a passkey')}
                </Button>
              ) : null}
              {provider ? (
                <Button icon={<LogIn size={14} aria-hidden />} loading={busy === 'provider'} disabled={!!busy} onClick={atProvider}>
                  {t('Sign in with {provider}', { provider: provider.name })}
                </Button>
              ) : null}
            </div>
            {provider ? <span className="muted small">{t('{provider} opens in this window and brings you back to this page. What you have not saved is lost, and you repeat the change afterwards.', { provider: provider.name })}</span> : null}
          </div>
        ) : null}
      </form>
    </Modal>
  );
}
