import { useEffect, useState, type FormEvent } from 'react';
import { Navigate, useSearchParams } from 'react-router';
import { KeyRound, LogIn } from 'lucide-react';
import { ApiError, errorMessage } from '../../api/client';
import { passkeyOptions, useAuthMethods } from '../../api/login';
import type { SecondFactor } from '../../api/types';
import { lastSignedInUserId, useAuth } from '../../auth/AuthContext';
import { askForPasskey, passkeysSupported } from '../../auth/passkeys';
import { rememberedReturn, rememberReturn, safePath, ssoErrorText, startSso } from '../../auth/sso';
import { PasskeyProblemHelp } from '../../auth/PasskeyProblemHelp';
import { Button, Field, Input } from '../../components/ui';
import { outageTitle } from '../../components/QueryState';
import { OutagePage } from './OutagePage';
import { AuthLayout, FullScreenLoader } from './AuthLayout';
import { SignInHelp } from './SignInHelp';
import { t } from '../../i18n';

/** Only allow in-app redirect targets (no protocol-relative or absolute URLs). */
export function safeNext(next: string | null): string {
  return safePath(next) ?? '/';
}

type Way = 'password' | 'passkey' | 'provider' | 'code';

export default function LoginPage() {
  const auth = useAuth();
  const [sp, setSp] = useSearchParams();
  // What the login provider sent back, read once: the address bar is cleaned right after it.
  const [back] = useState(() => ({ result: sp.get('sso'), error: sp.get('sso_error'), remembered: rememberedReturn() }));
  const requested = safeNext(sp.get('next') ?? (back.result || back.error ? back.remembered : null));
  // Captured on mount, before a sign-in can overwrite it: who held the session that ended here.
  const [expiredUserId] = useState(() => lastSignedInUserId());
  const [alreadySignedIn] = useState(() => !!auth.me);
  const [step, setStep] = useState<'password' | 'mfa'>(back.result === 'second_factor' ? 'mfa' : 'password');
  /** the second factors named by the answer to the password; after a provider they are asked for */
  const [answered, setAnswered] = useState<SecondFactor[] | null>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState<Way | null>(null);
  const [failure, setFailure] = useState<{ text: string; cause?: unknown } | null>(back.error ? { text: ssoErrorText(back.error) } : null);
  const methods = useAuthMethods();

  const returned = sp.has('sso') || sp.has('sso_error');
  useEffect(() => {
    if (!returned) return;
    rememberReturn('/');
    setSp(
      (now) => {
        now.delete('sso');
        now.delete('sso_error');
        return now;
      },
      { replace: true },
    );
  }, [returned, setSp]);

  if (auth.needsSetup) return <Navigate to="/setup" replace />;
  if (auth.outage) return <OutagePage />;
  if (auth.me === undefined && !auth.setupError) return <FullScreenLoader />;
  // `next` is honoured only for the user whose session expired; anyone else starts at the home page.
  const next = alreadySignedIn || (auth.me && expiredUserId === auth.me.user.id) ? requested : '/';
  if (auth.me) return <Navigate to={next} replace />;

  if (step === 'mfa' && !answered && methods.isPending) return <FullScreenLoader />;

  const backendDown = auth.setupError ?? (auth.meError && auth.meError.status !== 401 ? auth.meError : null);
  const provider = methods.data?.sso ?? null;
  const canPasskey = passkeysSupported();

  const pending = answered ?? methods.data?.pending_second_factors;
  // the provider was asked, but the server no longer waits for a second factor
  const tooLate = step === 'mfa' && answered === null && !!pending && pending.length === 0;
  const factors: readonly SecondFactor[] = pending ?? ['totp', 'recovery_code'];
  const byPasskey = factors.includes('passkey');
  const byApp = factors.includes('totp');
  const byCode = byApp || factors.includes('recovery_code') || factors.length === 0;

  async function attempt(way: Way, run: () => Promise<void>, explain: (e: unknown) => string = errorMessage) {
    setBusy(way);
    setFailure(null);
    try {
      await run();
    } catch (err) {
      setFailure({ text: explain(err), cause: err });
    } finally {
      setBusy(null);
    }
  }

  function submitPassword(e: FormEvent) {
    e.preventDefault();
    void attempt(
      'password',
      async () => {
        const r = await auth.login(username, password);
        // without a second factor the redirect above takes over once /auth/me reports the new session
        if (r.mfa_required) {
          setAnswered(r.methods ?? ['totp', 'recovery_code']);
          setStep('mfa');
          setPassword('');
        }
      },
      (err) =>
        err instanceof ApiError && err.status === 401
          ? t('Invalid username or password.')
          : err instanceof ApiError && err.status === 429
            ? t('Too many attempts. Wait a moment and try again.')
            : errorMessage(err),
    );
  }

  const signInWithPasskey = () =>
    void attempt('passkey', async () => {
      await auth.loginPasskey(await askForPasskey(await passkeyOptions.signIn()));
    });

  const signInAtProvider = () =>
    void attempt('provider', async () => {
      rememberReturn(requested);
      // back to this page: it knows whether the page asked for belongs to the person who signed in
      await startSso('login', requested === '/' ? '/' : `/login?next=${encodeURIComponent(requested)}`);
    });

  function submitCode(e: FormEvent) {
    e.preventDefault();
    void attempt(
      'code',
      () => auth.verifyMfa({ code: code.trim() }),
      (err) => (err instanceof ApiError && (err.code === 'invalid_code' || err.status === 400) ? t('The code was not accepted.') : expired(err)),
    );
  }

  const confirmWithPasskey = () =>
    void attempt(
      'passkey',
      async () => {
        await auth.verifyMfa({ passkey: await askForPasskey(await passkeyOptions.secondFactor()) });
      },
      expired,
    );

  const startAgain = () => {
    setStep('password');
    setAnswered(null);
    setCode('');
    setFailure(null);
  };

  const problem = failure ? (
    <div className="inline-error" role="alert">
      {failure.text}
      <PasskeyProblemHelp error={failure.cause} />
    </div>
  ) : null;

  const subtitle = tooLate
    ? undefined
    : byCode && byPasskey && canPasskey
      ? byApp
        ? t('Use your passkey, or enter the code from your authenticator app or one of your recovery codes.')
        : t('Use your passkey, or enter one of your recovery codes.')
      : byApp
        ? t('Enter the 6-digit code from your authenticator app, or one of your recovery codes.')
        : t('Enter one of your recovery codes.');

  return (
    <AuthLayout title={step === 'password' ? t('Sign in') : t('Two-factor verification')} subtitle={step === 'mfa' ? subtitle : undefined}>
      {backendDown ? (
        <div className="banner banner-error" role="alert">
          <strong>{outageTitle(backendDown)}.</strong> {t('Try again in a moment.')}
          {backendDown.status ? <span className="mono small">{' '}{t('(HTTP {status})', { status: backendDown.status })}</span> : null}
        </div>
      ) : null}
      {step === 'password' ? (
        <form onSubmit={submitPassword} className="form-stack">
          <Field label={t('Username')} htmlFor="login-user">
            <Input id="login-user" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
          </Field>
          <Field label={t('Password')} htmlFor="login-pass">
            <Input id="login-pass" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </Field>
          {problem}
          <Button type="submit" variant="primary" loading={busy === 'password'} disabled={!username || !password || !!busy}>
            {t('Sign in')}
          </Button>
          {provider || (methods.data?.passkey && canPasskey) ? (
            <>
              <hr className="divider" style={{ margin: 0 }} />
              {provider ? (
                <Button icon={<LogIn size={14} aria-hidden />} loading={busy === 'provider'} disabled={!!busy} onClick={signInAtProvider}>
                  {t('Sign in with {provider}', { provider: provider.name })}
                </Button>
              ) : null}
              {methods.data?.passkey && canPasskey ? (
                <Button icon={<KeyRound size={14} aria-hidden />} loading={busy === 'passkey'} disabled={!!busy} onClick={signInWithPasskey}>
                  {t('Sign in with a passkey')}
                </Button>
              ) : null}
            </>
          ) : null}
        </form>
      ) : tooLate ? (
        <div className="form-stack">
          <div className="inline-error" role="alert">
            {t('The sign-in took too long. Start again.')}
          </div>
          <Button variant="primary" onClick={startAgain}>
            {t('Back to sign in')}
          </Button>
        </div>
      ) : (
        <form onSubmit={submitCode} className="form-stack">
          {byPasskey && canPasskey ? (
            <Button variant={code ? 'secondary' : 'primary'} icon={<KeyRound size={14} aria-hidden />} loading={busy === 'passkey'} disabled={!!busy} onClick={confirmWithPasskey}>
              {t('Use a passkey')}
            </Button>
          ) : byPasskey ? (
            <p className="muted small" style={{ margin: 0 }}>
              {t('Your account has a passkey, but this browser cannot use passkeys. Use another browser or a code.')}
            </p>
          ) : null}
          {byCode ? (
            <Field label={byApp ? t('Verification code') : t('Recovery code')} htmlFor="login-code">
              <Input
                id="login-code"
                mono
                autoComplete="one-time-code"
                inputMode="text"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                required
                autoFocus={!(byPasskey && canPasskey)}
              />
            </Field>
          ) : null}
          {problem}
          {byCode ? (
            <Button type="submit" variant={byPasskey && canPasskey && !code ? 'secondary' : 'primary'} loading={busy === 'code'} disabled={!code.trim() || !!busy}>
              {t('Verify')}
            </Button>
          ) : null}
          <Button variant="ghost" onClick={startAgain}>
            {t('Back')}
          </Button>
        </form>
      )}
      <SignInHelp username={username} mfa={step === 'mfa'} />
    </AuthLayout>
  );
}

/** The server waits only some minutes for the second factor. */
function expired(e: unknown): string {
  return e instanceof ApiError && e.code === 'unauthenticated' ? t('The sign-in took too long. Start again.') : errorMessage(e);
}
