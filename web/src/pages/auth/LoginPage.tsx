import { useState, type FormEvent } from 'react';
import { Navigate, useSearchParams } from 'react-router';
import { ApiError, errorMessage } from '../../api/client';
import { lastSignedInUserId, useAuth } from '../../auth/AuthContext';
import { Button, Field, Input } from '../../components/ui';
import { outageTitle } from '../../components/QueryState';
import { OutagePage } from './OutagePage';
import { AuthLayout, FullScreenLoader } from './AuthLayout';
import { SignInHelp } from './SignInHelp';
import { t } from '../../i18n';

/** Only allow in-app redirect targets (no protocol-relative or absolute URLs). */
export function safeNext(next: string | null): string {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return '/';
  return next;
}

export default function LoginPage() {
  const auth = useAuth();
  const [sp] = useSearchParams();
  const requested = safeNext(sp.get('next'));
  // Captured on mount, before a sign-in can overwrite it: who held the session that ended here.
  const [expiredUserId] = useState(() => lastSignedInUserId());
  const [alreadySignedIn] = useState(() => !!auth.me);
  const [step, setStep] = useState<'password' | 'mfa'>('password');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (auth.needsSetup) return <Navigate to="/setup" replace />;
  if (auth.outage) return <OutagePage />;
  if (auth.me === undefined && !auth.setupError) return <FullScreenLoader />;
  // `next` is honoured only for the user whose session expired; anyone else starts at the home page.
  const next = alreadySignedIn || (auth.me && expiredUserId === auth.me.user.id) ? requested : '/';
  if (auth.me) return <Navigate to={next} replace />;

  const backendDown = auth.setupError ?? (auth.meError && auth.meError.status !== 401 ? auth.meError : null);

  async function submitPassword(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await auth.login(username, password);
      if (r.mfa_required) {
        setStep('mfa');
        setPassword('');
      } else {
        // the redirect above takes over once /auth/me reports the new session
      }
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 401
          ? t('Invalid username or password.')
          : err instanceof ApiError && err.status === 429
            ? t('Too many attempts. Wait a moment and try again.')
            : errorMessage(err),
      );
    } finally {
      setBusy(false);
    }
  }

  async function submitCode(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await auth.verifyMfa(code.trim());
    } catch (err) {
      setError(err instanceof ApiError && (err.status === 401 || err.status === 400) ? t('The code was not accepted.') : errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title={step === 'password' ? t('Sign in') : t('Two-factor verification')}
      subtitle={step === 'mfa' ? t('Enter the 6-digit code from your authenticator app, or one of your recovery codes.') : undefined}
    >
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
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
          <Button type="submit" variant="primary" loading={busy} disabled={!username || !password}>
            {t('Sign in')}
          </Button>
        </form>
      ) : (
        <form onSubmit={submitCode} className="form-stack">
          <Field label={t('Verification code')} htmlFor="login-code">
            <Input
              id="login-code"
              mono
              autoComplete="one-time-code"
              inputMode="text"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              required
              autoFocus
            />
          </Field>
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
          <Button type="submit" variant="primary" loading={busy} disabled={!code.trim()}>
            {t('Verify')}
          </Button>
          <Button
            variant="ghost"
            onClick={() => {
              setStep('password');
              setCode('');
              setError(null);
            }}
          >
            {t('Back')}
          </Button>
        </form>
      )}
      <SignInHelp username={username} mfa={step === 'mfa'} />
    </AuthLayout>
  );
}
