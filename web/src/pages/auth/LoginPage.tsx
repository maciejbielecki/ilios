import { useState, type FormEvent } from 'react';
import { Navigate, useSearchParams } from 'react-router';
import { ApiError, errorMessage } from '../../api/client';
import { lastSignedInUserId, useAuth } from '../../auth/AuthContext';
import { Button, Field, Input } from '../../components/ui';
import { AuthLayout, FullScreenLoader } from './AuthLayout';
import { SignInHelp } from './SignInHelp';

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
          ? 'Invalid username or password.'
          : err instanceof ApiError && err.status === 429
            ? 'Too many attempts. Wait a moment and try again.'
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
      setError(err instanceof ApiError && (err.status === 401 || err.status === 400) ? 'The code was not accepted.' : errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout
      title={step === 'password' ? 'Sign in' : 'Two-factor verification'}
      subtitle={step === 'mfa' ? 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.' : undefined}
    >
      {backendDown ? (
        <div className="banner banner-error" role="alert">
          <strong>Server not reachable.</strong> {backendDown.message}
          {backendDown.status ? <span className="mono"> (HTTP {backendDown.status})</span> : null}
        </div>
      ) : null}
      {step === 'password' ? (
        <form onSubmit={submitPassword} className="form-stack">
          <Field label="Username" htmlFor="login-user">
            <Input id="login-user" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
          </Field>
          <Field label="Password" htmlFor="login-pass">
            <Input id="login-pass" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </Field>
          {error ? (
            <div className="inline-error" role="alert">
              {error}
            </div>
          ) : null}
          <Button type="submit" variant="primary" loading={busy} disabled={!username || !password}>
            Sign in
          </Button>
        </form>
      ) : (
        <form onSubmit={submitCode} className="form-stack">
          <Field label="Verification code" htmlFor="login-code">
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
            Verify
          </Button>
          <Button
            variant="ghost"
            onClick={() => {
              setStep('password');
              setCode('');
              setError(null);
            }}
          >
            Back
          </Button>
        </form>
      )}
      <SignInHelp username={username} mfa={step === 'mfa'} />
    </AuthLayout>
  );
}
