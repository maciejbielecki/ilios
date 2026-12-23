import { lazy, Suspense, useState, type FormEvent } from 'react';
import { api, errorMessage } from '../../api/client';
import type { SsoLink } from '../../api/login';
import { useAuth } from '../../auth/AuthContext';
import { ReauthDialog } from '../../components/ReauthDialog';
import { Button, Field, Input, Spinner } from '../../components/ui';
import { PASSWORD_RULE, passwordProblem } from '../../lib/password';
import { waysLeft, waysTitle, type WaysLeft } from '../profile/waysLeft';
import { AuthLayout } from './AuthLayout';
import { t } from '../../i18n';

const OtherWaysIn = lazy(() => import('../profile/OtherWaysIn').then((m) => ({ default: m.OtherWaysIn })));

/** Shown instead of the app while `user.must_change_password` is set. */
export default function ChangePasswordPage({ forced }: { forced?: boolean }) {
  const auth = useAuth();
  const [cur, setCur] = useState('');
  const [pw, setPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [left, setLeft] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [check, setCheck] = useState<WaysLeft | null>(null);
  const problem = pw ? passwordProblem(pw, auth.user?.username ?? '') : null;
  const mismatch = confirm.length > 0 && pw !== confirm;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (pw !== confirm) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ passkeys?: number; sso?: SsoLink | null }>('/auth/password', { current_password: cur, new_password: pw });
      const left = waysLeft(r);
      if (left) setCheck(left);
      else await auth.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  if (check) {
    return (
      <>
        <AuthLayout wide keepLanguage title={waysTitle(check)}>
          <Suspense fallback={<Spinner />}>
            <OtherWaysIn ways={check} onDone={() => void auth.refresh()} />
          </Suspense>
        </AuthLayout>
        <ReauthDialog />
      </>
    );
  }

  return (
    <AuthLayout
      title={t('Change your password')}
      subtitle={forced ? t('An administrator requires you to set a new password before continuing.') : undefined}
    >
      <form onSubmit={submit} className="form-stack">
        <Field label={t('Current password')} htmlFor="cp-cur" required>
          <Input id="cp-cur" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required autoFocus />
        </Field>
        <Field label={t('New password')} htmlFor="cp-new" required hint={PASSWORD_RULE} error={left ? problem : null}>
          <Input id="cp-new" onBlur={() => setLeft(true)} type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} required />
        </Field>
        <Field label={t('Confirm new password')} htmlFor="cp-confirm" required error={mismatch ? t('Passwords do not match.') : null}>
          <Input id="cp-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} required />
        </Field>
        <p className="muted small" style={{ margin: 0 }}>
          {t('If you have API tokens, this revokes all of them. Programs that use one need a new one, which you create on your profile page.')}
        </p>
        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
        <Button type="submit" variant="primary" loading={busy} disabled={!cur || !pw || !!problem || mismatch}>
          {t('Set new password')}
        </Button>
        <Button variant="ghost" onClick={() => void auth.logout()}>
          {t('Sign out')}
        </Button>
      </form>
    </AuthLayout>
  );
}
