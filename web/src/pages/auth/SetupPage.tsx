import { useState, type FormEvent } from 'react';
import { Navigate, useNavigate } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { api, errorMessage } from '../../api/client';
import { SETUP_KEY, useAuth } from '../../auth/AuthContext';
import { Button, Field, Input } from '../../components/ui';
import { AuthLayout, FullScreenLoader } from './AuthLayout';

export default function SetupPage() {
  const auth = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState({ username: 'admin', password: '', confirm: '', email: '', display_name: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (auth.needsSetup === undefined && !auth.setupError) return <FullScreenLoader />;
  if (auth.needsSetup === false) return <Navigate to="/login" replace />;

  const mismatch = form.confirm.length > 0 && form.password !== form.confirm;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (form.password !== form.confirm) return;
    setBusy(true);
    setError(null);
    try {
      await api.post('/setup', {
        username: form.username,
        password: form.password,
        email: form.email || undefined,
        display_name: form.display_name || undefined,
      });
      qc.setQueryData(SETUP_KEY, { needs_setup: false });
      // sign in with the new account
      try {
        await auth.login(form.username, form.password);
        navigate('/', { replace: true });
      } catch {
        navigate('/login', { replace: true });
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="First-run setup" subtitle="No user exists on this server yet. Create the first administrator account.">
      {auth.setupError ? (
        <div className="banner banner-error" role="alert">
          <strong>Server not reachable.</strong> {auth.setupError.message}
        </div>
      ) : null}
      <form onSubmit={submit} className="form-stack">
        <Field label="Username" htmlFor="setup-user" required>
          <Input id="setup-user" autoComplete="username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
        </Field>
        <Field label="Display name" htmlFor="setup-name">
          <Input id="setup-name" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} />
        </Field>
        <Field label="E-mail" htmlFor="setup-mail">
          <Input id="setup-mail" type="email" autoComplete="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        </Field>
        <Field label="Password" htmlFor="setup-pass" required hint="Use a long, unique passphrase. The server enforces its password policy.">
          <Input id="setup-pass" type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
        </Field>
        <Field label="Confirm password" htmlFor="setup-confirm" required error={mismatch ? 'Passwords do not match.' : null}>
          <Input id="setup-confirm" type="password" autoComplete="new-password" value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} required />
        </Field>
        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
        <Button type="submit" variant="primary" loading={busy} disabled={!form.username || !form.password || mismatch}>
          Create administrator
        </Button>
      </form>
    </AuthLayout>
  );
}
