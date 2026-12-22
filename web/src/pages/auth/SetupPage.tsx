import { useState, type FormEvent } from 'react';
import { Link, Navigate, useNavigate } from 'react-router';
import { useQueryClient } from '@tanstack/react-query';
import { api, errorMessage } from '../../api/client';
import { SETUP_KEY, useAuth } from '../../auth/AuthContext';
import { Button, Field, Input } from '../../components/ui';
import { REMEDIATION_DISTINCT_APPROVER_KEY } from '../../api/types';
import { PASSWORD_RULE, passwordProblem } from '../../lib/password';
import { AuthLayout, FullScreenLoader } from './AuthLayout';

/** ILIOS starts with the four-eyes rule on. Somebody who works alone could then never approve their own proposal. */
function OnlyAdministrator({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function alone() {
    setBusy(true);
    setError(null);
    try {
      await api.put(`/settings/${encodeURIComponent(REMEDIATION_DISTINCT_APPROVER_KEY)}`, { value: false });
      onDone();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <AuthLayout title="Are you the only administrator?" subtitle="Your account is ready. One question is left.">
      <div className="form-stack">
        <p style={{ margin: 0 }}>
          ILIOS can propose a repair for an incident, for example stopping a program. Normally a second person must approve what somebody proposed. If you work alone, nobody could approve your own proposals.
        </p>
        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
        <Button variant="primary" loading={busy} onClick={() => void alone()}>
          Yes, let me approve my own proposals
        </Button>
        <Button disabled={busy} onClick={onDone}>
          No, a second person must approve
        </Button>
        <p className="muted small" style={{ margin: 0 }}>
          You can change this at any time under Settings, Remediation.
        </p>
      </div>
    </AuthLayout>
  );
}

export default function SetupPage() {
  const auth = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState({ username: 'admin', password: '', confirm: '', email: '', display_name: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [left, setLeft] = useState(false);
  const [created, setCreated] = useState(false);

  if (auth.needsSetup === undefined && !auth.setupError) return <FullScreenLoader />;
  if (created) return <OnlyAdministrator onDone={() => navigate('/', { replace: true })} />;
  // while signing in below, the server already has its first user
  if (auth.needsSetup === false && !busy) return <Navigate to="/login" replace />;

  const problem = form.password ? passwordProblem(form.password, form.username) : null;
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
        setCreated(true);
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
        <Field label="Password" htmlFor="setup-pass" required hint={PASSWORD_RULE} error={left ? problem : null}>
          <Input id="setup-pass" onBlur={() => setLeft(true)} type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required />
        </Field>
        <Field label="Confirm password" htmlFor="setup-confirm" required error={mismatch ? 'Passwords do not match.' : null}>
          <Input id="setup-confirm" type="password" autoComplete="new-password" value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} required />
        </Field>
        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
        <Button type="submit" variant="primary" loading={busy} disabled={!form.username || !form.password || !!problem || form.confirm !== form.password}>
          Create administrator
        </Button>
      </form>
      <p className="small">
        Does the browser warn about this page? <Link to="/trust">See how to make this computer trust the server.</Link>
      </p>
    </AuthLayout>
  );
}
