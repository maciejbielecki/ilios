import { useState, type FormEvent } from 'react';
import { KeyRound, Plus, ShieldCheck, Trash2, UserRound } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ApiToken, ListResponse, MfaSetupResponse, SessionInfo } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { PASSWORD_RULE } from '../../lib/password';
import { QrCode } from '../../components/QrCode';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  Checkbox,
  CheckboxGroup,
  ConfirmButton,
  CopyButton,
  Field,
  InlineError,
  Input,
  KeyValue,
  Modal,
  Page,
  PageHeader,
  Panel,
  Select,
} from '../../components/ui';
import { localInputToIso } from '../../lib/format';
import { Summary } from '../../components/Summary';
import { PageGuide, PageGuideTrigger, resetPageGuides } from '../../components/PageGuide';
import { useThemePref, type ThemePref } from '../../lib/theme';

/** Tokens that still give access. */
function activeTokens(items: readonly ApiToken[], now = Date.now()): ApiToken[] {
  return items.filter((t) => !t.revoked_at && (!t.expires_at || Date.parse(t.expires_at) > now));
}

function PasswordPanel() {
  const toast = useToast();
  const tokens = activeTokens(asItems(useApiQuery<ListResponse<ApiToken>>('/auth/tokens').data));
  // the server revokes every token that is not named here: whoever knew the old password may have made one
  const [keep, setKeep] = useState<string[]>([]);
  const [f, setF] = useState({ cur: '', pw: '', confirm: '' });
  const mismatch = f.confirm.length > 0 && f.pw !== f.confirm;
  const m = useApiMutation(() => api.post('/auth/password', { current_password: f.cur, new_password: f.pw, keep_api_tokens: tokens.filter((t) => keep.includes(t.id)).map((t) => t.id) }), {
    invalidate: ['/auth/tokens', '/auth/sessions'],
    onSuccess: () => {
      toast.success('Password changed');
      setKeep([]);
      setF({ cur: '', pw: '', confirm: '' });
    },
  });
  function submit(e: FormEvent) {
    e.preventDefault();
    if (!mismatch) m.mutate();
  }
  return (
    <Panel title="Password">
      <form className="form-stack" onSubmit={submit}>
        <Field label="Current password" htmlFor="pp-cur" required>
          <Input id="pp-cur" type="password" autoComplete="current-password" value={f.cur} onChange={(e) => setF({ ...f, cur: e.target.value })} />
        </Field>
        <Field label="New password" htmlFor="pp-new" required hint={PASSWORD_RULE}>
          <Input id="pp-new" type="password" autoComplete="new-password" value={f.pw} onChange={(e) => setF({ ...f, pw: e.target.value })} />
        </Field>
        <Field label="Confirm new password" htmlFor="pp-conf" required error={mismatch ? 'Passwords do not match.' : null}>
          <Input id="pp-conf" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} />
        </Field>
        {tokens.length > 0 ? (
          <Field label="API tokens to keep" hint="Changing the password revokes your API tokens. Tick the ones that programs still need and that you trust.">
            <CheckboxGroup columns={1} options={tokens.map((t) => ({ value: t.id, label: t.name }))} value={keep} onChange={setKeep} />
          </Field>
        ) : null}
        {m.error ? <InlineError error={m.error} /> : null}
        <div className="form-actions">
          <Button type="submit" variant="primary" loading={m.isPending} disabled={!f.cur || !f.pw || mismatch}>
            Change password
          </Button>
        </div>
      </form>
    </Panel>
  );
}

function MfaPanel() {
  const auth = useAuth();
  const toast = useToast();
  const enabled = auth.me?.mfa_enabled ?? auth.user?.mfa_enabled ?? false;
  const [setup, setSetup] = useState<MfaSetupResponse | null>(null);
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [disable, setDisable] = useState({ password: '', code: '' });

  const start = useApiMutation(() => api.post<MfaSetupResponse>('/auth/mfa/setup'), {
    onSuccess: (r) => {
      setSetup(r);
      setCode('');
    },
    onError: (e) => toast.error('Could not start MFA enrolment', errorMessage(e)),
  });
  const enable = useApiMutation(() => api.post<{ recovery_codes: string[] }>('/auth/mfa/enable', { code: code.trim() }), {
    onSuccess: async (r) => {
      setRecovery(r?.recovery_codes ?? []);
      setSetup(null);
      await auth.refresh();
    },
  });
  const off = useApiMutation(() => api.post('/auth/mfa/disable', disable), {
    onSuccess: async () => {
      toast.success('Two-factor authentication disabled');
      setDisable({ password: '', code: '' });
      await auth.refresh();
    },
  });

  return (
    <Panel title="Two-factor authentication" actions={<BoolBadge value={enabled} yes="Enabled" no="Not enabled" />}>
      {recovery ? (
        <div className="stack-sm">
          <div className="banner banner-warn" role="alert">
            <strong>Save these recovery codes now.</strong> Each can be used once instead of an authenticator code. They will not be shown again.
          </div>
          <div className="row-between">
            <span className="section-title">Recovery codes</span>
            <CopyButton value={recovery.join('\n')} label="Copy all recovery codes" />
          </div>
          <div className="secret-box" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 4 }}>
            {recovery.map((c) => (
              <span key={c}>{c}</span>
            ))}
          </div>
          <div className="form-actions">
            <Button variant="primary" onClick={() => setRecovery(null)}>
              I have stored the codes
            </Button>
          </div>
        </div>
      ) : enabled ? (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            off.mutate();
          }}
        >
          <p className="muted" style={{ margin: 0 }}>
            Sign-in requires a code from your authenticator app. To disable it, confirm with your password and a current code.
          </p>
          <div className="form-grid">
            <Field label="Password" htmlFor="mfa-off-pw" required>
              <Input id="mfa-off-pw" type="password" autoComplete="current-password" value={disable.password} onChange={(e) => setDisable({ ...disable, password: e.target.value })} />
            </Field>
            <Field label="Authenticator code" htmlFor="mfa-off-code" required>
              <Input id="mfa-off-code" mono autoComplete="one-time-code" value={disable.code} onChange={(e) => setDisable({ ...disable, code: e.target.value })} />
            </Field>
          </div>
          {off.error ? <InlineError error={off.error} /> : null}
          <div className="form-actions">
            <Button type="submit" variant="danger" loading={off.isPending} disabled={!disable.password || !disable.code}>
              Disable MFA
            </Button>
          </div>
        </form>
      ) : setup ? (
        <form
          className="form-stack"
          onSubmit={(e) => {
            e.preventDefault();
            enable.mutate();
          }}
        >
          <p className="muted" style={{ margin: 0 }}>
            Open an authenticator app on your phone, for example Microsoft Authenticator, Google Authenticator or Aegis. Add an account and scan this picture. Then enter the 6-digit code
            the app shows.
          </p>
          <QrCode text={setup.otpauth_url} label="QR code for your authenticator app" />
          <p className="muted small" style={{ margin: 0 }}>
            If you cannot scan it, choose “enter a setup key” in the app and type the secret below. Do not show the picture or the secret to anybody.
          </p>
          <Field label="Secret">
            <div className="input-group">
              <div className="secret-box grow">{setup.secret}</div>
              <CopyButton value={setup.secret} label="Copy secret" />
            </div>
          </Field>
          <Field label="otpauth URI">
            <div className="input-group">
              <div className="secret-box grow small">{setup.otpauth_url}</div>
              <CopyButton value={setup.otpauth_url} label="Copy otpauth URI" />
            </div>
          </Field>
          <Field label="Code from your app" htmlFor="mfa-code" required>
            <Input id="mfa-code" mono autoComplete="one-time-code" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
          {enable.error ? <InlineError error={enable.error} /> : null}
          <div className="form-actions">
            <Button variant="ghost" onClick={() => setSetup(null)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={enable.isPending} disabled={!code.trim()}>
              Enable MFA
            </Button>
          </div>
        </form>
      ) : (
        <div className="stack-sm">
          <p className="muted" style={{ margin: 0 }}>
            Protect your account with a time-based one-time code (TOTP) in addition to your password.
          </p>
          <div>
            <Button variant="primary" icon={<ShieldCheck size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
              Set up two-factor authentication
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

function SessionsPanel() {
  const toast = useToast();
  const q = useApiQuery<ListResponse<SessionInfo>>('/auth/sessions');
  const revoke = useApiMutation((id: string) => api.del(`/auth/sessions/${id}`), {
    invalidate: ['/auth/sessions'],
    onSuccess: () => toast.success('Session revoked'),
    onError: (e) => toast.error('Could not revoke session', errorMessage(e)),
  });
  const columns: Column<SessionInfo>[] = [
    { id: 'ip', header: 'IP', width: 140, cell: (s) => <span className="mono">{s.ip || '—'}</span> },
    { id: 'ua', header: 'Client', className: 'cell-grow', cell: (s) => <span className="small truncate" title={s.user_agent ?? undefined}>{s.user_agent || '—'}</span> },
    { id: 'created', header: 'Signed in', width: 100, cell: (s) => <Time value={s.created_at} /> },
    { id: 'seen', header: 'Last active', width: 100, cell: (s) => <Time value={s.last_seen_at} /> },
    {
      id: 'act',
      header: '',
      width: 100,
      cell: (s) =>
        s.current ? (
          <Badge tone="accent">This session</Badge>
        ) : (
          <ConfirmButton size="sm" variant="ghost" title="Revoke session" message="Sign this session out? Its cookie stops working immediately." confirmLabel="Revoke" onConfirm={() => revoke.mutateAsync(s.id)}>
            Revoke
          </ConfirmButton>
        ),
    },
  ];
  return (
    <Panel flush title="Active sessions">
      <QueryState query={q}>{(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(s) => s.id} empty="No sessions." />}</QueryState>
    </Panel>
  );
}

function CreateTokenDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { permissions } = useAuth();
  const [f, setF] = useState<{ name: string; scopes: string[]; expires_at: string; never: boolean }>({ name: '', scopes: [], expires_at: '', never: false });
  const create = useApiMutation(
    () =>
      api.post<{ token: string } & Partial<ApiToken>>('/auth/tokens', {
        name: f.name.trim(),
        scopes: f.scopes.length ? f.scopes : undefined,
        ...(f.never ? { never_expires: true } : { expires_at: localInputToIso(f.expires_at) }),
      }),
    { invalidate: ['/auth/tokens'] },
  );
  const token = create.data?.token;
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      wide
      title="Create API token"
      footer={
        token ? (
          <Button variant="primary" onClick={() => onOpenChange(false)}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button variant="primary" loading={create.isPending} disabled={!f.name.trim()} onClick={() => create.mutate()}>
              Create token
            </Button>
          </>
        )
      }
    >
      {token ? (
        <div className="stack-sm">
          <div className="banner banner-warn" role="alert">
            Copy the token now — it is shown only once. Use it as <span className="mono">Authorization: Bearer &lt;token&gt;</span>.
          </div>
          <div className="input-group">
            <div className="secret-box grow">{token}</div>
            <CopyButton value={token} label="Copy token" />
          </div>
        </div>
      ) : (
        <div className="form-stack">
          <Field label="Name" htmlFor="tok-name" required>
            <Input id="tok-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="e.g. ci-export" />
          </Field>
          <Field label="Expires" htmlFor="tok-exp" hint="If you leave this empty, the token ends after 90 days.">
            <Input id="tok-exp" type="datetime-local" disabled={f.never} value={f.never ? '' : f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} />
            <Checkbox checked={f.never} onChange={(never) => setF({ ...f, never })} label="Never expires (not recommended)" />
          </Field>
          <Field label="Scopes" hint="Restrict the token to a subset of your own permissions. None selected = all of your permissions.">
            <CheckboxGroup columns={3} options={[...permissions].sort().map((p) => ({ value: p, label: <span className="mono small">{p}</span> }))} value={f.scopes} onChange={(v) => setF({ ...f, scopes: v })} />
          </Field>
          {create.error ? <InlineError error={create.error} /> : null}
        </div>
      )}
    </Modal>
  );
}

function TokensPanel() {
  const toast = useToast();
  const q = useApiQuery<ListResponse<ApiToken>>('/auth/tokens');
  const [creating, setCreating] = useState(false);
  const revoke = useApiMutation((id: string) => api.del(`/auth/tokens/${id}`), {
    invalidate: ['/auth/tokens'],
    onSuccess: () => toast.success('Token revoked'),
    onError: (e) => toast.error('Could not revoke token', errorMessage(e)),
  });
  const columns: Column<ApiToken>[] = [
    { id: 'name', header: 'Name', cell: (t) => <div><div>{t.name}</div><div className="mono small faint">{t.token_prefix}…</div></div> },
    { id: 'scopes', header: 'Scopes', hideBelow: 'md', cell: (t) => (t.scopes?.length ? <span className="mono small">{t.scopes.join(', ')}</span> : <span className="muted">All of yours</span>) },
    { id: 'created', header: 'Created', width: 100, cell: (t) => <Time value={t.created_at} /> },
    { id: 'used', header: 'Last used', width: 100, cell: (t) => <Time value={t.last_used_at} /> },
    { id: 'exp', header: 'Expires', width: 100, cell: (t) => (t.expires_at ? <Time value={t.expires_at} /> : <span className="muted">Never</span>) },
    {
      id: 'act',
      header: '',
      width: 100,
      cell: (t) =>
        t.revoked_at ? (
          <Badge tone="muted">Revoked</Badge>
        ) : (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title="Revoke API token" message={`Revoke token "${t.name}"? Clients using it lose access immediately.`} confirmLabel="Revoke" onConfirm={() => revoke.mutateAsync(t.id)}>
            Revoke
          </ConfirmButton>
        ),
    },
  ];
  return (
    <Panel
      flush
      title="API tokens"
      actions={
        <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setCreating(true)}>
          New token
        </Button>
      }
    >
      <QueryState query={q}>{(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(t) => t.id} empty="You have no API tokens." />}</QueryState>
      {creating ? <CreateTokenDialog open onOpenChange={setCreating} /> : null}
    </Panel>
  );
}

function AppearancePanel() {
  const toast = useToast();
  const [pref, setPref] = useThemePref();
  return (
    <Panel title="Appearance">
      <Field label="Theme" htmlFor="theme-pref" hint="Stored in this browser.">
        <Select
          id="theme-pref"
          value={pref}
          onChange={(e) => setPref(e.target.value as ThemePref)}
          options={[
            { value: 'system', label: 'Follow system' },
            { value: 'light', label: 'Light' },
            { value: 'dark', label: 'Dark' },
          ]}
        />
      </Field>
      <div className="form-actions" style={{ marginTop: 12 }}>
        <Button
          onClick={() => {
            resetPageGuides();
            toast.success('Explanations will be shown again', 'Every “How this works” block is open again on its page.');
          }}
        >
          Show the explanations again
        </Button>
        <span className="small muted">Opens the “How this works” block of every page again, including those you closed with “Got it”.</span>
      </div>
    </Panel>
  );
}

/** Who is signed in, with which role, and whether two-step sign-in protects the account. */
export function profileLead(user: { display_name?: string | null; username: string; role: string; mfa_enabled: boolean } | null | undefined): string {
  if (!user) return 'You are not signed in.';
  const who = user.display_name ? `${user.display_name} (${user.username})` : user.username;
  const mfa = user.mfa_enabled ? 'Two-step sign-in is on for your account.' : user.role === 'admin' ? 'Two-step sign-in is off for your account: turn it on below, because administrators can approve actions.' : 'Two-step sign-in is off for your account; you can turn it on below.';
  return `You are signed in as ${who}, role ${user.role}. ${mfa}`;
}

export default function ProfilePage() {
  const { user, permissions } = useAuth();
  return (
    <Page width="reading">
      <PageHeader
        title="Profile & security"
        icon={<UserRound size={20} />}
        subtitle="Your account, password, two-factor authentication, sessions and API tokens."
        actions={<PageGuideTrigger id="page-profile" />}
      />
      <Summary tone={user?.mfa_enabled || user?.role !== 'admin' ? 'neutral' : 'warn'}>{profileLead(user)}</Summary>
      <PageGuide id="page-profile" title="How this page works">
        <p>This page is about you only: who you are in ILIOS, how you sign in, and what is signed in as you. Changes here affect no one else.</p>
      </PageGuide>
      <div className="stack">
        <Panel title="Account">
          <KeyValue
            items={[
              ['Username', <span className="mono" key="u">{user?.username}</span>],
              ['Display name', user?.display_name || null],
              ['E-mail', user?.email || null],
              ['Role', <Badge tone="accent" key="r">{user?.role}</Badge>],
              ['Last login', <Time value={user?.last_login_at} key="l" />],
              ['Created', <Time value={user?.created_at} absolute key="c" />],
              ['Permissions', <span className="small muted" key="p"><KeyRound size={11} /> {permissions.size}</span>],
            ]}
          />
        </Panel>
        <PasswordPanel />
        <MfaPanel />
        <SessionsPanel />
        <TokensPanel />
        <AppearancePanel />
      </div>
    </Page>
  );
}
