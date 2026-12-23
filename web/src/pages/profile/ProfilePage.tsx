import { useState, type FormEvent } from 'react';
import { KeyRound, Plus, Trash2, UserRound } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ApiToken, ListResponse, SessionInfo } from '../../api/types';
import type { SsoLink } from '../../api/login';
import { useAuth } from '../../auth/AuthContext';
import { Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { PASSWORD_RULE } from '../../lib/password';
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
import { chooseLanguage, language, LANGUAGES, t, type Language } from '../../i18n';
import { T } from '../../i18n/T';
import { roleName } from '../../lib/roles';
import { MfaPanel } from './MfaPanel';
import { OtherWaysIn } from './OtherWaysIn';
import { PasskeysPanel } from './PasskeysPanel';
import { waysLeft, waysTitle, type WaysLeft } from './waysLeft';
import { ProviderPanel } from './ProviderPanel';

/** Tokens that still give access. */
function activeTokens(items: readonly ApiToken[], now = Date.now()): ApiToken[] {
  return items.filter((token) => !token.revoked_at && (!token.expires_at || Date.parse(token.expires_at) > now));
}

function PasswordPanel() {
  const toast = useToast();
  const auth = useAuth();
  const hasPassword = auth.me?.has_password !== false;
  const [check, setCheck] = useState<WaysLeft | null>(null);
  const tokensQ = useApiQuery<ListResponse<ApiToken>>('/auth/tokens');
  const tokens = activeTokens(asItems(tokensQ.data));
  // the server revokes every token that is not named here: whoever knew the old password may have made one
  const [keep, setKeep] = useState<string[]>([]);
  const [f, setF] = useState({ cur: '', pw: '', confirm: '' });
  const mismatch = f.confirm.length > 0 && f.pw !== f.confirm;
  const m = useApiMutation(() => api.post<{ passkeys?: number; sso?: SsoLink | null }>('/auth/password', { current_password: hasPassword ? f.cur : undefined, new_password: f.pw, keep_api_tokens: tokens.filter((token) => keep.includes(token.id)).map((token) => token.id) }), {
    invalidate: ['/auth/tokens', '/auth/sessions'],
    onSuccess: async (r) => {
      toast.success(hasPassword ? t('Password changed') : t('Password set'));
      // with a first password there is nothing to check at the provider: the person came in through it
      setCheck(waysLeft(hasPassword ? r : { passkeys: r?.passkeys }));
      setKeep([]);
      setF({ cur: '', pw: '', confirm: '' });
      if (!hasPassword) await auth.refresh();
    },
  });
  function checked() {
    setCheck(null);
    // the link with the login provider may be gone
    if (check?.sso) void auth.refresh();
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    if (!mismatch) m.mutate();
  }
  return (
    <Panel title={t('Password')}>
      <form className="form-stack" onSubmit={submit}>
        {hasPassword ? (
          <Field label={t('Current password')} htmlFor="pp-cur" required>
            <Input id="pp-cur" type="password" autoComplete="current-password" value={f.cur} onChange={(e) => setF({ ...f, cur: e.target.value })} />
          </Field>
        ) : (
          <p className="muted" style={{ margin: 0 }}>
            {t('You sign in through the login provider, so your account has no password in ILIOS. With a password you can also sign in when the provider does not answer.')}
          </p>
        )}
        <Field label={t('New password')} htmlFor="pp-new" required hint={PASSWORD_RULE}>
          <Input id="pp-new" type="password" autoComplete="new-password" value={f.pw} onChange={(e) => setF({ ...f, pw: e.target.value })} />
        </Field>
        <Field label={t('Confirm new password')} htmlFor="pp-conf" required error={mismatch ? t('Passwords do not match.') : null}>
          <Input id="pp-conf" type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} />
        </Field>
        {tokens.length > 0 ? (
          <Field label={t('API tokens to keep')} hint={t('Changing the password revokes your API tokens. Tick the ones that programs still need and that you trust.')}>
            <CheckboxGroup columns={1} options={tokens.map((token) => ({ value: token.id, label: token.name }))} value={keep} onChange={setKeep} />
          </Field>
        ) : null}
        {tokensQ.isError && !tokensQ.data ? (
          <div className="banner banner-warn" role="alert">
            <span>{t('Your API tokens could not be loaded, so none can be kept: changing the password now revokes all of them.')}</span>{' '}
            <Button size="sm" loading={tokensQ.isFetching} onClick={() => void tokensQ.refetch()}>
              {t('Try again')}
            </Button>
          </div>
        ) : null}
        {m.error ? <InlineError error={m.error} /> : null}
        <div className="form-actions">
          <Button type="submit" variant="primary" loading={m.isPending} disabled={tokensQ.isPending || (hasPassword && !f.cur) || !f.pw || !f.confirm || mismatch}>
            {hasPassword ? t('Change password') : t('Set a password')}
          </Button>
        </div>
      </form>
      {check ? (
        <Modal open onOpenChange={(o) => !o && checked()} title={waysTitle(check)}>
          <OtherWaysIn ways={check} onDone={checked} />
        </Modal>
      ) : null}
    </Panel>
  );
}

function SessionsPanel() {
  const toast = useToast();
  const q = useApiQuery<ListResponse<SessionInfo>>('/auth/sessions');
  const revoke = useApiMutation((id: string) => api.del(`/auth/sessions/${id}`), {
    invalidate: ['/auth/sessions'],
    onSuccess: () => toast.success(t('Session revoked')),
    onError: (e) => toast.error(t('Could not revoke session'), errorMessage(e)),
  });
  const columns: Column<SessionInfo>[] = [
    { id: 'ip', header: 'IP', width: 140, cell: (s) => <span className="mono">{s.ip || '—'}</span> },
    { id: 'ua', header: t('Client'), className: 'cell-grow', cell: (s) => <span className="small truncate" title={s.user_agent ?? undefined}>{s.user_agent || '—'}</span> },
    { id: 'created', header: t('Signed in'), width: 100, cell: (s) => <Time value={s.created_at} /> },
    { id: 'seen', header: t('Last active'), width: 100, cell: (s) => <Time value={s.last_seen_at} /> },
    {
      id: 'act',
      header: '',
      width: 100,
      cell: (s) =>
        s.current ? (
          <Badge tone="accent">{t('This session')}</Badge>
        ) : (
          <ConfirmButton size="sm" variant="ghost" title={t('Revoke session')} message={t('Sign this session out? Its cookie stops working immediately.')} confirmLabel={t('Revoke')} onConfirm={() => revoke.mutateAsync(s.id)}>
            {t('Revoke')}
          </ConfirmButton>
        ),
    },
  ];
  return (
    <Panel flush title={t('Active sessions')}>
      <QueryState query={q}>{(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(s) => s.id} empty={t('No sessions.')} />}</QueryState>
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
      title={t('Create API token')}
      footer={
        token ? (
          <Button variant="primary" onClick={() => onOpenChange(false)}>
            {t('Done')}
          </Button>
        ) : (
          <>
            <Button variant="ghost" onClick={() => onOpenChange(false)}>
              {t('Cancel')}
            </Button>
            <Button variant="primary" loading={create.isPending} disabled={!f.name.trim()} onClick={() => create.mutate()}>
              {t('Create token')}
            </Button>
          </>
        )
      }
    >
      {token ? (
        <div className="stack-sm">
          <div className="banner banner-warn" role="alert">
            <T text="Copy the token now — it is shown only once. Use it as <span>Authorization: Bearer <token></span>." tags={{ span: (c) => <span className="mono">{c}</span> }} />
          </div>
          <div className="input-group">
            <div className="secret-box grow">{token}</div>
            <CopyButton value={token} label={t('Copy token')} />
          </div>
        </div>
      ) : (
        <div className="form-stack">
          <Field label={t('Name')} htmlFor="tok-name" required>
            <Input id="tok-name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder={t('e.g. ci-export')} />
          </Field>
          <Field label={t('Expires')} htmlFor="tok-exp" hint={t('If you leave this empty, the token ends after 90 days.')}>
            <Input id="tok-exp" type="datetime-local" disabled={f.never} value={f.never ? '' : f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} />
            <Checkbox checked={f.never} onChange={(never) => setF({ ...f, never })} label={t('Never expires (not recommended)')} />
          </Field>
          <Field label={t('Scopes')} hint={t('Restrict the token to a subset of your own permissions. None selected = all of your permissions.')}>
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
    onSuccess: () => toast.success(t('Token revoked')),
    onError: (e) => toast.error(t('Could not revoke token'), errorMessage(e)),
  });
  const columns: Column<ApiToken>[] = [
    { id: 'name', header: t('Name'), cell: (token) => <div><div>{token.name}</div><div className="mono small faint">{token.token_prefix}…</div></div> },
    { id: 'scopes', header: t('Scopes'), hideBelow: 'md', cell: (token) => (token.scopes?.length ? <span className="mono small">{token.scopes.join(', ')}</span> : <span className="muted">{t('All of yours')}</span>) },
    { id: 'created', header: t('Created'), width: 100, cell: (token) => <Time value={token.created_at} /> },
    { id: 'used', header: t('Last used'), width: 100, cell: (token) => <Time value={token.last_used_at} /> },
    { id: 'exp', header: t('Expires'), width: 100, cell: (token) => (token.expires_at ? <Time value={token.expires_at} /> : <span className="muted">{t('Never')}</span>) },
    {
      id: 'act',
      header: '',
      width: 100,
      cell: (token) =>
        token.revoked_at ? (
          <Badge tone="muted">{t('Revoked')}</Badge>
        ) : (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={13} />} title={t('Revoke API token')} message={t('Revoke token "{name}"? Clients using it lose access immediately.', { name: token.name })} confirmLabel={t('Revoke')} onConfirm={() => revoke.mutateAsync(token.id)}>
            {t('Revoke')}
          </ConfirmButton>
        ),
    },
  ];
  return (
    <Panel
      flush
      title={t('API tokens')}
      actions={
        <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setCreating(true)}>
          {t('New token')}
        </Button>
      }
    >
      <QueryState query={q}>{(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(token) => token.id} empty={t('You have no API tokens.')} />}</QueryState>
      {creating ? <CreateTokenDialog open onOpenChange={setCreating} /> : null}
    </Panel>
  );
}

function AppearancePanel() {
  const toast = useToast();
  const [pref, setPref] = useThemePref();
  return (
    <Panel title={t('Language and appearance')}>
      <Field label={t('Language')} htmlFor="language-pref" hint={t('Stored in this browser. The page loads again when you change it.')}>
        <Select
          id="language-pref"
          value={language()}
          onChange={(e) => chooseLanguage(e.target.value as Language)}
          options={LANGUAGES.map((l) => ({ value: l.id, label: l.name }))}
        />
      </Field>
      <Field label={t('Theme')} htmlFor="theme-pref" hint={t('Stored in this browser.')}>
        <Select
          id="theme-pref"
          value={pref}
          onChange={(e) => setPref(e.target.value as ThemePref)}
          options={[
            { value: 'system', label: t('Follow system') },
            { value: 'light', label: t('Light') },
            { value: 'dark', label: t('Dark') },
          ]}
        />
      </Field>
      <div className="form-actions" style={{ marginTop: 12 }}>
        <Button
          onClick={() => {
            resetPageGuides();
            toast.success(t('Explanations will be shown again'), t('Every “How this works” block is open again on its page.'));
          }}
        >
          {t('Show the explanations again')}
        </Button>
        <span className="small muted">{t('Opens the “How this works” block of every page again, including those you closed with “Got it”.')}</span>
      </div>
    </Panel>
  );
}

/** Who is signed in, with which role, and whether two-step sign-in protects the account. */
export function profileLead(user: { display_name?: string | null; username: string; role: string; mfa_enabled: boolean } | null | undefined): string {
  if (!user) return t('You are not signed in.');
  const who = user.display_name ? `${user.display_name} (${user.username})` : user.username;
  const mfa = user.mfa_enabled ? t('Two-step sign-in is on for your account.') : user.role === 'admin' ? t('Two-step sign-in is off for your account: turn it on below, because administrators can approve actions.') : t('Two-step sign-in is off for your account; you can turn it on below.');
  return t('You are signed in as {who}, role {role}. {mfa}', { who, role: roleName(user.role), mfa });
}

export default function ProfilePage() {
  const { user, permissions } = useAuth();
  return (
    <Page width="reading">
      <PageHeader
        title={t('Profile & security')}
        icon={<UserRound size={20} />}
        subtitle={t('Your account, password, passkeys, two-step sign-in, sessions and API tokens.')}
        actions={<PageGuideTrigger id="page-profile" />}
      />
      <Summary tone={user?.mfa_enabled || user?.role !== 'admin' ? 'neutral' : 'warn'}>{profileLead(user)}</Summary>
      <PageGuide id="page-profile" title={t('How this page works')}>
        <p>{t('This page is about you only: who you are in ILIOS, how you sign in, and what is signed in as you. Changes here affect no one else.')}</p>
      </PageGuide>
      <div className="stack">
        <Panel title={t('Account')}>
          <KeyValue
            items={[
              [t('Username'), <span className="mono" key="u">{user?.username}</span>],
              [t('Display name'), user?.display_name || null],
              [t('E-mail'), user?.email || null],
              [t('Role'), <Badge tone="accent" key="r">{user ? roleName(user.role) : ''}</Badge>],
              [t('Last login'), <Time value={user?.last_login_at} key="l" />],
              [t('Created'), <Time value={user?.created_at} absolute key="c" />],
              [t('Permissions'), <span className="small muted" key="p"><KeyRound size={11} /> {permissions.size}</span>],
            ]}
          />
        </Panel>
        <PasswordPanel />
        <PasskeysPanel />
        <MfaPanel />
        <ProviderPanel />
        <SessionsPanel />
        <TokensPanel />
        <AppearancePanel />
      </div>
    </Page>
  );
}
