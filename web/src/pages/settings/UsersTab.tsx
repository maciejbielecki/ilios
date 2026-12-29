import { useState } from 'react';
import { Link } from 'react-router';
import { KeyRound, Plus, ShieldOff, Trash2, UserPlus } from 'lucide-react';
import { api, ApiError, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { ROLES, type ListResponse, type User } from '../../api/types';
import type { SsoLink } from '../../api/login';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, Time } from '../../components/badges';
import { PASSWORD_RULE } from '../../lib/password';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Checkbox, ConfirmButton, Field, InlineError, Input, KeyValue, Modal, Panel, Select, Switch } from '../../components/ui';
import { ROLE_DESCRIPTIONS, roleName } from '../../lib/roles';
import { t, tc, tid } from '../../i18n';
import { T, TN } from '../../i18n/T';
import { humanize } from '../../lib/format';

function roleHint(role: string): string | undefined {
  return (ROLE_DESCRIPTIONS as Record<string, string>)[role];
}

const roleOptions = ROLES.map((r) => ({ value: r, label: tid(`role.${r}`, humanize(r)) }));

/** Clear message for the server's "last administrator" protection (409). */
function userError(e: unknown): string {
  if (e instanceof ApiError && e.status === 409) return t('{message} — the last active administrator cannot be removed, demoted or disabled.', { message: e.message });
  return errorMessage(e);
}

function CreateUserDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const toast = useToast();
  const [f, setF] = useState({ username: '', display_name: '', email: '', role: 'viewer', password: '', must_change_password: true });
  const create = useApiMutation(
    () =>
      api.post('/users', {
        username: f.username.trim(),
        password: f.password,
        role: f.role,
        email: f.email || undefined,
        display_name: f.display_name || undefined,
        must_change_password: f.must_change_password,
      }),
    {
      invalidate: ['/users'],
      onSuccess: () => {
        toast.success(t('User {username} created', { username: f.username }));
        onOpenChange(false);
      },
    },
  );
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={t('Create user')}
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={create.isPending} disabled={!f.username.trim() || !f.password} onClick={() => create.mutate()}>
            {t('Create')}
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label={t('Username')} htmlFor="nu-user" required>
          <Input id="nu-user" autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />
        </Field>
        <Field label={t('Role')} htmlFor="nu-role" required hint={roleHint(f.role)}>
          <Select id="nu-role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })} options={roleOptions} />
        </Field>
        <Field label={t('Display name')} htmlFor="nu-name">
          <Input id="nu-name" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
        </Field>
        <Field label={t('E-mail')} htmlFor="nu-mail">
          <Input id="nu-mail" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
        </Field>
        <Field label={t('Initial password')} htmlFor="nu-pass" required className="full" hint={PASSWORD_RULE}>
          <Input id="nu-pass" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        </Field>
        <div className="full">
          <Checkbox checked={f.must_change_password} onChange={(v) => setF({ ...f, must_change_password: v })} label={t('Require a password change at first sign-in')} />
        </div>
      </div>
      {create.error ? <InlineError error={create.error} /> : null}
    </Modal>
  );
}

interface UserFields {
  role: string;
  email: string;
  display_name: string;
  disabled: boolean;
}

/** What a reset did to the link with the login provider, which opens the account without a password. */
function LinkNote({ link, username }: { link: SsoLink & { by: 'password' | 'mfa' }; username: string }) {
  const { account } = link;
  if (link.removed) {
    return (
      <div className="banner" role="status">
        {t('The link with the account {account} at the login provider was removed. {username} can make it again on the profile page.', { account, username })}
      </div>
    );
  }
  return (
    <div className="banner banner-warn" role="alert">
      {link.by === 'password'
        ? t('The account {account} at the login provider still opens this account, because the provider made it. If somebody else may have got in, disable the account at the provider as well.', { account })
        : t('The account {account} at the login provider still opens this account. Resetting the password removes the link, unless the provider made the account: then disable it there.', { account })}
    </div>
  );
}

function EditUserDialog({ user, onClose, isSelf }: { user: User; onClose: () => void; isSelf: boolean }) {
  const toast = useToast();
  // only what was changed here is sent: somebody else may have changed the rest since this window was opened
  const stored: UserFields = { role: user.role, email: user.email ?? '', display_name: user.display_name ?? '', disabled: user.disabled };
  const [edits, setEdits] = useState<Partial<UserFields>>({});
  const f = { ...stored, ...edits };
  const changes = Object.fromEntries(Object.entries(edits).filter(([k, v]) => v !== stored[k as keyof UserFields]));
  const set = (part: Partial<UserFields>) => setEdits({ ...edits, ...part });
  const [newPw, setNewPw] = useState('');
  const save = useApiMutation(
    // an empty e-mail address or name removes it
    () => api.patch(`/users/${user.id}`, changes),
    {
      invalidate: ['/users'],
      onSuccess: () => {
        toast.success(t('User updated'));
        onClose();
      },
    },
  );
  // passkeys that still open the account after its password was reset
  const [passkeysLeft, setPasskeysLeft] = useState(0);
  // what became of the link with the login provider, and by which reset
  const [link, setLink] = useState<(SsoLink & { by: 'password' | 'mfa' }) | null>(null);
  const resetPw = useApiMutation(() => api.post<{ passkeys?: number; sso?: SsoLink | null }>(`/users/${user.id}/reset-password`, { new_password: newPw }), {
    invalidate: ['/users'],
    onSuccess: (r) => {
      toast.success(t('Password reset; the user’s sessions were revoked'));
      setPasskeysLeft(r?.passkeys ?? 0);
      setLink(r?.sso ? { ...r.sso, by: 'password' } : null);
      setNewPw('');
    },
    onError: (e) => toast.error(t('Password reset failed'), errorMessage(e)),
  });
  const resetMfa = useApiMutation(() => api.post<{ sso?: SsoLink | null }>(`/users/${user.id}/reset-mfa`), {
    invalidate: ['/users'],
    onSuccess: (r) => {
      toast.success(t('All second factors of this user are removed'));
      setPasskeysLeft(0);
      // after a password reset more is known about the link than this answer says
      if (r?.sso) setLink((old) => old ?? { ...r.sso!, by: 'mfa' });
    },
    onError: (e) => toast.error(t('MFA reset failed'), errorMessage(e)),
  });
  const restore = useApiMutation(() => api.patch(`/users/${user.id}`, { restore_access: true }), {
    invalidate: ['/users'],
    onSuccess: () => toast.success(t('{username} can log in again', { username: user.username })),
    onError: (e) => toast.error(t('The access was not restored'), errorMessage(e)),
  });
  const del = useApiMutation(() => api.del(`/users/${user.id}`), {
    invalidate: ['/users'],
    onSuccess: () => {
      toast.success(t('User deleted'));
      onClose();
    },
    onError: (e) => toast.error(t('Delete failed'), userError(e)),
  });

  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      wide
      title={t('User · {username}', { username: user.username })}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Close')}
          </Button>
          <Button variant="primary" loading={save.isPending} disabled={Object.keys(changes).length === 0} onClick={() => save.mutate()}>
            {t('Save changes')}
          </Button>
        </>
      }
    >
      <div className="stack">
        <KeyValue
          cols={2}
          items={[
            [t('Created'), <Time value={user.created_at} absolute key="c" />],
            [t('Last login'), <Time value={user.last_login_at} key="l" />],
            [t('MFA'), <BoolBadge value={user.mfa_enabled} yes={tc('task', 'Enabled')} no={t('Not enabled')} key="m" />],
            [t('Must change password'), <BoolBadge value={user.must_change_password} key="p" />],
          ]}
        />
        {user.access_lost ? (
          <div className="banner banner-warn" role="status">
            <div className="stack-sm">
              <div>{t('The groups at the login provider no longer give {username} access, so nobody can log in to this account. That ends by itself when the groups are back.', { username: user.username })}</div>
              <div>
                <ConfirmButton
                  title={t('Restore access')}
                  message={t('Let {username} log in again, although the login provider withdrew the access? From then on the role is set here, and the groups no longer change it.', { username: user.username })}
                  confirmLabel={t('Restore access')}
                  onConfirm={() => restore.mutateAsync()}
                >
                  {t('Restore access')}
                </ConfirmButton>
              </div>
            </div>
          </div>
        ) : null}
        <div className="form-grid">
          <Field label={t('Role')} htmlFor="eu-role" hint={roleHint(f.role)}>
            <Select id="eu-role" value={f.role} onChange={(e) => set({ role: e.target.value })} options={roleOptions} />
          </Field>
          <Field label={t('Display name')} htmlFor="eu-name">
            <Input id="eu-name" value={f.display_name} onChange={(e) => set({ display_name: e.target.value })} />
          </Field>
          <Field label={t('E-mail')} htmlFor="eu-mail">
            <Input id="eu-mail" type="email" value={f.email} onChange={(e) => set({ email: e.target.value })} />
          </Field>
          <div className="field">
            <Switch checked={f.disabled} onChange={(v) => set({ disabled: v })} label={t('Account disabled')} hint={isSelf ? t('You cannot sign in again after disabling your own account.') : undefined} />
          </div>
        </div>
        {save.error ? <InlineError error={userError(save.error)} /> : null}

        <hr className="divider" />
        <div className="section-title">{t('Credentials')}</div>
        {isSelf ? (
          <p className="muted small" style={{ margin: 0 }}>
            <T text="You change your own password and two-factor authentication on your <a>profile page</a>." tags={{ a: (c) => <Link to="/profile">{c}</Link> }} />
          </p>
        ) : (
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <Field label={t('New password')} htmlFor="eu-pw" hint={t('All of the user’s sessions are revoked.')}>
              <Input id="eu-pw" type="password" autoComplete="new-password" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
            </Field>
            <Button icon={<KeyRound size={14} />} disabled={!newPw} loading={resetPw.isPending} onClick={() => resetPw.mutate()}>
              {t('Reset password')}
            </Button>
          </div>
        )}
        {passkeysLeft > 0 ? (
          <div className="banner banner-warn" role="alert">
            <div className="stack-sm">
              <div>
                <TN n={passkeysLeft} one="<b>{n} passkey still opens this account</b>, without the new password." other="<b>{n} passkeys still open this account</b>, without the new password." tags={{ b: (c) => <strong>{c}</strong> }} />{' '}
                {t('If somebody else may have got into the account, remove them. This also removes the authenticator app and the recovery codes, and the user sets up the second step again.')}
              </div>
              <div>
                <Button variant="danger" icon={<ShieldOff size={14} />} loading={resetMfa.isPending} onClick={() => resetMfa.mutate()}>
                  {t('Remove all second factors')}
                </Button>
              </div>
            </div>
          </div>
        ) : null}
        {link ? <LinkNote link={link} username={user.username} /> : null}
        <div className="row">
          <ConfirmButton
            icon={<ShieldOff size={14} />}
            disabled={isSelf || (!user.mfa_enabled && passkeysLeft === 0)}
            title={t('Reset MFA')}
            message={t('Remove the authenticator app, all passkeys and the recovery codes of {username}? The user is signed out everywhere. The password alone is then enough to sign in, until the user sets up a second step again.', { username: user.username })}
            confirmLabel={t('Remove all second factors')}
            onConfirm={() => resetMfa.mutateAsync()}
          >
            {t('Reset MFA')}
          </ConfirmButton>
          <ConfirmButton
            variant="danger"
            icon={<Trash2 size={14} />}
            disabled={isSelf}
            title={t('Delete user')}
            message={t('Delete {username} permanently? Audit entries keep the recorded name.', { username: user.username })}
            confirmLabel={t('Delete user')}
            onConfirm={() => del.mutateAsync()}
          >
            {t('Delete user')}
          </ConfirmButton>
        </div>
      </div>
    </Modal>
  );
}

export function UsersTab() {
  const { user: me } = useAuth();
  const q = useApiQuery<ListResponse<User>>('/users', { limit: 500 });
  const [creating, setCreating] = useState(false);
  const [edit, setEdit] = useState<User | null>(null);
  const columns: Column<User>[] = [
    {
      id: 'user',
      header: t('User'),
      sortValue: (u) => u.username,
      cell: (u) => (
        <div>
          <div>
            <span className="mono">{u.username}</span> {u.id === me?.id ? <Badge tone="accent">{t('you')}</Badge> : null}
          </div>
          {u.display_name ? <div className="small muted">{u.display_name}</div> : null}
        </div>
      ),
    },
    { id: 'role', header: t('Role'), width: 100, sortValue: (u) => u.role, cell: (u) => <Badge tone={u.role === 'admin' ? 'accent' : 'neutral'}>{roleName(u.role)}</Badge> },
    { id: 'email', header: 'E-mail', hideBelow: 'md', cell: (u) => u.email || <span className="muted">—</span> },
    { id: 'mfa', header: t('MFA'), width: 90, cell: (u) => <BoolBadge value={u.mfa_enabled} yes={t('On')} no={t('Off')} /> },
    { id: 'state', header: t('State'), width: 110, cell: (u) => (u.disabled ? <Badge tone="bad">{t('Disabled')}</Badge> : u.access_lost ? <Badge tone="bad">{t('No access')}</Badge> : u.must_change_password ? <Badge tone="warn">{t('Must change pw')}</Badge> : <Badge tone="good">{t('Active')}</Badge>) },
    { id: 'login', header: t('Last login'), width: 110, hideBelow: 'sm', sortValue: (u) => u.last_login_at ?? '', cell: (u) => <Time value={u.last_login_at} /> },
  ];
  return (
    <Panel
      flush
      title={t('Users')}
      actions={
        <Button size="sm" variant="primary" icon={<UserPlus size={13} />} onClick={() => setCreating(true)}>
          {t('Create user')}
        </Button>
      }
    >
      <QueryState query={q}>
        {(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(u) => u.id} onRowClick={setEdit} empty={<span><Plus size={12} />{' '}{t('No users.')}</span>} />}
      </QueryState>
      {creating ? <CreateUserDialog open onOpenChange={setCreating} /> : null}
      {edit ? <EditUserDialog key={edit.id} user={asItems(q.data).find((u) => u.id === edit.id) ?? edit} isSelf={edit.id === me?.id} onClose={() => setEdit(null)} /> : null}
    </Panel>
  );
}
