import { useState } from 'react';
import { Link } from 'react-router';
import { KeyRound, Plus, ShieldOff, Trash2, UserPlus } from 'lucide-react';
import { api, ApiError, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { ROLES, type ListResponse, type User } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, Time } from '../../components/badges';
import { PASSWORD_RULE } from '../../lib/password';
import { DataTable, type Column } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Checkbox, ConfirmButton, Field, InlineError, Input, KeyValue, Modal, Panel, Select, Switch } from '../../components/ui';
import { humanize } from '../../lib/format';
import { ROLE_DESCRIPTIONS } from '../../lib/roles';

function roleHint(role: string): string | undefined {
  return (ROLE_DESCRIPTIONS as Record<string, string>)[role];
}

const roleOptions = ROLES.map((r) => ({ value: r, label: humanize(r) }));

/** Clear message for the server's "last administrator" protection (409). */
function userError(e: unknown): string {
  if (e instanceof ApiError && e.status === 409) return `${e.message} — the last active administrator cannot be removed, demoted or disabled.`;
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
        toast.success(`User ${f.username} created`);
        onOpenChange(false);
      },
    },
  );
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Create user"
      footer={
        <>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button variant="primary" loading={create.isPending} disabled={!f.username.trim() || !f.password} onClick={() => create.mutate()}>
            Create
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Username" htmlFor="nu-user" required>
          <Input id="nu-user" autoComplete="off" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} />
        </Field>
        <Field label="Role" htmlFor="nu-role" required hint={roleHint(f.role)}>
          <Select id="nu-role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })} options={roleOptions} />
        </Field>
        <Field label="Display name" htmlFor="nu-name">
          <Input id="nu-name" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
        </Field>
        <Field label="E-mail" htmlFor="nu-mail">
          <Input id="nu-mail" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
        </Field>
        <Field label="Initial password" htmlFor="nu-pass" required className="full" hint={PASSWORD_RULE}>
          <Input id="nu-pass" type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} />
        </Field>
        <div className="full">
          <Checkbox checked={f.must_change_password} onChange={(v) => setF({ ...f, must_change_password: v })} label="Require a password change at first sign-in" />
        </div>
      </div>
      {create.error ? <InlineError error={create.error} /> : null}
    </Modal>
  );
}

function EditUserDialog({ user, onClose, isSelf }: { user: User; onClose: () => void; isSelf: boolean }) {
  const toast = useToast();
  const [f, setF] = useState({ role: user.role as string, email: user.email ?? '', display_name: user.display_name ?? '', disabled: user.disabled });
  const [newPw, setNewPw] = useState('');
  const save = useApiMutation(
    () => api.patch(`/users/${user.id}`, { role: f.role, email: f.email || null, display_name: f.display_name, disabled: f.disabled }),
    {
      invalidate: ['/users'],
      onSuccess: () => {
        toast.success('User updated');
        onClose();
      },
    },
  );
  const resetPw = useApiMutation(() => api.post(`/users/${user.id}/reset-password`, { new_password: newPw }), {
    onSuccess: () => {
      toast.success('Password reset; the user’s sessions were revoked');
      setNewPw('');
    },
    onError: (e) => toast.error('Password reset failed', errorMessage(e)),
  });
  const resetMfa = useApiMutation(() => api.post(`/users/${user.id}/reset-mfa`), {
    invalidate: ['/users'],
    onSuccess: () => toast.success('MFA disabled for this user'),
    onError: (e) => toast.error('MFA reset failed', errorMessage(e)),
  });
  const del = useApiMutation(() => api.del(`/users/${user.id}`), {
    invalidate: ['/users'],
    onSuccess: () => {
      toast.success('User deleted');
      onClose();
    },
    onError: (e) => toast.error('Delete failed', userError(e)),
  });

  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      wide
      title={`User · ${user.username}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <Button variant="primary" loading={save.isPending} onClick={() => save.mutate()}>
            Save changes
          </Button>
        </>
      }
    >
      <div className="stack">
        <KeyValue
          cols={2}
          items={[
            ['Created', <Time value={user.created_at} absolute key="c" />],
            ['Last login', <Time value={user.last_login_at} key="l" />],
            ['MFA', <BoolBadge value={user.mfa_enabled} yes="Enabled" no="Not enabled" key="m" />],
            ['Must change password', <BoolBadge value={user.must_change_password} key="p" />],
          ]}
        />
        <div className="form-grid">
          <Field label="Role" htmlFor="eu-role" hint={roleHint(f.role)}>
            <Select id="eu-role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })} options={roleOptions} />
          </Field>
          <Field label="Display name" htmlFor="eu-name">
            <Input id="eu-name" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} />
          </Field>
          <Field label="E-mail" htmlFor="eu-mail">
            <Input id="eu-mail" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
          </Field>
          <div className="field">
            <Switch checked={f.disabled} onChange={(v) => setF({ ...f, disabled: v })} label="Account disabled" hint={isSelf ? 'You cannot sign in again after disabling your own account.' : undefined} />
          </div>
        </div>
        {save.error ? <InlineError error={userError(save.error)} /> : null}

        <hr className="divider" />
        <div className="section-title">Credentials</div>
        {isSelf ? (
          <p className="muted small" style={{ margin: 0 }}>
            You change your own password and two-factor authentication on your <Link to="/profile">profile page</Link>.
          </p>
        ) : (
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <Field label="New password" htmlFor="eu-pw" hint="All of the user’s sessions are revoked.">
              <Input id="eu-pw" type="password" autoComplete="new-password" value={newPw} onChange={(e) => setNewPw(e.target.value)} />
            </Field>
            <Button icon={<KeyRound size={14} />} disabled={!newPw} loading={resetPw.isPending} onClick={() => resetPw.mutate()}>
              Reset password
            </Button>
          </div>
        )}
        <div className="row">
          <ConfirmButton
            icon={<ShieldOff size={14} />}
            disabled={isSelf || !user.mfa_enabled}
            title="Reset MFA"
            message={`Disable two-factor authentication for ${user.username}? They can sign in with the password alone until they enrol again.`}
            confirmLabel="Disable MFA"
            onConfirm={() => resetMfa.mutateAsync()}
          >
            Reset MFA
          </ConfirmButton>
          <ConfirmButton
            variant="danger"
            icon={<Trash2 size={14} />}
            disabled={isSelf}
            title="Delete user"
            message={`Delete ${user.username} permanently? Audit entries keep the recorded name.`}
            confirmLabel="Delete user"
            onConfirm={() => del.mutateAsync()}
          >
            Delete user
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
      header: 'User',
      sortValue: (u) => u.username,
      cell: (u) => (
        <div>
          <div>
            <span className="mono">{u.username}</span> {u.id === me?.id ? <Badge tone="accent">you</Badge> : null}
          </div>
          {u.display_name ? <div className="small muted">{u.display_name}</div> : null}
        </div>
      ),
    },
    { id: 'role', header: 'Role', width: 100, sortValue: (u) => u.role, cell: (u) => <Badge tone={u.role === 'admin' ? 'accent' : 'neutral'}>{u.role}</Badge> },
    { id: 'email', header: 'E-mail', hideBelow: 'md', cell: (u) => u.email || <span className="muted">—</span> },
    { id: 'mfa', header: 'MFA', width: 90, cell: (u) => <BoolBadge value={u.mfa_enabled} yes="On" no="Off" /> },
    { id: 'state', header: 'State', width: 110, cell: (u) => (u.disabled ? <Badge tone="bad">Disabled</Badge> : u.must_change_password ? <Badge tone="warn">Must change pw</Badge> : <Badge tone="good">Active</Badge>) },
    { id: 'login', header: 'Last login', width: 110, hideBelow: 'sm', sortValue: (u) => u.last_login_at ?? '', cell: (u) => <Time value={u.last_login_at} /> },
  ];
  return (
    <Panel
      flush
      title="Users"
      actions={
        <Button size="sm" variant="primary" icon={<UserPlus size={13} />} onClick={() => setCreating(true)}>
          Create user
        </Button>
      }
    >
      <QueryState query={q}>
        {(d) => <DataTable columns={columns} rows={asItems(d)} rowKey={(u) => u.id} onRowClick={setEdit} empty={<span><Plus size={12} /> No users.</span>} />}
      </QueryState>
      {creating ? <CreateUserDialog open onOpenChange={setCreating} /> : null}
      {edit ? <EditUserDialog key={edit.id} user={edit} isSelf={edit.id === me?.id} onClose={() => setEdit(null)} /> : null}
    </Panel>
  );
}
