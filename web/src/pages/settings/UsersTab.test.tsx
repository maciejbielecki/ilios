import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import { UsersTab } from './UsersTab';

const ann = { id: 'u2', username: 'ann', email: null, display_name: 'Ann', role: 'viewer', mfa_enabled: false, disabled: false, must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z' };

async function reset(passkeys: number, sso: { password?: object; mfa?: object } = {}) {
  const { calls } = mockServer([
    { path: '/users', body: { items: [ann], total: 1, limit: 500, offset: 0 } },
    { method: 'POST', path: '/users/u2/reset-password', body: { ok: true, sessions_revoked: 1, api_tokens_revoked: 0, passkeys, sso: sso.password } },
    { method: 'POST', path: '/users/u2/reset-mfa', body: { ok: true, sso: sso.mfa } },
  ]);
  renderPage(<UsersTab />, { url: '/settings?tab=users' });
  await userEvent.click(await screen.findByText('ann'));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.type(dialog.getByLabelText(/^New password/), 'three random words');
  await userEvent.click(dialog.getByRole('button', { name: 'Reset password' }));
  await screen.findByText(/Password reset/);
  return { calls, dialog };
}

describe('An account whose access the login provider withdrew', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is marked and can be let in again', async () => {
    const { calls } = mockServer([
      { path: '/users', body: { items: [{ ...ann, access_lost: true }], total: 1, limit: 500, offset: 0 } },
      { method: 'PATCH', path: '/users/u2', body: ann },
    ]);
    renderPage(<UsersTab />, { url: '/settings?tab=users' });
    expect(await screen.findByText('No access')).toBeInTheDocument();
    await userEvent.click(screen.getByText('ann'));
    await userEvent.click(await screen.findByRole('button', { name: 'Restore access' }));
    const asked = await screen.findByText(/Let ann log in again/);
    await userEvent.click(within(asked.closest('[role="alertdialog"],[role="dialog"]') as HTMLElement).getByRole('button', { name: 'Restore access' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ restore_access: true }));
  });
});

describe('Password reset by an administrator', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('warns about passkeys that still open the account, and removes them', async () => {
    const { calls, dialog } = await reset(2);
    expect(dialog.getByRole('alert')).toHaveTextContent('2 passkeys still open this account');
    await userEvent.click(dialog.getByRole('button', { name: 'Remove all second factors' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/users/u2/reset-mfa')).toBe(true));
    await waitFor(() => expect(dialog.queryByRole('alert')).not.toBeInTheDocument());
  });

  const link = (removed: boolean) => ({ account: 'ann@example.org', linked_at: '2026-06-01T00:00:00Z', removed });

  it('says that the link with the login provider is gone', async () => {
    const { dialog } = await reset(0, { password: link(true) });
    expect(dialog.getByText(/The link with the account ann@example\.org at the login provider was removed\. ann can make it again/)).toBeInTheDocument();
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('warns when the provider made the account, and keeps that after the second factors are removed', async () => {
    const { calls, dialog } = await reset(1, { password: link(false), mfa: link(false) });
    expect(dialog.getByText(/because the provider made it\. If somebody else/)).toBeInTheDocument();
    await userEvent.click(dialog.getByRole('button', { name: 'Remove all second factors' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/users/u2/reset-mfa')).toBe(true));
    await waitFor(() => expect(dialog.queryByText(/passkey still opens/)).not.toBeInTheDocument());
    expect(dialog.getByText(/because the provider made it\. If somebody else/)).toBeInTheDocument();
  });

  it('says after removing the second factors alone that the provider still opens the account', async () => {
    mockServer([
      { path: '/users', body: { items: [{ ...ann, mfa_enabled: true }], total: 1, limit: 500, offset: 0 } },
      { method: 'POST', path: '/users/u2/reset-mfa', body: { ok: true, sso: link(false) } },
    ]);
    renderPage(<UsersTab />, { url: '/settings?tab=users' });
    await userEvent.click(await screen.findByText('ann'));
    await userEvent.click(screen.getByRole('button', { name: 'Reset MFA' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Remove all second factors' }));
    expect(await screen.findByText(/Resetting the password removes the link, unless/)).toBeInTheDocument();
  });

  it('says nothing when there are none', async () => {
    const { dialog } = await reset(0);
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('Changing a user', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('removes the e-mail address and sends nothing that was not changed', async () => {
    const { calls } = mockServer([
      { path: '/users', body: { items: [{ ...ann, email: 'ann@example.org' }], total: 1, limit: 500, offset: 0 } },
      { method: 'PATCH', path: '/users/u2', body: ann },
    ]);
    renderPage(<UsersTab />, { url: '/settings?tab=users' });
    await userEvent.click(await screen.findByText('ann'));
    const dialog = within(await screen.findByRole('dialog'));
    expect(dialog.getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await userEvent.clear(dialog.getByLabelText(/^E-mail/));
    await userEvent.click(dialog.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ email: '' }));
  });

  it('shows what the reset of the password changed', async () => {
    const { calls } = await reset(0);
    expect(calls.filter((c) => c.method === 'GET' && c.path === '/users')).toHaveLength(2);
  });
});
