import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import { UsersTab } from './UsersTab';

const ann = { id: 'u2', username: 'ann', email: null, display_name: 'Ann', role: 'viewer', mfa_enabled: false, disabled: false, must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z' };

async function reset(passkeys: number) {
  const { calls } = mockServer([
    { path: '/users', body: { items: [ann], total: 1, limit: 500, offset: 0 } },
    { method: 'POST', path: '/users/u2/reset-password', body: { ok: true, sessions_revoked: 1, api_tokens_revoked: 0, passkeys } },
    { method: 'POST', path: '/users/u2/reset-mfa', body: { ok: true } },
  ]);
  renderPage(<UsersTab />, { url: '/settings?tab=users' });
  await userEvent.click(await screen.findByText('ann'));
  const dialog = within(await screen.findByRole('dialog'));
  await userEvent.type(dialog.getByLabelText(/^New password/), 'three random words');
  await userEvent.click(dialog.getByRole('button', { name: 'Reset password' }));
  await screen.findByText(/Password reset/);
  return { calls, dialog };
}

describe('Password reset by an administrator', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('warns about passkeys that still open the account, and removes them', async () => {
    const { calls, dialog } = await reset(2);
    expect(dialog.getByRole('alert')).toHaveTextContent('2 passkeys still open this account');
    await userEvent.click(dialog.getByRole('button', { name: 'Remove all second factors' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/users/u2/reset-mfa')).toBe(true));
    await waitFor(() => expect(dialog.queryByRole('alert')).not.toBeInTheDocument());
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
