import { beforeEach, describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import ProfilePage from './ProfilePage';

beforeEach(() => localStorage.clear());

describe('Profile', () => {
  it('is a reading page and can bring the explanations back', async () => {
    mockServer(
      [
        { path: '/auth/sessions', body: { items: [], total: 0, limit: 50, offset: 0 } },
        { path: '/auth/tokens', body: { items: [], total: 0, limit: 50, offset: 0 } },
      ],
      { role: 'viewer' },
    );
    localStorage.setItem('ilios.guide.page-incidents', 'dismissed');
    const { container } = renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByRole('heading', { name: 'Profile & security' })).toBeInTheDocument();
    expect(container.querySelector('.page-reading')).not.toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Show the explanations again' }));
    expect(localStorage.getItem('ilios.guide.page-incidents')).toBeNull();
    expect(await screen.findByText('Explanations will be shown again')).toBeInTheDocument();
  });
});

describe('MFA setup', () => {
  it('shows a QR code drawn in the browser, and keeps the secret as text', async () => {
    const empty = { items: [], total: 0, limit: 50, offset: 0 };
    mockServer(
      [
        { path: '/auth/sessions', body: empty },
        { path: '/auth/tokens', body: empty },
        { method: 'POST', path: '/auth/mfa/setup', body: { secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/ILIOS:tester?secret=JBSWY3DPEHPK3PXP&issuer=ILIOS&algorithm=SHA1&digits=6&period=30' } },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Set up two-factor authentication' }));
    const qr = await screen.findByRole('img', { name: 'QR code for your authenticator app' });
    expect(qr.querySelector('path')?.getAttribute('d')?.length).toBeGreaterThan(1000);
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
  });
});

describe('API tokens', () => {
  const page = (items: object[]) => ({ items, total: items.length, limit: 50, offset: 0 });
  const token = (id: string, more: object = {}) => ({ id, name: id, token_prefix: 'ilt_x', scopes: [], created_at: '2026-01-01T00:00:00Z', expires_at: null, last_used_at: null, revoked_at: null, ...more });
  const sent = (fetchMock: ReturnType<typeof mockServer>['fetchMock'], path: string) =>
    fetchMock.mock.calls.filter(([u, i]) => String(u).endsWith(path) && i?.method === 'POST').map(([, i]) => JSON.parse(String(i?.body)) as unknown);

  it('says that a password change revokes the tokens when their list could not be loaded', async () => {
    let up = false;
    mockServer(
      [
        { path: '/auth/sessions', body: page([]) },
        { path: '/auth/tokens', status: () => (up ? 200 : 500), body: () => (up ? page([token('backup')]) : { error: { code: 'internal', message: 'x' } }) },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProfilePage />, { url: '/profile' });
    const warning = (await screen.findByText(/changing the password now revokes all of them/)).closest('div')!;
    up = true;
    await userEvent.click(within(warning).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('checkbox', { name: 'backup' })).toBeInTheDocument();
    expect(screen.queryByText(/changing the password now revokes all of them/)).not.toBeInTheDocument();
  });

  it('a password change keeps only the tokens that were ticked', async () => {
    const { fetchMock } = mockServer(
      [
        { path: '/auth/sessions', body: page([]) },
        { path: '/auth/tokens', body: page([token('backup'), token('old-script'), token('gone', { revoked_at: '2026-01-02T00:00:00Z' })]) },
        { method: 'POST', path: '/auth/password', body: { ok: true } },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('checkbox', { name: 'backup' }));
    expect(screen.queryByRole('checkbox', { name: 'gone' })).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Current password/), 'old password');
    await userEvent.type(screen.getByLabelText(/^New password/), 'new password 1');
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'new password 1');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByText('Password changed')).toBeInTheDocument();
    expect(sent(fetchMock, '/auth/password')).toEqual([{ current_password: 'old password', new_password: 'new password 1', keep_api_tokens: ['backup'] }]);
  });

  it('a token without an end has to be asked for', async () => {
    const { fetchMock } = mockServer(
      [
        { path: '/auth/sessions', body: page([]) },
        { path: '/auth/tokens', body: page([]) },
        { method: 'POST', path: '/auth/tokens', body: { token: 'ilt_secret' } },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProfilePage />, { url: '/profile' });
    for (const never of [false, true]) {
      await userEvent.click(await screen.findByRole('button', { name: 'New token' }));
      await userEvent.type(await screen.findByLabelText(/^Name/), 'ci');
      if (never) await userEvent.click(screen.getByRole('checkbox', { name: /^Never expires/ }));
      await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
      await userEvent.click(await screen.findByRole('button', { name: 'Done' }));
    }
    expect(sent(fetchMock, '/auth/tokens')).toEqual([{ name: 'ci' }, { name: 'ci', never_expires: true }]);
  });
});

import { profileLead } from './ProfilePage';

describe('profileLead', () => {
  it.each([
    [{ username: 'ann', display_name: 'Ann', role: 'admin', mfa_enabled: true }, 'You are signed in as Ann (ann), role admin. Two-step sign-in is on for your account.'],
    [{ username: 'ann', display_name: '', role: 'admin', mfa_enabled: false }, 'You are signed in as ann, role admin. Two-step sign-in is off for your account: turn it on below, because administrators can approve actions.'],
    [{ username: 'bob', display_name: null, role: 'viewer', mfa_enabled: false }, 'You are signed in as bob, role viewer. Two-step sign-in is off for your account; you can turn it on below.'],
  ])('%j', (u, text) => expect(profileLead(u)).toBe(text));
  it('without a user', () => expect(profileLead(null)).toBe('You are not signed in.'));
});
