// The profile page as far as signing in goes: passkeys, recovery codes, the login provider, accounts without a password.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { MeResponse } from '../../api/types';
import { browser } from '../../auth/sso';
import { apiError, meWith, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { browserWithoutPasskeys, browserWithPasskeys } from '../../test/passkeys';
import { App } from '../../App';
import { ReauthDialog } from '../../components/ReauthDialog';
import { RealtimeProvider } from '../../realtime/RealtimeProvider';
import { deviceName } from './PasskeysPanel';
import ProfilePage from './ProfilePage';

const empty = { items: [], total: 0, limit: 50, offset: 0 };
const passkey = (id: string, more: object = {}) => ({ id, name: `Key ${id}`, created_at: '2026-01-01T00:00:00Z', last_used_at: null, address: 'ilios.example.org', usable: true, ...more });
const list = (items: object[], unavailable: string | null = null) => ({ items, total: items.length, limit: items.length, offset: 0, unavailable });

function server(me: Partial<MeResponse>, routes: MockRoute[], sso: { name: string } | null = null) {
  return mockServer([
    ...routes,
    { path: '/auth/me', body: meWith(me) },
    { path: '/auth/sessions', body: empty },
    { path: '/auth/tokens', body: empty },
    { path: '/auth/passkeys', body: list([]) },
    { path: '/auth/methods', body: { password: true, passkey: false, sso, pending_second_factors: [] } },
  ]);
}

beforeEach(() => {
  localStorage.clear();
  browserWithoutPasskeys();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Passkeys', () => {
  it('adds the first one and keeps the recovery codes on screen until they are saved', async () => {
    const { create } = browserWithPasskeys();
    const { calls } = server({ second_factors: [] }, [
      { method: 'POST', path: '/auth/passkeys/register/options', body: { publicKey: { challenge: 'x' } } },
      { method: 'POST', path: '/auth/passkeys', status: 201, body: { passkey: passkey('1'), recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] } },
    ]);
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }));
    const dialog = await screen.findByRole('dialog');
    const name = within(dialog).getByLabelText(/^Name/);
    await userEvent.clear(name);
    await userEvent.type(name, 'Laptop');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText('aaaa-bbbb')).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    expect(screen.getByText('cccc-dddd')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'I have saved them' }));
    await waitFor(() => expect(screen.queryByText('aaaa-bbbb')).not.toBeInTheDocument());
    expect(create).toHaveBeenCalledWith({ publicKey: { challenge: 'x' } });
    expect(calls.find((c) => c.method === 'POST' && c.path === '/auth/passkeys')?.body).toEqual({ name: 'Laptop', credential: { id: 'new' } });
  });

  it('says that this device has one already', async () => {
    browserWithPasskeys().create.mockRejectedValue(new DOMException('excluded', 'InvalidStateError'));
    const { calls } = server({}, [{ method: 'POST', path: '/auth/passkeys/register/options', body: { publicKey: {} } }]);
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }));
    await userEvent.type(await screen.findByLabelText(/^Name/), 'Laptop');
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('This device already has a passkey for your account.');
    expect(calls.some((c) => c.method === 'POST' && c.path === '/auth/passkeys')).toBe(false);
  });

  it('explains why none can be added, by the server or by the browser', async () => {
    browserWithPasskeys();
    server({}, [{ path: '/auth/passkeys', body: list([], 'the public address of the web interface is not set; an administrator enters it') }]);
    const first = renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByText(/the public address of the web interface is not set/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeDisabled();
    first.unmount();
    browserWithoutPasskeys();
    server({}, []);
    renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByText(/This browser cannot use passkeys/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add a passkey' })).toBeDisabled();
  });

  it('renames, and warns before the last second step goes', async () => {
    const { calls } = server({ second_factors: ['passkey', 'recovery_code'] }, [
      { path: '/auth/passkeys', body: list([passkey('1', { usable: false })]) },
      { method: 'PATCH', path: '/auth/passkeys/1', body: passkey('1') },
      { method: 'DELETE', path: '/auth/passkeys/1', body: { ok: true, mfa_enabled: false } },
    ]);
    renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByText(/made for the address ilios\.example\.org/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Rename Key 1' }));
    const field = within(await screen.findByRole('dialog')).getByLabelText(/^Name/);
    await userEvent.clear(field);
    await userEvent.type(field, 'Phone{Enter}');
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ name: 'Phone' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await userEvent.click(screen.getByRole('button', { name: 'Remove' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('It is your only second step.');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
    expect(await screen.findByText('Two-step sign-in is now off for your account.')).toBeInTheDocument();
  });

  it('are shown after a password change, to be checked', async () => {
    server({ has_password: true }, [
      { path: '/auth/passkeys', body: list([passkey('1')]) },
      { method: 'POST', path: '/auth/password', body: { ok: true, passkeys: 1 } },
    ]);
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.type(await screen.findByLabelText(/^Current password/), 'old password');
    await userEvent.type(screen.getByLabelText(/^New password/), 'three random words');
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'three random words');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    const dialog = await screen.findByRole('dialog', { name: 'Check your passkeys' });
    expect(await within(dialog).findByText('Key 1')).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'I know all of them' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});

describe('an authenticator app next to a passkey', () => {
  it('asks to confirm first, and does not show an empty list of recovery codes', async () => {
    let confirmed = false;
    const refused = apiError('reauth_required', 'confirm that it is you');
    const { calls } = server({ mfa_enabled: true, second_factors: ['passkey', 'recovery_code'] }, [
      { method: 'POST', path: '/auth/confirm', body: () => ((confirmed = true), { ok: true }) },
      { method: 'POST', path: '/auth/mfa/setup', status: () => (confirmed ? 200 : 403), body: () => (confirmed ? { secret: 'JBSWY3DPEHPK3PXP', otpauth_url: 'otpauth://totp/ILIOS:x?secret=JBSWY3DPEHPK3PXP' } : refused) },
      { method: 'POST', path: '/auth/mfa/enable', body: { recovery_codes: [] } },
    ]);
    renderPage(<><ProfilePage /><ReauthDialog /></>, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Add an authenticator app' }));
    const dialog = within(await screen.findByRole('dialog'));
    await userEvent.type(dialog.getByLabelText(/^Password/), 'pw');
    const code = dialog.queryByLabelText(/code/i);
    if (code) await userEvent.type(code, 'aaaa-bbbb');
    await userEvent.click(dialog.getByRole('button', { name: 'Confirm' }));
    await userEvent.type(await screen.findByLabelText(/^Code from your app/), '123456');
    await userEvent.click(screen.getByRole('button', { name: 'Enable MFA' }));
    expect(await screen.findByText(/Your recovery codes stay valid/)).toBeInTheDocument();
    expect(screen.queryByText(/Save these recovery codes now/)).not.toBeInTheDocument();
    expect(calls.filter((c) => c.path === '/auth/mfa/setup')).toHaveLength(2);
  });
});

describe('a password change with a link to the login provider', () => {
  it('names the account and since when, and removes the link', async () => {
    const { calls } = server({ sso: { linked: true, account: 'eve@example.org' } }, [
      { method: 'POST', path: '/auth/password', body: { ok: true, passkeys: 0, sso: { account: 'eve@example.org', linked_at: '2026-06-01T10:00:00Z', removed: false } } },
      { method: 'DELETE', path: '/auth/oidc/link', body: { ok: true } },
    ], { name: 'Company login' });
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.type(await screen.findByLabelText(/^Current password/), 'old password');
    await userEvent.type(screen.getByLabelText(/^New password/), 'three random words');
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'three random words');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    const dialog = await screen.findByRole('dialog', { name: 'Check the other ways into your account' });
    expect(dialog).toHaveTextContent(/linked with the account eve@example\.org at the login provider since .*2026/);
    expect(dialog).not.toHaveTextContent('These passkeys');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove the link' }));
    const sure = (await screen.findAllByRole('button', { name: 'Remove the link' })).at(-1)!;
    await userEvent.click(sure);
    expect(await screen.findByText('The login provider no longer opens your account.')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'DELETE' && c.path === '/auth/oidc/link')).toBe(true);
  });
});

describe('an account without a password', () => {
  it('sets one without being asked for the current one, and cannot drop the provider before', async () => {
    const { calls } = server({ has_password: false, second_factors: ['totp', 'recovery_code'], sso: { linked: true, account: 'ann@example.org' } }, [
      { method: 'POST', path: '/auth/password', body: { ok: true, passkeys: 0 } },
      { method: 'POST', path: '/auth/mfa/disable', body: { ok: true, mfa_enabled: false } },
    ], { name: 'Company login' });
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.type(await screen.findByLabelText(/^New password/), 'three random words');
    expect(screen.queryByLabelText(/^Current password/)).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'three random words');
    await userEvent.click(screen.getByRole('button', { name: 'Set a password' }));
    expect(await screen.findByText('Password set')).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/auth/password')?.body).toEqual({ new_password: 'three random words', keep_api_tokens: [] });
    expect(screen.getByRole('button', { name: 'Remove the link' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Authenticator code/), '123456');
    await userEvent.click(screen.getByRole('button', { name: 'Disable MFA' }));
    await waitFor(() => expect(calls.find((c) => c.path === '/auth/mfa/disable')?.body).toEqual({ code: '123456' }));
  });
});

describe('the login provider', () => {
  it('is linked by going there, and unlinked after a question', async () => {
    const go = vi.spyOn(browser, 'go').mockImplementation(() => undefined);
    const { calls } = server({ sso: { linked: false, account: null } }, [{ method: 'POST', path: '/auth/oidc/link/start', body: { redirect_url: 'https://id.example.org/a' } }], { name: 'Company login' });
    const first = renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.click(await screen.findByRole('button', { name: 'Link with Company login' }));
    await waitFor(() => expect(go).toHaveBeenCalledWith('https://id.example.org/a'));
    expect(calls.find((c) => c.path === '/auth/oidc/link/start')?.body).toEqual({ return_to: '/profile' });
    first.unmount();

    const second = server({ has_password: true, sso: { linked: true, account: 'ann@example.org' } }, [{ method: 'DELETE', path: '/auth/oidc/link', status: 204 }], { name: 'Company login' });
    renderPage(<ProfilePage />, { url: '/profile' });
    expect(await screen.findByText('You can sign in with the account ann@example.org.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Remove the link' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove the link' }));
    expect(await screen.findByText('The link is removed')).toBeInTheDocument();
    expect(second.calls.some((c) => c.method === 'DELETE')).toBe(true);
  });

  it('is not mentioned when there is none', async () => {
    server({ sso: { linked: false, account: null } }, []);
    renderPage(<ProfilePage />, { url: '/profile' });
    await screen.findByRole('heading', { name: 'Passkeys' });
    expect(screen.queryByText('Login provider')).not.toBeInTheDocument();
  });
});

describe('an administrator who must set up a second step', () => {
  it('sees only that, and gets in after the recovery codes are saved', async () => {
    browserWithPasskeys();
    let needed = true;
    mockServer([
      { path: '/auth/me', body: () => meWith({ mfa_enrollment_required: needed, second_factors: needed ? [] : ['passkey', 'recovery_code'] }) },
      { path: '/auth/passkeys', body: list([]) },
      { method: 'POST', path: '/auth/passkeys/register/options', body: { publicKey: {} } },
      { method: 'POST', path: '/auth/passkeys', status: 201, body: () => ((needed = false), { passkey: passkey('1'), recovery_codes: ['aaaa-bbbb'] }) },
      { path: '/setup/status', body: { needs_setup: false } },
      { path: /./, status: 403, body: apiError('mfa_enrollment_required', 'administrators must enable MFA first') },
    ]);
    renderPage(<RealtimeProvider><App /></RealtimeProvider>, { url: '/how-it-works' });
    expect(await screen.findByRole('heading', { name: 'Protect your account first' })).toBeInTheDocument();
    expect(screen.queryByRole('complementary')).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }));
    await userEvent.type(await screen.findByLabelText(/^Name/), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByText('aaaa-bbbb')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'I have saved them' }));
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Protect your account first' })).not.toBeInTheDocument());
  });
});

it('deviceName reads the kind of device', () => {
  expect(deviceName('Mozilla/5.0 (Windows NT 10.0; Win64; x64)')).toBe('Windows');
  expect(deviceName('Mozilla/5.0 (Linux; Android 15)')).toBe('Android');
  expect(deviceName('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)')).toBe('iPhone');
  expect(deviceName('something')).toBe('');
});

describe('A mistyped code or password', () => {
  it('leaves the picture for the app on screen while an administrator has to set up a second step', async () => {
    server({ second_factors: [], mfa_enrollment_required: true }, [
      { method: 'POST', path: '/auth/mfa/setup', body: { secret: 'JBSWY3DP', otpauth_url: 'otpauth://totp/x?secret=JBSWY3DP' } },
      { method: 'POST', path: '/auth/mfa/enable', status: 401, body: apiError('invalid_code', 'invalid verification code') },
    ]);
    renderPage(<App />, { url: '/' });
    await userEvent.click(await screen.findByRole('button', { name: 'Set up two-factor authentication' }));
    await userEvent.type(await screen.findByLabelText(/^Code from your app/), '000000');
    await userEvent.click(screen.getByRole('button', { name: 'Enable MFA' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('invalid verification code');
    expect(screen.getByText('JBSWY3DP')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument();
  });

  it('leaves the form for a new password as it was', async () => {
    server({}, [{ method: 'POST', path: '/auth/password', status: 401, body: apiError('invalid_credentials', 'the current password is wrong') }]);
    renderPage(<ProfilePage />, { url: '/profile' });
    await userEvent.type(await screen.findByLabelText(/^Current password/), 'wrong');
    await userEvent.type(screen.getByLabelText(/^New password/), 'a-long-new-password');
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'a-long-new-password');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('the current password is wrong');
    expect(screen.getByLabelText(/^New password/)).toHaveValue('a-long-new-password');
  });
});
