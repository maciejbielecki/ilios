// Confirming without (only) a password: a passkey, or a new sign-in at the login provider.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { api, errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { browser } from '../auth/sso';
import { apiError, meWith, mockServer, renderPage, type MockRoute } from '../test/harness';
import { browserWithoutPasskeys, browserWithPasskeys } from '../test/passkeys';
import { ReauthDialog } from './ReauthDialog';

function Sensitive() {
  const { me } = useAuth();
  const [result, setResult] = useState('');
  return (
    <>
      <button onClick={() => void api.post('/users', {}).then(() => setResult('done'), (e) => setResult(`refused: ${errorMessage(e)}`))}>Change users</button>
      <p>{result}</p>
      <p>{me?.user.username}</p>
      <ReauthDialog />
    </>
  );
}

/** A server that wants a confirmation first and accepts every one. */
function server(me: Parameters<typeof meWith>[0], more: MockRoute[] = []) {
  let confirmed = false;
  return mockServer([
    { path: '/auth/me', body: meWith(me) },
    { path: '/auth/methods', body: { password: true, passkey: true, sso: { name: 'Company login' }, pending_second_factors: [] } },
    { method: 'POST', path: '/users', status: () => (confirmed ? 200 : 403), body: () => (confirmed ? {} : apiError('reauth_required', 'confirm that it is you first', { code_required: true })) },
    { method: 'POST', path: '/auth/confirm/passkey/options', body: { publicKey: {} } },
    { method: 'POST', path: '/auth/confirm', body: () => ((confirmed = true), { ok: true }) },
    ...more,
  ]);
}

const start = async (url = '/users-page') => {
  const page = renderPage(<Sensitive />, { url });
  await userEvent.click(await screen.findByRole('button', { name: 'Change users' }));
  return page;
};

describe('Confirm that it is you', () => {
  beforeEach(browserWithoutPasskeys);
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('a passkey alone is enough', async () => {
    browserWithPasskeys();
    const { calls } = server({ second_factors: ['passkey', 'recovery_code'], has_password: true });
    await start();
    await userEvent.click(await screen.findByRole('button', { name: 'Use a passkey' }));
    expect(await screen.findByText('done')).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/auth/confirm')?.body).toEqual({ passkey: { id: 'known' } });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('a passkey without a PIN check needs the password too, and a new question', async () => {
    const { get } = browserWithPasskeys();
    const me = meWith({ second_factors: ['passkey', 'recovery_code'], has_password: true });
    let confirmed = false;
    let options = 0;
    const sent: unknown[] = [];
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
      const path = input.replace('/api/v1', '');
      if (path === '/setup/status') return json(200, { needs_setup: false });
      if (path === '/auth/me') return json(200, me);
      if (path === '/users') return confirmed ? json(200, {}) : json(403, apiError('reauth_required', 'confirm', { code_required: true }));
      if (path === '/auth/confirm/passkey/options') return json(200, { publicKey: { challenge: `c${++options}` } });
      const body = JSON.parse(String(init?.body)) as { password?: string };
      sent.push(body);
      confirmed = body.password === 'secret words';
      return confirmed ? json(200, { ok: true }) : json(422, apiError('validation_failed', 'the password is required', { fields: { password: 'the password is required' } }));
    });
    await start();
    await userEvent.click(await screen.findByRole('button', { name: 'Use a passkey' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Type your password as well, then use the passkey once more.');
    expect(screen.getByRole('button', { name: 'Use a passkey' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Password/), 'secret words');
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByText('done')).toBeInTheDocument();
    expect(sent).toEqual([{ passkey: { id: 'known' } }, { password: 'secret words', passkey: { id: 'known' } }]);
    expect(get.mock.calls.map(([o]) => o)).toEqual([{ publicKey: { challenge: 'c1' } }, { publicKey: { challenge: 'c2' } }]);
  });

  it('an account without a password goes to the provider, which comes back to the same page', async () => {
    const go = vi.spyOn(browser, 'go').mockImplementation(() => undefined);
    const { calls } = server({ second_factors: [], has_password: false, sso: { linked: true, account: 'a@example.org' } }, [
      { method: 'POST', path: '/auth/oidc/confirm/start', body: { redirect_url: 'https://id.example.org/auth' } },
    ]);
    await start('/settings?tab=users');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in with Company login' }));
    await waitFor(() => expect(go).toHaveBeenCalledWith('https://id.example.org/auth'));
    expect(screen.queryByLabelText(/^Password/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument();
    expect(calls.find((c) => c.path === '/auth/oidc/confirm/start')?.body).toEqual({ return_to: '/settings?tab=users' });
  });

  it('after the provider only the second step is asked for', async () => {
    const { calls } = server({ second_factors: ['totp', 'recovery_code'], has_password: true, sso: { linked: true, account: 'a' } });
    const { router } = renderPage(<Sensitive />, { url: '/settings?tab=users&sso=second_factor' });
    await userEvent.type(await screen.findByLabelText(/^Code from your authenticator app/), '123456');
    expect(router.state.location.search).toBe('?tab=users');
    expect(screen.queryByLabelText(/^Password/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByText('Now repeat what you wanted to do.')).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/auth/confirm')?.body).toEqual({ code: '123456' });
  });

  it.each([
    ['?sso=confirmed', 'Now repeat what you wanted to do.'],
    ['?sso=linked', 'Your account is linked with the login provider'],
    ['?sso_error=sso_wrong_account', 'You signed in at the login provider as somebody else than the person linked with this account.'],
  ])('says what came of the trip and cleans the address bar (%s)', async (search, text) => {
    server({});
    const { router } = renderPage(<Sensitive />, { url: `/profile${search}` });
    expect(await screen.findByText(text)).toBeInTheDocument();
    await waitFor(() => expect(router.state.location.search).toBe(''));
  });
});
