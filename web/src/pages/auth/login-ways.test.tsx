// Signing in without a password: passkeys and the login provider, on the whole console.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App } from '../../App';
import { setCsrfToken } from '../../api/client';
import { AuthProvider } from '../../auth/AuthContext';
import { browser, returnTo, safePath, ssoErrorText } from '../../auth/sso';
import { ToastProvider } from '../../components/Toasts';
import { RealtimeProvider } from '../../realtime/RealtimeProvider';
import { apiError } from '../../test/harness';
import { browserWithoutPasskeys, browserWithPasskeys } from '../../test/passkeys';
import { safeNext } from './LoginPage';

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
type Answer = unknown | Response | ((body: unknown) => unknown);

const ME = {
  user: { id: 'u1', username: 'admin', email: null, display_name: '', role: 'admin', mfa_enabled: false, disabled: false, must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z' },
  permissions: [],
  csrf_token: 'c',
  mfa_enabled: false,
};

/** Nobody is signed in until one of `signsIn` answers with 200. */
function server(answers: Record<string, Answer>, signsIn: string[] = []) {
  let signedIn = false;
  const calls: { path: string; body: unknown }[] = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const path = input.replace('/api/v1', '').split('?')[0]!;
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if ((init?.method ?? 'GET') !== 'GET') calls.push({ path, body });
    if (path === '/setup/status') return json({ needs_setup: false });
    if (path === '/auth/me') return signedIn ? json(ME) : json(apiError('unauthenticated', 'no session'), 401);
    const a = answers[path];
    const r = typeof a === 'function' ? (a as (b: unknown) => unknown)(body) : a;
    const res = r instanceof Response ? r.clone() : r === undefined ? new Response('', { status: 404 }) : json(r);
    if (signsIn.includes(path) && res.ok) signedIn = true;
    return res;
  });
  return calls;
}

function mount(path: string) {
  const router = createMemoryRouter(
    [{ path: '*', element: <ToastProvider><AuthProvider><RealtimeProvider><App /></RealtimeProvider></AuthProvider></ToastProvider> }],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const methods = (more: object = {}) => ({ password: true, passkey: false, sso: null, pending_second_factors: [], ...more });
const where = (r: ReturnType<typeof mount>) => r.state.location.pathname + r.state.location.search;

describe('signing in without a password', () => {
  beforeEach(() => {
    setCsrfToken(null);
    sessionStorage.clear();
    browserWithoutPasskeys();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('offers only what the server and the browser can do', async () => {
    server({ '/auth/methods': methods({ passkey: true, sso: { name: 'Company login' } }) });
    mount('/login');
    expect(await screen.findByRole('button', { name: 'Sign in with Company login' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sign in with a passkey' })).not.toBeInTheDocument();
  });

  it('a server without these answers still shows the password form alone', async () => {
    browserWithPasskeys();
    server({});
    mount('/login');
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    expect(screen.getAllByRole('button').filter((b) => /Sign in/.test(b.textContent ?? ''))).toHaveLength(1);
  });

  it('signs in with a passkey', async () => {
    const { get } = browserWithPasskeys();
    const calls = server({ '/auth/methods': methods({ passkey: true }), '/auth/passkeys/login/options': { publicKey: { challenge: 'x' } }, '/auth/passkeys/login': { csrf_token: 'c' } }, ['/auth/passkeys/login']);
    const router = mount('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in with a passkey' }));
    await waitFor(() => expect(where(router)).not.toMatch('/login'));
    expect(get).toHaveBeenCalledWith({ publicKey: { challenge: 'x' } });
    expect(calls.find((c) => c.path === '/auth/passkeys/login')?.body).toEqual({ credential: { id: 'known' } });
  });

  it.each([
    [new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError'), /cancelled or took too long/],
    [new DOMException('WebAuthn is not supported on sites with TLS certificate errors.', 'NotAllowedError'), /does not trust the certificate of this server/],
    [new DOMException('bad rp id', 'SecurityError'), /work only at the address ilios\.example\.org, but this page was opened as localhost/],
  ])('says in plain words why the browser refused (%s)', async (refusal, text) => {
    browserWithPasskeys().get.mockRejectedValue(refusal);
    const calls = server({ '/auth/methods': methods({ passkey: true }), '/auth/passkeys/login/options': { publicKey: { rpId: 'ilios.example.org' } } });
    mount('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in with a passkey' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(text);
    expect(calls.some((c) => c.path === '/auth/passkeys/login')).toBe(false);
  });

  it('takes a passkey as the second factor after the password', async () => {
    browserWithPasskeys();
    const calls = server(
      { '/auth/methods': methods(), '/auth/login': { mfa_required: true, methods: ['passkey', 'recovery_code'] }, '/auth/mfa/passkey/options': { publicKey: {} }, '/auth/mfa/verify': { csrf_token: 'c' } },
      ['/auth/mfa/verify'],
    );
    const router = mount('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'admin');
    await userEvent.type(screen.getByLabelText('Password'), 'secret words{Enter}');
    expect(await screen.findByLabelText('Recovery code')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Use a passkey' }));
    await waitFor(() => expect(where(router)).not.toMatch('/login'));
    expect(calls.find((c) => c.path === '/auth/mfa/verify')?.body).toEqual({ passkey: { id: 'known' } });
  });

  it('says that an account signs in through the provider', async () => {
    server({ '/auth/methods': methods({ sso: { name: 'Company login' } }), '/auth/login': json(apiError('sso_required', 'this account logs in through the login provider'), 403) });
    mount('/login');
    await userEvent.type(await screen.findByLabelText('Username'), 'admin');
    await userEvent.type(screen.getByLabelText('Password'), 'secret words{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent('This account signs in through the login provider, not with a password.');
  });

  it('goes to the provider and names the page to come back to', async () => {
    const go = vi.spyOn(browser, 'go').mockImplementation(() => undefined);
    const calls = server({ '/auth/methods': methods({ sso: { name: 'Company login' } }), '/auth/oidc/login/start': { redirect_url: 'https://id.example.org/auth?x=1' } });
    mount('/login?next=%2Fincidents%3Fq%3Da');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in with Company login' }));
    await waitFor(() => expect(go).toHaveBeenCalledWith('https://id.example.org/auth?x=1'));
    expect(calls[0]).toEqual({ path: '/auth/oidc/login/start', body: { return_to: '/login?next=%2Fincidents%3Fq%3Da' } });
  });

  it('never follows an address that is not a web address', async () => {
    const go = vi.spyOn(browser, 'go').mockImplementation(() => undefined);
    server({ '/auth/methods': methods({ sso: { name: 'Company login' } }), '/auth/oidc/login/start': { redirect_url: 'javascript:alert(1)' } });
    mount('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in with Company login' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('no usable address');
    expect(go).not.toHaveBeenCalled();
  });

  it('asks for the second factor after the provider and then opens the page that was asked for', async () => {
    sessionStorage.setItem('ilios.sso_return', '/how-it-works');
    sessionStorage.setItem('ilios.last_user_id', 'u1');
    const calls = server({ '/auth/methods': methods({ pending_second_factors: ['totp', 'recovery_code'] }), '/auth/mfa/verify': { csrf_token: 'c' } }, ['/auth/mfa/verify']);
    const router = mount('/login?sso=second_factor');
    const field = await screen.findByLabelText('Verification code');
    expect(where(router)).toBe('/login');
    await userEvent.type(field, '123456{Enter}');
    await waitFor(() => expect(where(router)).toBe('/how-it-works'));
    expect(calls.find((c) => c.path === '/auth/mfa/verify')?.body).toEqual({ code: '123456' });
    expect(sessionStorage.getItem('ilios.sso_return')).toBeNull();
  });

  it('does not open the page of the previous person for somebody else', async () => {
    sessionStorage.setItem('ilios.sso_return', '/how-it-works');
    sessionStorage.setItem('ilios.last_user_id', 'somebody else');
    server({ '/auth/methods': methods({ pending_second_factors: ['totp'] }), '/auth/mfa/verify': { csrf_token: 'c' } }, ['/auth/mfa/verify']);
    const router = mount('/login?sso=second_factor');
    await userEvent.type(await screen.findByLabelText('Verification code'), '123456{Enter}');
    // the first page of an account without permissions
    await waitFor(() => expect(where(router)).toBe('/profile'));
  });

  it('starts again when the server no longer waits for the second factor', async () => {
    server({ '/auth/methods': methods() });
    mount('/login?sso=second_factor');
    expect(await screen.findByRole('alert')).toHaveTextContent('The sign-in took too long. Start again.');
    await userEvent.click(screen.getByRole('button', { name: 'Back to sign in' }));
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });

  it('explains a failed trip and cleans the address bar', async () => {
    server({ '/auth/methods': methods({ sso: { name: 'Company login' } }) });
    const router = mount('/login?next=%2Fsystems&sso_error=sso_not_allowed');
    expect(await screen.findByRole('alert')).toHaveTextContent('There is no ILIOS account for you.');
    expect(where(router)).toBe('/login?next=%2Fsystems');
  });
});

describe('helpers', () => {
  it('safeNext and returnTo accept pages of this console only', () => {
    for (const bad of ['https://evil.example', '//evil.example', '/\\evil.example', '/\t/evil.example', '/a\\b', 'javascript:alert(1)', '', null]) {
      expect(safePath(bad)).toBeNull();
      expect(safeNext(bad)).toBe('/');
    }
    expect(safeNext('/incidents?q=a b')).toBe('/incidents?q=a b');
    expect(returnTo('/incidents?q=a%20b')).toBe('/incidents?q=a%20b');
    // what the server would refuse is left out: the sign-in works, only the page is lost
    for (const no of ['/incidents?q=ą', '/a b', '/x#y', '/api/v1/users', `/${'x'.repeat(512)}`]) expect(returnTo(no)).toBeUndefined();
  });

  it('every documented error has a sentence of its own', () => {
    const codes = ['sso_denied', 'sso_expired', 'sso_failed', 'sso_unavailable', 'sso_off', 'sso_not_allowed', 'account_disabled', 'sso_already_linked', 'sso_wrong_account', 'sso_not_fresh', 'rate_limited'];
    const said = codes.map(ssoErrorText);
    expect(new Set(said).size).toBe(codes.length);
    expect(said.join(' ')).not.toMatch(/sso_|_/);
    expect(ssoErrorText('something_new')).toContain('something_new');
  });
});
