import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App } from '../../App';
import { setCsrfToken } from '../../api/client';
import { AuthProvider } from '../../auth/AuthContext';
import { ToastProvider } from '../../components/Toasts';
import { RealtimeProvider } from '../../realtime/RealtimeProvider';
import { passwordProblem } from '../../lib/password';
import { mockServer, renderPage } from '../../test/harness';
import ChangePasswordPage from './ChangePasswordPage';
import { groupFingerprint, sameFingerprint } from './TrustPage';

const FP = 'ab'.repeat(32);
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** A server without users until `/setup` is called; `signedIn` starts false. */
function server({ fresh }: { fresh: boolean }) {
  let needsSetup = fresh;
  let signedIn = false;
  const calls: { method: string; path: string; body: unknown }[] = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const path = input.replace('/api/v1', '').split('?')[0]!;
    const method = init?.method ?? 'GET';
    if (method !== 'GET') calls.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (path === '/setup/status') return json({ needs_setup: needsSetup });
    if (path === '/setup') return (needsSetup = false), json({}, 201);
    if (path === '/auth/login') return (signedIn = true), json({ mfa_required: false, csrf_token: 'c' });
    if (path === '/auth/me')
      return signedIn
        ? json({
            user: { id: 'u1', username: 'admin', email: null, display_name: '', role: 'admin', mfa_enabled: false, disabled: false, must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z' },
            permissions: ['settings:read', 'settings:write'],
            csrf_token: 'c',
            mfa_enabled: false,
          })
        : json({ error: { code: 'unauthorized', message: 'no session' } }, 401);
    if (path === '/pki/ca') return json({ ca_pem: '-----BEGIN CERTIFICATE-----', fingerprint_sha256: FP, grpc_url: 'https://x:8444' });
    if (method === 'PUT') return json({});
    return new Response('', { status: 404 });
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

describe('pages before signing in', () => {
  beforeEach(() => setCsrfToken(null));
  afterEach(() => vi.unstubAllGlobals());

  it('setup states the password rule, then asks whether somebody else can approve', async () => {
    const calls = server({ fresh: true });
    const router = mount('/setup');
    await userEvent.type(await screen.findByLabelText(/^Password/), 'short');
    expect(screen.getByText(/At least 10 characters/)).toBeInTheDocument();
    await userEvent.tab();
    expect(await screen.findByText('The password needs at least 10 characters.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create administrator' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Password/), ' words here');
    await userEvent.type(screen.getByLabelText(/^Confirm password/), 'short words here');
    await userEvent.click(screen.getByRole('button', { name: 'Create administrator' }));
    expect(await screen.findByRole('heading', { name: 'Are you the only administrator?' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Yes/ }));
    await waitFor(() => expect(router.state.location.pathname).not.toBe('/setup'));
    expect(calls.find((c) => c.method === 'PUT')).toEqual({ method: 'PUT', path: '/settings/remediation.require_distinct_approver', body: { value: false } });
  });

  it('keeps the four-eyes rule when there will be more administrators', async () => {
    const calls = server({ fresh: true });
    const router = mount('/setup');
    await userEvent.type(await screen.findByLabelText(/^Password/), 'short words here');
    await userEvent.type(screen.getByLabelText(/^Confirm password/), 'short words here');
    await userEvent.click(screen.getByRole('button', { name: 'Create administrator' }));
    await userEvent.click(await screen.findByRole('button', { name: /^No/ }));
    await waitFor(() => expect(router.state.location.pathname).not.toBe('/setup'));
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('sign-in help gives the exact commands, and never puts an odd user name into them', async () => {
    server({ fresh: false });
    mount('/login');
    const user = await screen.findByLabelText('Username');
    expect(screen.getByText(/sudo ilios-server .* reset-password --username NAME$/)).toBeInTheDocument();
    await userEvent.type(user, 'alice');
    expect(screen.getByText(/sudo ilios-server .* reset-password --username alice$/)).toBeInTheDocument();
    await userEvent.type(user, '; reboot');
    expect(screen.getByText(/sudo ilios-server .* reset-password --username NAME$/)).toBeInTheDocument();
  });

  it('Trust this server opens without a session and compares the fingerprint', async () => {
    server({ fresh: false });
    const router = mount('/trust');
    expect(await screen.findByRole('button', { name: 'Download ilios-ca.crt' })).toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/trust');
    expect(screen.getByTestId('fingerprint')).toHaveTextContent(groupFingerprint(FP));
    const field = screen.getByLabelText('Fingerprint from the server');
    await userEvent.type(field, `agent gRPC listening on 0.0.0.0:8444 (TLS, agent CA ${FP})`);
    expect(screen.getByText(/The fingerprints are the same/)).toBeInTheDocument();
    await userEvent.clear(field);
    await userEvent.type(field, 'cd'.repeat(32));
    expect(screen.getByText(/The fingerprints are different/)).toBeInTheDocument();
  });
});

describe('forced password change', () => {
  it('says that API tokens are revoked', async () => {
    mockServer([], { role: 'viewer' });
    renderPage(<ChangePasswordPage forced />, { url: '/' });
    expect(await screen.findByText(/If you have API tokens, this revokes all of them/)).toBeInTheDocument();
  });

  it('names the link to the login provider before it lets the person go on', async () => {
    mockServer([{ method: 'POST', path: '/auth/password', body: { ok: true, passkeys: 0, sso: { account: 'eve@example.org', linked_at: '2026-06-01T10:00:00Z', removed: false } } }], { role: 'viewer' });
    renderPage(<ChangePasswordPage forced />, { url: '/' });
    await userEvent.type(await screen.findByLabelText(/^Current password/), 'old password');
    await userEvent.type(screen.getByLabelText(/^New password/), 'three random words');
    await userEvent.type(screen.getByLabelText(/^Confirm new password/), 'three random words');
    await userEvent.click(screen.getByRole('button', { name: 'Set new password' }));
    expect(await screen.findByText('eve@example.org')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Check the other ways into your account' })).toBeInTheDocument();
  });
});

describe('helpers', () => {
  it('sameFingerprint accepts the usual spellings and nothing shorter', () => {
    expect(sameFingerprint(groupFingerprint(FP), FP)).toBe(true);
    expect(sameFingerprint(FP.toUpperCase().replace(/(..)/g, '$1 '), FP)).toBe(true);
    expect(sameFingerprint(FP.slice(0, 20), FP)).toBe(false);
    expect(sameFingerprint('', '')).toBe(false);
  });

  it('passwordProblem mirrors the server policy', () => {
    expect(passwordProblem('123456789', 'bob')).toMatch(/10 characters/);
    expect(passwordProblem('my-BOB-password', 'bob')).toMatch(/user name/);
    expect(passwordProblem('aaaaaaaaaaaa', 'bob')).toMatch(/repeated/);
    expect(passwordProblem('x'.repeat(5) + 'y'.repeat(1020), 'bob')).toMatch(/too long/);
    expect(passwordProblem('three random words', 'bob')).toBeNull();
  });
});
