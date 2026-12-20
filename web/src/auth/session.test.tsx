import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider, useLocation } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { MeResponse } from '../api/types';
import { setCsrfToken } from '../api/client';
import { App } from '../App';
import { AuthProvider } from './AuthContext';
import { ToastProvider } from '../components/Toasts';
import { RealtimeProvider } from '../realtime/RealtimeProvider';

const ME: MeResponse = {
  user: {
    id: 'u1', username: 'ana', email: null, display_name: 'Ana', role: 'admin', mfa_enabled: false, disabled: false,
    must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z',
  },
  permissions: ['dashboard:read', 'incidents:read'],
  csrf_token: 'csrf',
  mfa_enabled: false,
};

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

function Where() {
  const l = useLocation();
  return (
    <>
      <span data-testid="where">{l.pathname}</span>
      <span data-testid="search">{l.search}</span>
    </>
  );
}

function mount(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  // a data router with one catch-all route, as in main.tsx
  const router = createMemoryRouter(
    [
      {
        path: '*',
        element: (
          <ToastProvider>
            <AuthProvider>
              <RealtimeProvider>
                <Where />
                <App />
              </RealtimeProvider>
            </AuthProvider>
          </ToastProvider>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe('session end', () => {
  beforeEach(() => setCsrfToken(null));
  afterEach(() => vi.unstubAllGlobals());

  it('Sign out lands on /login and leaves no authenticated shell behind', async () => {
    let loggedOut = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.startsWith('/api/v1/setup/status')) return json({ needs_setup: false });
        if (url.startsWith('/api/v1/auth/logout')) {
          loggedOut = true;
          return new Response(null, { status: 204 });
        }
        if (url.startsWith('/api/v1/auth/me')) return loggedOut ? json({ error: { code: 'unauthenticated', message: 'no session' } }, 401) : json(ME);
        void init;
        return json({ items: [], total: 0 });
      }),
    );
    mount('/incidents');
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await screen.findByRole('heading', { name: 'Sign in' });
    expect(screen.getByTestId('where')).toHaveTextContent(/^\/login$/);
    expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument();
    expect(screen.queryByText('Ana')).not.toBeInTheDocument();
  });

  it('a 401 on a data request ends on /login instead of a page of error panels', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.startsWith('/api/v1/setup/status')) return json({ needs_setup: false });
        if (url.startsWith('/api/v1/auth/me')) return json(ME);
        return json({ error: { code: 'unauthenticated', message: 'authentication required' } }, 401);
      }),
    );
    mount('/incidents');
    await screen.findByRole('heading', { name: 'Sign in' });
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/login$/));
    expect(screen.queryByRole('button', { name: 'Sign out' })).not.toBeInTheDocument();
  });
  describe('sign-in after the session expired', () => {
    beforeEach(() => sessionStorage.clear());

    async function expireAndSignIn(signInAs: MeResponse) {
      let expired = true;
      let current: MeResponse = ME;
      vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string) => {
          if (url.startsWith('/api/v1/setup/status')) return json({ needs_setup: false });
          if (url.startsWith('/api/v1/auth/login')) {
            current = signInAs;
            expired = false;
            return json({ mfa_required: false, csrf_token: 'csrf' });
          }
          if (url.startsWith('/api/v1/auth/me')) return json(current);
          if (expired) return json({ error: { code: 'unauthenticated', message: 'authentication required' } }, 401);
          return json({ items: [], total: 0 });
        }),
      );
      mount('/incidents');
      // the first data request meets the expired session
      await screen.findByRole('heading', { name: 'Sign in' });
      await userEvent.type(screen.getByLabelText('Username'), 'someone');
      await userEvent.type(screen.getByLabelText('Password'), 'secret-password');
      await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    }

    it('returns to the page the session expired on when the same user signs in again', async () => {
      await expireAndSignIn(ME);
      await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/incidents$/));
    });

    it('goes to / when a different user signs in', async () => {
      await expireAndSignIn({ ...ME, user: { ...ME.user, id: 'u2', username: 'root', display_name: 'Root' } });
      await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/$/));
    });
  });

  it('an expired session seen by the realtime client signs the app out and stops asking for tickets', async () => {
    const ticketCalls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.startsWith('/api/v1/setup/status')) return json({ needs_setup: false });
        if (url.startsWith('/api/v1/auth/me')) return json(ME);
        if (url.startsWith('/api/v1/auth/ws-ticket')) {
          ticketCalls.push(url);
          return json({ error: { code: 'unauthenticated', message: 'authentication required' } }, 401);
        }
        return json({ items: [], total: 0 });
      }),
    );
    mount('/profile');
    await screen.findByRole('heading', { name: 'Sign in' }, { timeout: 5000 });
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(/^\/login$/), { timeout: 5000 });
    expect(screen.getByTestId('search')).toHaveTextContent('?next=%2Fprofile');
    await new Promise((r) => setTimeout(r, 1700)); // longer than the first backoff step
    expect(ticketCalls).toHaveLength(1);
  }, 20_000);
});
