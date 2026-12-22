import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { apiError, mockServer, renderPage, type MockRoute } from '../test/harness';
import { useApiQuery } from '../api/hooks';
import { QueryState } from '../components/QueryState';
import { App } from '../App';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from './AuthContext';
import { ToastProvider } from '../components/Toasts';
import { RealtimeProvider } from '../realtime/RealtimeProvider';

const GONE = apiError('database_unavailable', 'the server cannot reach its database, or the database is overloaded; try again in a moment');

function open(url: string) {
  const router = createMemoryRouter([{ path: '*', element: <ToastProvider><AuthProvider><RealtimeProvider><App /></RealtimeProvider></AuthProvider></ToastProvider> }], { initialEntries: [url] });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

/** The first question is repeated after a second before the page says anything. */
const FIRST = 1_200;
const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('the server is away while a page loads', () => {
  it.each([
    ['the session', '/auth/me'],
    ['the setup status', '/setup/status'],
  ])('%s: says so, asks again by itself and continues to the page that was asked for', async (_name, path) => {
    let status = 503;
    const me: MockRoute = { path, status: () => status, headers: { 'Retry-After': '5' }, body: () => (status === 503 ? GONE : path === '/auth/me' ? session : { needs_setup: false }) };
    const { calls } = mockServer([me]);
    const router = open('/how-it-works?x=1');
    await wait(FIRST);
    expect(screen.getByRole('heading', { name: 'ILIOS cannot reach its database' })).toBeInTheDocument();
    expect(screen.getByText(/Next attempt in [1-5] s\./)).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(router.state.location.pathname).toBe('/how-it-works');
    const before = calls.filter((c) => c.path === path).length;
    await wait(5_100);
    expect(calls.filter((c) => c.path === path).length).toBeGreaterThan(before);
    status = 200;
    await wait(5_100);
    await wait(500);
    expect(screen.queryByRole('heading', { name: 'ILIOS cannot reach its database' })).not.toBeInTheDocument();
    expect(router.state.location.pathname + router.state.location.search).toBe('/how-it-works?x=1');
    expect(screen.getByRole('complementary', { name: 'Main navigation' })).toBeInTheDocument();
  });

  it('an unexpected error is not shown in the words of the server; "Try now" asks at once', async () => {
    let status = 500;
    const { calls } = mockServer([{ path: '/auth/me', status: () => status, body: () => (status === 500 ? apiError('internal_error', 'internal server error') : session) }]);
    open('/profile');
    await wait(FIRST);
    expect(screen.getByRole('heading', { name: 'The server is not answering' })).toBeInTheDocument();
    expect(screen.queryByText(/internal server error/)).not.toBeInTheDocument();
    expect(screen.getByText('(500 internal_error)')).toBeInTheDocument();
    const before = calls.filter((c) => c.path === '/auth/me').length;
    status = 200;
    fireEvent.click(screen.getByRole('button', { name: 'Try now' }));
    await wait(100);
    expect(calls.filter((c) => c.path === '/auth/me').length).toBe(before + 1);
    expect(screen.queryByRole('heading', { name: 'The server is not answering' })).not.toBeInTheDocument();
  });

  it('the sign-in form comes only when the server says that nobody is signed in', async () => {
    let status = 503;
    mockServer([{ path: '/auth/me', status: () => status, body: () => (status === 503 ? GONE : apiError('unauthenticated', 'not logged in')) }]);
    const router = open('/profile');
    await wait(FIRST);
    expect(router.state.location.pathname).toBe('/profile');
    status = 401;
    await wait(5_100);
    await wait(100);
    expect(router.state.location.pathname).toBe('/login');
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });
});

describe('data of a page while the database is away', () => {
  function Panel() {
    return <QueryState query={useApiQuery<{ n: number }>('/thing')}>{(d) => <p>value {d.n}</p>}</QueryState>;
  }

  it('is named the same way and loads by itself', async () => {
    let status = 503;
    mockServer([{ path: '/thing', status: () => status, headers: { 'Retry-After': '5' }, body: () => (status === 503 ? GONE : { n: 7 }) }]);
    renderPage(<Panel />);
    await wait(50);
    expect(screen.getByRole('heading', { name: 'ILIOS cannot reach its database' })).toBeInTheDocument();
    status = 200;
    await wait(5_100);
    await wait(50);
    expect(screen.getByText('value 7')).toBeInTheDocument();
  });

  it('a search that took too long is not repeated', async () => {
    const { calls } = mockServer([{ path: '/thing', status: 503, body: apiError('query_timeout', 'the search took too long') }]);
    renderPage(<Panel />);
    await wait(50);
    const before = calls.filter((c) => c.path === '/thing').length;
    await wait(30_000);
    expect(calls.filter((c) => c.path === '/thing').length).toBe(before);
    expect(screen.getByText(/took too long/)).toBeInTheDocument();
  });
});

const session = {
  user: { id: 'u1', username: 'ana', email: null, display_name: 'Ana', role: 'admin', mfa_enabled: true, disabled: false, must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z' },
  permissions: ['dashboard:read'],
  csrf_token: 'csrf',
  mfa_enabled: true,
};
