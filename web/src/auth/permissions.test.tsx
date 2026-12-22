import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { MeResponse, Permission } from '../api/types';
import { setCsrfToken, getCsrfToken } from '../api/client';
import { AuthProvider, useAuth } from './AuthContext';
import { Can, RequirePerm } from './Can';
import { AppShell } from '../layout/AppShell';
import { ToastProvider } from '../components/Toasts';

function me(perms: Permission[]): MeResponse {
  return {
    user: {
      id: 'u1', username: 'ana', email: null, display_name: 'Ana', role: 'analyst', mfa_enabled: false, disabled: false,
      must_change_password: false, last_login_at: null, created_at: '2026-01-01T00:00:00Z',
    },
    permissions: perms,
    csrf_token: 'csrf-from-me',
    mfa_enabled: false,
  };
}

function mockServer(perms: Permission[]) {
  return vi.fn(async (url: string) => {
    if (url.startsWith('/api/v1/setup/status')) return new Response(JSON.stringify({ needs_setup: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (url.startsWith('/api/v1/auth/me')) return new Response(JSON.stringify(me(perms)), { status: 200, headers: { 'Content-Type': 'application/json' } });
    return new Response('', { status: 404 });
  });
}

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ToastProvider>
          <AuthProvider>{ui}</AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function Ready({ children }: { children: React.ReactNode }) {
  const { me: m } = useAuth();
  return m ? <>{children}</> : <span>loading</span>;
}

describe('permission gating', () => {
  beforeEach(() => setCsrfToken(null));
  afterEach(() => vi.unstubAllGlobals());

  it('Can shows/hides by permission and stores the CSRF token from /auth/me', async () => {
    vi.stubGlobal('fetch', mockServer(['incidents:read', 'incidents:write']));
    wrap(
      <Ready>
        <Can perm="incidents:write">
          <button>Edit incident</button>
        </Can>
        <Can perm="users:manage" fallback={<span>no user admin</span>}>
          <button>Manage users</button>
        </Can>
        <Can any={['rules:write', 'incidents:read']}>
          <span>any-ok</span>
        </Can>
      </Ready>,
    );
    expect(await screen.findByRole('button', { name: 'Edit incident' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Manage users' })).not.toBeInTheDocument();
    expect(screen.getByText('no user admin')).toBeInTheDocument();
    expect(screen.getByText('any-ok')).toBeInTheDocument();
    expect(getCsrfToken()).toBe('csrf-from-me');
  });

  it('RequirePerm explains a missing permission', async () => {
    vi.stubGlobal('fetch', mockServer(['dashboard:read']));
    wrap(
      <Ready>
        <RequirePerm perm="audit:read">
          <div>audit page</div>
        </RequirePerm>
      </Ready>,
    );
    expect(await screen.findByRole('alert')).toHaveTextContent('audit:read');
    expect(screen.queryByText('audit page')).not.toBeInTheDocument();
  });

  it('navigation only lists pages the user may read', async () => {
    vi.stubGlobal('fetch', mockServer(['dashboard:read', 'incidents:read', 'events:read']));
    vi.stubGlobal('WebSocket', class { close() {} });
    wrap(
      <Ready>
        <AppShell />
      </Ready>,
    );
    await waitFor(() => expect(screen.getByRole('link', { name: /Incidents/ })).toBeInTheDocument());
    expect(screen.getByRole('link', { name: /Overview/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Events/ })).toBeInTheDocument();
    // a group without a readable page is left out altogether
    expect(screen.queryByRole('button', { name: 'Administration' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Audit Logs/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /LLM Providers/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^Settings/ })).not.toBeInTheDocument();
  });
});
