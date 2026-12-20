import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type RecordedRequest } from '../test/harness';
import { registerUnsavedWork } from '../lib/unsavedWork';
import { AppShell } from './AppShell';

const action = (id: string, status: string, executor: string) => ({ id, status, executor });

describe('sidebar Approvals badge', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('stays hidden until both queries have settled, then shows the total at once', async () => {
    const { fetchMock } = mockServer([
      { path: '/remediations', body: (r: RecordedRequest) => (r.query.get('status') === 'proposed' ? { items: [action('p1', 'proposed', 'agent')], total: 1 } : { items: [action('a1', 'approved', 'manual'), action('a2', 'approved', 'manual')], total: 2 }) },
    ]);
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => {
      release = r;
    });
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/remediations') && url.includes('status=approved')) await gate;
      return fetchMock(input, init);
    }));
    renderPage(<AppShell />, { url: '/' });
    await screen.findByRole('link', { name: /Approvals/ });
    // the "proposed" query has answered (1), the "approved" one has not: no badge, in particular no "1"
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('status=proposed'))).toBe(true));
    await new Promise((r) => setTimeout(r, 100));
    expect(screen.queryByRole('status', { name: /waiting/ })).not.toBeInTheDocument();
    release();
    expect(await screen.findByRole('status', { name: '3 waiting' })).toHaveTextContent('3');
  });
});

describe('Sign out with unsaved work', () => {
  afterEach(() => vi.restoreAllMocks());

  it('asks first and keeps the session when the user declines', async () => {
    const { calls } = mockServer([{ method: 'POST', path: '/auth/logout', status: 204 }]);
    const off = registerUnsavedWork();
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage(<AppShell />, { url: '/' });
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(confirm).toHaveBeenCalledWith('You have unsaved changes. Sign out anyway?');
    expect(calls.some((c) => c.path === '/auth/logout')).toBe(false);
    confirm.mockReturnValue(true);
    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/auth/logout')).toBe(true));
    off();
  });

  it('signs out without a prompt when nothing is unsaved', async () => {
    const { calls } = mockServer([{ method: 'POST', path: '/auth/logout', status: 204 }]);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage(<AppShell />, { url: '/' });
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await waitFor(() => expect(calls.some((c) => c.path === '/auth/logout')).toBe(true));
    expect(confirm).not.toHaveBeenCalled();
  });
});

describe('help entry points', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('offers "How ILIOS works" in the top bar and in the sidebar footer', async () => {
    mockServer([{ path: '/remediations', body: { items: [], total: 0 } }]);
    renderPage(<AppShell />, { url: '/' });
    const links = await screen.findAllByRole('link', { name: 'How ILIOS works' });
    expect(links).toHaveLength(2);
    for (const l of links) expect(l).toHaveAttribute('href', '/how-it-works');
  });
});
