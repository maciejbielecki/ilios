import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type RecordedRequest } from '../test/harness';
import { registerUnsavedWork } from '../lib/unsavedWork';
import { AppShell } from './AppShell';

const action = (id: string, status: string, executor: string) => ({ id, status, executor });

describe('approvals badge on Incidents', () => {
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
    await screen.findByRole('link', { name: /Incidents/ });
    // the "proposed" query has answered (1), the "approved" one has not: no badge, in particular no "1"
    await waitFor(() => expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('status=proposed'))).toBe(true));
    await new Promise((r) => setTimeout(r, 100));
    expect(screen.queryByRole('status', { name: /Waiting/ })).not.toBeInTheDocument();
    release();
    expect(await screen.findByRole('status', { name: 'Waiting for approval: 3' })).toHaveTextContent('3');
  });
});

describe('menu', () => {
  const none = [{ path: '/remediations', body: { items: [], total: 0 } }];
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });
  const menu = async () => (await screen.findByRole('complementary', { name: 'Main navigation', hidden: true })) as HTMLElement;

  it('folds the administration pages away and remembers when they are opened', async () => {
    mockServer(none);
    const first = renderPage(<AppShell />, { url: '/' });
    const nav = within(await menu());
    expect(nav.queryByRole('link', { name: 'Audit Logs' })).not.toBeInTheDocument();
    expect(nav.queryByRole('link', { name: 'Approvals' })).not.toBeInTheDocument();
    await userEvent.click(nav.getByRole('button', { name: 'Administration' }));
    for (const name of ['Settings', 'Modules', 'Reports', 'Audit Logs']) expect(nav.getByRole('link', { name })).toBeInTheDocument();
    first.unmount();
    renderPage(<AppShell />, { url: '/' });
    expect(within(await menu()).getByRole('link', { name: 'Modules' })).toBeInTheDocument();
  });

  it('shows where you are: Administration opens on its pages, Approvals belongs to Incidents', async () => {
    mockServer(none);
    const first = renderPage(<AppShell />, { url: '/modules' });
    expect(within(await menu()).getByRole('link', { name: 'Modules' })).toHaveAttribute('aria-current', 'page');
    first.unmount();
    renderPage(<AppShell />, { url: '/approvals' });
    expect(within(await menu()).getByRole('link', { name: 'Incidents' })).toHaveAttribute('aria-current', 'page');
  });

  it('on a phone the closed menu is out of the tab order, and Escape closes the open one', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({ matches: query.includes('max-width: 860px'), addEventListener: () => undefined, removeEventListener: () => undefined }));
    mockServer(none);
    renderPage(<AppShell />, { url: '/' });
    const aside = await menu();
    expect(aside).toHaveAttribute('inert');
    await userEvent.click(screen.getByRole('button', { name: 'Open navigation' }));
    expect(aside).not.toHaveAttribute('inert');
    expect(aside).toContainElement(document.activeElement as HTMLElement);
    await userEvent.keyboard('{Escape}');
    expect(aside).toHaveAttribute('inert');
    expect(screen.getByRole('button', { name: 'Open navigation' })).toHaveFocus();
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
