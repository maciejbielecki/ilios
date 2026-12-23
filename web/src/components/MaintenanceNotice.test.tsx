import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';
import { screen } from '@testing-library/react';
import { mockServer, permsOf, renderPage, type MockRoute } from '../test/harness';
import { page } from '../test/fixtures/incidents';
import { overviewPayload } from '../test/fixtures/overview';
import IncidentsPage from '../pages/incidents/IncidentsPage';
import IntegrationsPage from '../pages/integrations/IntegrationsPage';
import OverviewPage from '../pages/overview/OverviewPage';

const at = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();
const win = (state: string) => ({
  id: 'w1', name: 'Patch night', reason: '', enabled: true, state, scope_type: 'all', scope_id: null, scope_name: null,
  schedule: { type: 'once', starts_at: at(-1), ends_at: at(1) }, hold_critical: false, next: { starts_at: at(-1), ends_at: at(1) }, last: null,
});
const routes = (state: string): MockRoute[] => [
  { path: '/maintenance-windows', body: page([win(state)] as never) },
  { path: '/dashboard/overview', body: overviewPayload({ total: 1, online: 1 }) },
  { path: '/dashboard/timeseries', body: { buckets: [], series: [] } },
  { path: '/incidents', body: page([]) },
];
const PAGES: [string, () => ReactNode, string][] = [
  ['Overview', () => <OverviewPage />, '/'],
  ['Incidents', () => <IncidentsPage />, '/incidents'],
  ['Notifications', () => <IntegrationsPage />, '/notifications'],
];
const asked = (calls: { path: string }[]) => calls.filter((c) => c.path === '/maintenance-windows').length;

describe('Maintenance in progress', () => {
  beforeAll(() => vi.stubGlobal('scrollTo', () => {}));
  afterEach(() => vi.unstubAllGlobals());

  it.each(PAGES)('%s says once why no message comes, and links to the window', async (_name, ui, url) => {
    mockServer(routes('active'));
    renderPage(ui(), { url });
    expect(await screen.findAllByText(/Maintenance 'Patch night' is in progress until/)).toHaveLength(1);
    expect(screen.getByRole('link', { name: 'Show maintenance' })).toHaveAttribute('href', '/notifications?tab=maintenance');
  });

  it.each(PAGES.slice(0, 2))('%s says nothing about a window that is only planned', async (name, ui, url) => {
    const { calls } = mockServer(routes('scheduled'));
    renderPage(ui(), { url });
    await screen.findByRole('heading', { name, level: 1 });
    await vi.waitFor(() => expect(asked(calls)).toBeGreaterThan(0));
    expect(screen.queryByText(/is in progress/)).not.toBeInTheDocument();
  });

  it.each(PAGES.slice(0, 2))('%s does not ask without rules:read', async (name, ui, url) => {
    const { calls } = mockServer(routes('active'), { perms: permsOf('viewer').filter((p) => p !== 'rules:read') });
    renderPage(ui(), { url });
    await screen.findByRole('heading', { name, level: 1 });
    await vi.waitFor(() => expect(calls.some((c) => c.path === '/incidents')).toBe(true));
    expect(asked(calls)).toBe(0);
    expect(screen.queryByText(/is in progress/)).not.toBeInTheDocument();
  });

  it('gives no link to a page the person may not open', async () => {
    mockServer(routes('active'), { perms: permsOf('viewer').filter((p) => p !== 'integrations:read') });
    renderPage(<OverviewPage />, { url: '/' });
    expect(await screen.findByText(/Maintenance 'Patch night' is in progress/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Show maintenance' })).not.toBeInTheDocument();
  });
});
