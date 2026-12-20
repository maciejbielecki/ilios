import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { page } from '../../test/fixtures/incidents';
import { healthyAi, overviewPayload } from '../../test/fixtures/overview';
import OverviewPage from './OverviewPage';

const routes = (agents: { total: number; online: number }): MockRoute[] => [
  { path: '/dashboard/overview', body: overviewPayload(agents) },
  { path: '/dashboard/timeseries', body: { buckets: [], series: [] } },
  { path: '/incidents', body: page([]) },
  { path: '/remediations', body: page([]) },
  { path: '/notifications/deliveries', body: page([]) },
  { path: '/notifications/channels', body: page([]) },
  { path: '/notifications/policies', body: page([]) },
  { path: '/agents', body: page([]) },
  { path: '/systems', body: page([]) },
  { path: '/ai/status', body: { ...healthyAi, enabled: false } },
];

describe('OverviewPage', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('makes the KPI tiles links and flags offline agents', async () => {
    mockServer(routes({ total: 2, online: 0 }), { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    const agents = (await screen.findByText('Agents online')).closest('a')!;
    expect(agents).toHaveAttribute('href', '/agents?online=false');
    expect(agents).toHaveClass('stat-bad');
    expect(agents).toHaveTextContent('2 not reporting');
    expect(screen.getByText('Open incidents').closest('a')).toHaveAttribute('href', '/incidents');
    expect(screen.getByText(/^Events/).closest('a')).toHaveAttribute('href', '/logs');
    expect(screen.getByText(/^Detections/).closest('a')).toHaveAttribute('href', '/rules');
    // "Needs attention" leads with the offline agents
    expect(await screen.findByText('2 agents are offline and not reporting.')).toBeInTheDocument();
  });

  it('uses a warn tone when only some agents are offline and good when all are online', async () => {
    mockServer(routes({ total: 3, online: 2 }), { role: 'admin' });
    const first = renderPage(<OverviewPage />, { url: '/' });
    expect((await screen.findByText('Agents online')).closest('a')).toHaveClass('stat-warn');
    first.unmount();
    vi.unstubAllGlobals();
    mockServer(routes({ total: 3, online: 3 }), { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    const tile = (await screen.findByText('Agents online')).closest('a')!;
    expect(tile).toHaveClass('stat-good');
    expect(tile).toHaveAttribute('href', '/agents');
    expect(tile).toHaveTextContent('all reporting');
  });

  it('does not repeat the event count in its hint', async () => {
    mockServer(routes({ total: 1, online: 1 }), { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    const tile = (await screen.findByText(/^Events/)).closest('a')!;
    expect(tile).toHaveTextContent('mostly Process');
    expect(tile).not.toHaveTextContent('normalized event');
  });
});
