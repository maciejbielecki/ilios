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
  { path: '/agents', body: page(Array.from({ length: agents.total }, (_, i) => ({ id: `a${i}`, name: `HOST-${i}`, hostname: `HOST-${i}`, machine_id: `m${i}`, system_id: 's', os_family: 'windows', status: 'active', online: i < agents.online, last_seen_at: '2026-12-20T10:00:00Z', enrolled_at: '2026-12-01T10:00:00Z', created_at: '2026-12-01T10:00:00Z' }))) as never },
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
    expect(screen.getByText(/^Events \(/).closest('a')).toHaveAttribute('href', '/logs');
    expect(screen.getByText(/^Detections/).closest('a')).toHaveAttribute('href', '/rules');
    // the lead sentence says it (the "Needs attention" row is folded into it)
    expect(await screen.findByText(/None of your 2 agents is reporting\./)).toBeInTheDocument();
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
    const tile = (await screen.findByText(/^Events \(/)).closest('a')!;
    expect(tile).toHaveTextContent('mostly Process');
    expect(tile).not.toHaveTextContent('normalized event');
  });
});

describe('OverviewPage pipeline', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows the pipeline with its stages and the action on a stage that is not set up', async () => {
    mockServer(routes({ total: 2, online: 2 }), { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    const flow = await screen.findByRole('list', { name: 'ILIOS pipeline and the state of each stage' });
    expect(flow).toHaveTextContent('Hosts');
    expect(flow).toHaveTextContent('Notifications');
    expect(await screen.findByRole('link', { name: 'Set up notifications: Notifications' })).toHaveAttribute('href', '/notifications');
    // the call to action is not repeated by a checklist
    expect(screen.queryByRole('heading', { name: 'Get started' })).not.toBeInTheDocument();
  });

  it('opens with a sentence and links to How ILIOS works', async () => {
    mockServer(routes({ total: 2, online: 2 }), { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    expect(await screen.findByText(/Nothing else needs you right now|are open|Nothing needs you right now/)).toBeInTheDocument();
    expect((await screen.findAllByRole('link', { name: 'How ILIOS works' }))[0]).toHaveAttribute('href', '/how-it-works');
  });
});
