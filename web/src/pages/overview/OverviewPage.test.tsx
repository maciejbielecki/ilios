import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { page } from '../../test/fixtures/incidents';
import { healthyAi, overviewPayload } from '../../test/fixtures/overview';
import { deadDatabase, lowDisk, starting, systemStatus } from '../../test/fixtures/status';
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

describe('OverviewPage: when ILIOS itself is in trouble', () => {
  afterEach(() => vi.unstubAllGlobals());
  const QUIET = /^(OK: )?Nothing needs you right now/;
  const calm = (extra: MockRoute[]) =>
    routes({ total: 1, online: 1 }).map((r) => (r.path === '/dashboard/overview' ? { ...r, body: { ...overviewPayload({ total: 1, online: 1 }), incidents: { open: 0, by_severity: {}, by_status: {} } } } : r)).concat(extra);
  const show = async (status: MockRoute[]) => {
    const { calls } = mockServer(calm(status), { role: 'admin' });
    const page = renderPage(<OverviewPage />, { url: '/' });
    await screen.findByText('Agents online');
    await waitFor(() => expect(calls.some((c) => c.path === '/system/status')).toBe(true));
    return page.container;
  };

  it('names the part and leads to the page that says what to do; the sentence below does not contradict it', async () => {
    await show([{ path: '/system/status', body: systemStatus({ disk: lowDisk }) }]);
    const banner = await screen.findByRole('alert');
    expect(banner).toHaveTextContent('ILIOS itself: Disk space, needs attention.');
    expect(banner).toHaveTextContent('Only 1.2 GB are free');
    expect(within(banner).getByRole('link', { name: 'What to do' })).toHaveAttribute('href', '/settings?tab=status');
    expect(screen.queryByText(QUIET)).not.toBeInTheDocument();
  });

  it('shows the worst part first and only names the others', async () => {
    await show([{ path: '/system/status', body: systemStatus({ disk: lowDisk, database: deadDatabase }) }]);
    const banner = await screen.findByRole('alert');
    expect(banner).toHaveTextContent('ILIOS itself: Database, problem. The database does not answer.');
    expect(banner).toHaveTextContent('Other parts that need attention: Disk space.');
    expect(banner).not.toHaveTextContent('Only 1.2 GB');
  });

  it.each<[string, MockRoute]>([
    ['all parts work', { path: '/system/status', body: systemStatus() }],
    ['the server is still starting', { path: '/system/status', body: starting }],
    ['the server is only busy', { path: '/system/status', status: 429, body: apiError('rate_limited', 'too many requests, slow down') }],
  ])('stays silent while %s', async (_name, route) => {
    await show([route]);
    expect(await screen.findByText(QUIET)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says so when the server does not answer the question', async () => {
    await show([{ path: '/system/status', status: 503, body: apiError('unavailable', 'the database is not available') }]);
    expect(await screen.findByRole('alert')).toHaveTextContent('The server does not say whether ILIOS works.');
  });

  it('tells once about messages that are not delivered', async () => {
    const failed: MockRoute = { path: '/notifications/deliveries', body: { items: [], total: 3, limit: 1, offset: 0 } };
    const status = systemStatus({ notifications: { state: 'warning', detail: 'The latest message to these channels did not arrive: mail. This ends when a message arrives; a test message counts.' } });
    mockServer([failed, ...calm([{ path: '/system/status', body: status }])], { role: 'admin' });
    renderPage(<OverviewPage />, { url: '/' });
    expect(await screen.findByRole('alert')).toHaveTextContent('The latest message to these channels did not arrive: mail.');
    await screen.findByText('Agents online');
    expect(screen.queryByText(/could not be delivered in the last 24 hours/)).not.toBeInTheDocument();
  });
});
