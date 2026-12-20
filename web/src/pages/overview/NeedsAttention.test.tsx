import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import { mockServer, renderPage, type MockRoute, type RecordedRequest } from '../../test/harness';
import { page, remApprovedManual, remProposedManual } from '../../test/fixtures/incidents';
import { failingAi, healthyAi, severeIncidents } from '../../test/fixtures/overview';
import { aiProblem, buildAttentionRows, NeedsAttention } from './NeedsAttention';

const remediations = (proposed: unknown[], approved: unknown[]): MockRoute => ({
  path: '/remediations',
  body: (req: RecordedRequest) => page(req.query.get('status') === 'proposed' ? proposed : approved) as never,
});

const quiet: MockRoute[] = [
  { path: '/incidents', body: page([]) },
  remediations([], []),
  { path: '/notifications/deliveries', body: { items: [], total: 0, limit: 1, offset: 0 } },
  { path: '/ai/status', body: healthyAi },
];

describe('buildAttentionRows', () => {
  it('returns nothing when everything is fine', () => {
    expect(buildAttentionRows({ agentsOffline: 0, ai: healthyAi })).toEqual([]);
  });
  it('links offline agents to the pre-filtered agents list', () => {
    const [r] = buildAttentionRows({ agentsOffline: 2, systemId: 's 1' });
    expect(r!.text).toBe('2 agents are offline and not reporting.');
    expect(r!.to).toBe('/agents?online=false&system_id=s%201');
  });
  it('detects AI problems only when AI is enabled', () => {
    expect(aiProblem({ ...healthyAi, enabled: false, service_running: false })).toBeNull();
    expect(aiProblem({ ...healthyAi, service_running: false })).toMatch(/not running/);
    expect(aiProblem(failingAi)).toMatch(/failing/);
    expect(aiProblem({ ...healthyAi, routes_configured: 0 })).toMatch(/no model/);
    expect(aiProblem(healthyAi)).toBeNull();
  });
});

describe('NeedsAttention', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('says so when nothing needs attention', async () => {
    mockServer(quiet, { role: 'admin' });
    renderPage(<NeedsAttention agentsOffline={0} />);
    expect(await screen.findByText('Nothing needs your attention.')).toBeInTheDocument();
  });

  it('shows one row per condition that holds, each with a link', async () => {
    mockServer(
      [
        { path: '/incidents', body: severeIncidents(2) },
        remediations([remProposedManual], [remApprovedManual]),
        { path: '/notifications/deliveries', body: { items: [], total: 3, limit: 1, offset: 0 } },
        { path: '/ai/status', body: failingAi },
      ],
      { role: 'admin' },
    );
    renderPage(<NeedsAttention agentsOffline={1} />);
    expect(await screen.findByText('1 agent is offline and not reporting.')).toBeInTheDocument();
    expect(screen.getByText('2 high or critical incidents have no owner yet.')).toBeInTheDocument();
    expect(screen.getByText('1 response action awaiting approval and 1 manual task to complete.')).toBeInTheDocument();
    expect(screen.getByText('3 notifications could not be delivered in the last 24 hours.')).toBeInTheDocument();
    expect(screen.getByText(/LLM provider is failing/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Review agents' })).toHaveAttribute('href', '/agents?online=false');
    expect(screen.getByRole('link', { name: 'Review high and critical incidents' })).toHaveAttribute('href', '/incidents?severity_min=high&assignee=unassigned');
    expect(screen.getByRole('link', { name: 'Open approvals' })).toHaveAttribute('href', '/approvals');
    expect(screen.getByRole('link', { name: 'See delivery log' })).toHaveAttribute('href', '/notifications?tab=deliveries');
    expect(screen.getByRole('link', { name: 'Open AI settings' })).toHaveAttribute('href', '/ai');
    expect(screen.queryByText('Nothing needs your attention.')).not.toBeInTheDocument();
  });

  it('asks the server for live, high or critical, unassigned incidents and shows its count', async () => {
    // one row is requested; the number is the server's total, however many there are
    const list = { ...severeIncidents(1), total: 237, limit: 1 };
    const { calls } = mockServer([{ path: '/incidents', body: list }, ...quiet.slice(1)], { role: 'admin' });
    renderPage(<NeedsAttention agentsOffline={0} />);
    expect(await screen.findByText('237 high or critical incidents have no owner yet.')).toBeInTheDocument();
    const q = calls.find((c) => c.path === '/incidents')!.query;
    expect([q.get('status'), q.get('severity_min'), q.get('unassigned'), q.get('limit')]).toEqual(['live', 'high', 'true', '1']);
    expect(q.get('assignee_id')).toBeNull();
  });

  it('shares the sidebar query keys for approvals', async () => {
    const { calls } = mockServer(quiet, { role: 'admin' });
    renderPage(<NeedsAttention agentsOffline={0} />);
    await screen.findByText('Nothing needs your attention.');
    const rem = calls.filter((c) => c.path === '/remediations');
    expect(rem.map((c) => [c.query.get('status'), c.query.get('limit')]).sort()).toEqual([
      ['approved', '200'],
      ['proposed', '200'],
    ]);
  });

  it('queries only what the user may read', async () => {
    const { calls } = mockServer(quiet, { perms: ['dashboard:read'] });
    renderPage(<NeedsAttention agentsOffline={1} />);
    expect(await screen.findByText('1 agent is offline and not reporting.')).toBeInTheDocument();
    for (const p of ['/incidents', '/remediations', '/notifications/deliveries', '/ai/status']) {
      expect(calls.some((c) => c.path === p)).toBe(false);
    }
  });

  it('asks only for failed deliveries of the last 24 hours', async () => {
    const { calls } = mockServer(quiet, { role: 'viewer' });
    renderPage(<NeedsAttention agentsOffline={0} />);
    await screen.findByText('Nothing needs your attention.');
    const d = calls.find((c) => c.path === '/notifications/deliveries')!;
    expect(d.query.get('status')).toBe('failed');
    const age = Date.now() - Date.parse(d.query.get('from')!);
    expect(age).toBeGreaterThan(23.9 * 3600_000);
    expect(age).toBeLessThan(24.1 * 3600_000);
  });

  it('hides only the row whose query failed', async () => {
    mockServer(
      [
        { path: '/incidents', body: severeIncidents(1) },
        remediations([remProposedManual], []),
        { path: '/notifications/deliveries', status: 500, body: { error: { code: 'internal', message: 'boom' } } },
        { path: '/ai/status', body: failingAi },
      ],
      { role: 'admin' },
    );
    renderPage(<NeedsAttention agentsOffline={0} />);
    expect(await screen.findByText('1 high or critical incident has no owner yet.')).toBeInTheDocument();
    expect(screen.getByText('1 response action awaiting approval.')).toBeInTheDocument();
    expect(screen.getByText(/LLM provider is failing/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/could not be delivered/)).not.toBeInTheDocument());
  });

  it('treats an endpoint missing on this server as "no row"', async () => {
    mockServer([{ path: '/incidents', body: page([]) }, remediations([], []), { path: '/ai/status', body: healthyAi }], { role: 'admin' });
    renderPage(<NeedsAttention agentsOffline={0} />);
    expect(await screen.findByText('Nothing needs your attention.')).toBeInTheDocument();
  });
});
