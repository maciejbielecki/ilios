import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { mockServer, renderPage } from '../../test/harness';
import { incidentList, incidentStats } from '../../test/fixtures/incidents';
import IncidentsPage from './IncidentsPage';

const routes = [
  { path: '/incidents', body: incidentList },
  { path: '/incidents/stats', body: incidentStats },
];

describe('IncidentsPage (live payloads)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders rows of GET /incidents with OS, assignee and KPIs from /incidents/stats', async () => {
    const { calls } = mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    const table = await screen.findByRole('table', { name: 'Incidents' });
    expect(within(table).getByText('INC-000001')).toBeInTheDocument();
    expect(within(table).getByText('Encoded PowerShell command on WIN-HOST-01')).toBeInTheDocument();
    expect(within(table).getAllByTitle('Windows').length).toBeGreaterThan(0);
    expect(within(table).getByText('admin')).toBeInTheDocument();
    expect(screen.getByText('2 incidents')).toBeInTheDocument();
    // MTTA/MTTR medians (59 s / 104 s) from the stats payload
    expect(screen.getByText('59s')).toBeInTheDocument();
    expect(screen.getByText('1m 44s')).toBeInTheDocument();
    const list = calls.find((c) => c.path === '/incidents')!;
    expect(list.query.get('status')).toBe('live');
    expect(list.query.get('sort')).toBe('last_event_at');
    expect(list.query.get('order')).toBe('desc');
    expect(screen.getByRole('button', { name: /Manual incident/ })).toBeInTheDocument();
  });

  it('hides the manual-incident control from viewers (incidents:write)', async () => {
    mockServer(routes, { role: 'viewer' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(screen.queryByRole('button', { name: /Manual incident/ })).not.toBeInTheDocument();
  });
});
