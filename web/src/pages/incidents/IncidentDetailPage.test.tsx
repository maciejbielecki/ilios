import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import {
  incidentDetail,
  incidentDetections,
  incidentEvents,
  incidentTimeline,
  page,
  remPolicies,
} from '../../test/fixtures/incidents';
import IncidentDetailPage from './IncidentDetailPage';

const UUID = incidentDetail.id;

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/incidents/INC-000001', body: incidentDetail },
    { path: `/incidents/${UUID}/timeline`, body: incidentTimeline },
    { path: `/incidents/${UUID}/events`, body: incidentEvents },
    { path: `/incidents/${UUID}/detections`, body: incidentDetections },
    // GET /incidents/{uuid}/analyses is a bare array on the server
    { path: `/incidents/${UUID}/analyses`, body: [] },
    { path: `/incidents/${UUID}/remediations`, body: page([]) },
    { path: '/remediation/policies', body: remPolicies },
    { path: '/ai/status', body: { enabled: true, local_only: false, routed_tasks: ['investigation'] } },
    { path: '/ai/models', body: page([]) },
    { path: '/incidents', body: page([]) },
    { path: '/users/assignable', body: [] },
  ];
}

function renderDetail() {
  return renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001', routePath: '/incidents/:id' });
}

describe('IncidentDetailPage (live payloads)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders the investigation view; sub-resources are requested by UUID', async () => {
    const { calls } = mockServer(routes(), { role: 'admin' });
    renderDetail();
    expect(await screen.findByRole('heading', { name: 'Encoded PowerShell command on WIN-HOST-01' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'PowerShell with encoded command' })).toHaveAttribute('href', '/rules/windows-powershell-encoded');
    // timeline: comment text, decision note, merged entry linking the source incident
    expect(await screen.findByText('fi-a comment')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'INC-000002' })).toHaveAttribute('href', '/incidents/01a28571-12f0-7655-a961-e0f89e1b7cb8');
    // evidence from /events (snapshot rows) and /detections
    expect(await screen.findByText('Related events (1 of 8)')).toBeInTheDocument();
    expect(screen.getByText('Process started: powershell.exe (pid 24708)')).toBeInTheDocument();
    expect(screen.getByText('Detections (1 of 8)')).toBeInTheDocument();
    const paths = calls.map((c) => c.path);
    expect(paths).toContain(`/incidents/${UUID}/analyses`);
    expect(paths.some((p) => p.startsWith('/incidents/INC-000001/'))).toBe(false);
  });

  it('PATCHes the status and explains 409 live_incident_exists with a link', async () => {
    const other = '01a2857f-0000-7000-8000-000000000042';
    const { calls } = mockServer(
      routes([
        {
          method: 'PATCH',
          path: `/incidents/${UUID}`,
          status: 409,
          body: apiError('live_incident_exists', 'another live incident already tracks the same detections; merge instead', { incident_id: other }),
        },
      ]),
      { role: 'analyst' },
    );
    renderDetail();
    const status = await screen.findByLabelText('Status');
    await userEvent.selectOptions(status, 'resolved');
    const alert = await screen.findByText(/another live incident already tracks the same detections/);
    expect(alert.closest('[role="alert"]')).not.toBeNull();
    expect(screen.getByRole('link', { name: 'another live incident' })).toHaveAttribute('href', `/incidents/${other}`);
    const patch = calls.find((c) => c.method === 'PATCH')!;
    expect(patch.body).toEqual({ status: 'resolved' });
  });

  it('viewers get a read-only view (no status edits, comments, decisions, merge, analyze, propose)', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderDetail();
    await screen.findByRole('heading', { name: 'Encoded PowerShell command on WIN-HOST-01' });
    expect(screen.getByLabelText('Status')).toBeDisabled();
    expect(screen.queryByRole('button', { name: /Edit details/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Add comment')).not.toBeInTheDocument();
    expect(screen.queryByText('Administrative decision')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Merge/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Analyze/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Propose action/ })).not.toBeInTheDocument();
  });

  it('shows a merged incident as such and hides the merge control', async () => {
    mockServer(
      routes().map((r) =>
        r.path === '/incidents/INC-000001'
          ? { ...r, body: { ...incidentDetail, status: 'closed', resolution: 'Merged into INC-000003', closed_at: '2026-12-17T19:19:07Z' } }
          : r,
      ),
      { role: 'admin' },
    );
    renderDetail();
    expect(await screen.findByText(/Merged into INC-000003\. Its detections/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('fi-a comment')).toBeInTheDocument());
    const panels = screen.queryAllByRole('region');
    expect(panels.every((p) => !within(p).queryByText('Target incident'))).toBe(true);
    expect(screen.queryByLabelText('Target incident')).not.toBeInTheDocument();
  });
});
