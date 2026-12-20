import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Page, Report } from '../../api/types';
import reportIncident from '../../test/fixtures/reports/report-incident.json';
import reportsList from '../../test/fixtures/reports/reports-list.json';
import { formatReportSize } from './size';
import { mockServer, renderPage } from '../../test/harness';
import ReportsPage, { reportBody } from './ReportsPage';
import ReportViewPage from './ReportViewPage';

const list = reportsList as unknown as Page<Report>;
const incidentReport = reportIncident as unknown as Report;
const SYSTEMS = { items: [{ id: '01a2853c-1e3a-7141-83a5-caea4332d9f8', name: 'e2e' }], total: 1, limit: 500, offset: 0 };

describe('formatReportSize', () => {
  it('shows a human size', () => {
    expect(formatReportSize(2156)).toBe('2.2 KB');
    expect(formatReportSize(512)).toBe('512 B');
    expect(formatReportSize(1_250_000)).toBe('1.3 MB');
    expect(formatReportSize(null)).toBe('—');
  });
});

describe('Reports', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('lists stored reports with AI model, author and size', async () => {
    mockServer([{ path: '/reports', body: list }]);
    renderPage(<ReportsPage />, { url: '/reports' });
    const table = await screen.findByRole('table');
    expect(within(table).getByText('Compliance audit report')).toBeInTheDocument();
    expect(within(table).getAllByText('fi-c-mock/mock-small').length).toBe(2);
    expect(within(table).getAllByText('admin').length).toBe(list.items.length);
    expect(within(table).getByText('3.6 KB')).toBeInTheDocument();
    expect(within(table).queryByText(/chars/)).not.toBeInTheDocument();
  });

  it('generates a system summary with the body the server expects', async () => {
    const created = { ...incidentReport, id: '01a28599-0000-7000-8000-000000000001', kind: 'system_summary' };
    const { calls } = mockServer([
      { path: '/reports', body: list },
      { path: '/systems', body: SYSTEMS },
      { path: '/ai/status', body: { enabled: true, routed_tasks: ['report'] } },
      { method: 'POST', path: '/reports', status: 201, body: created },
      { path: `/reports/${created.id}`, body: created },
    ]);
    renderPage(<ReportsPage />, { url: '/reports' });
    await userEvent.click(await screen.findByRole('button', { name: /Generate report/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.selectOptions(within(dialog).getByLabelText(/^Kind/), 'system_summary');
    const generate = within(dialog).getByRole('button', { name: 'Generate' });
    expect(generate).toBeDisabled();
    await userEvent.selectOptions(await within(dialog).findByLabelText(/^System/), '01a2853c-1e3a-7141-83a5-caea4332d9f8');
    await userEvent.click(within(dialog).getByRole('checkbox'));
    await userEvent.type(within(dialog).getByLabelText(/^Audience/), 'management');
    await userEvent.click(generate);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path === '/reports')).toBe(true));
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      kind: 'system_summary',
      params: { system_id: '01a2853c-1e3a-7141-83a5-caea4332d9f8', range: '7d' },
      use_ai: true,
      audience: 'management',
    });
  });

  it('shows a server field error next to its field', async () => {
    mockServer([
      { path: '/reports', body: list },
      { path: '/systems', body: SYSTEMS },
      {
        method: 'POST',
        path: '/reports',
        status: 422,
        body: { error: { code: 'validation_failed', message: 'invalid input', details: { fields: { 'params.range': 'unknown range "9y"' } } } },
      },
    ]);
    renderPage(<ReportsPage />, { url: '/reports' });
    await userEvent.click(await screen.findByRole('button', { name: /Generate report/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Generate' }));
    expect(await within(dialog).findByText('unknown range "9y"')).toBeInTheDocument();
    expect(within(dialog).queryByText('invalid input')).not.toBeInTheDocument();
  });

  it('builds incident bodies without unrelated fields', () => {
    expect(reportBody({ kind: 'incident', title: ' ', incident_id: 'abc', system_id: 'x', range: '7d', use_ai: false, audience: 'ignored' })).toEqual({
      kind: 'incident',
      params: { incident_id: 'abc' },
      use_ai: false,
    });
  });

  it('hides generate and delete from a viewer', async () => {
    mockServer([{ path: '/reports', body: list }], { role: 'viewer' });
    renderPage(<ReportsPage />, { url: '/reports' });
    await screen.findByText('Compliance audit report');
    expect(screen.queryByRole('button', { name: /Generate report/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Delete/ })).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: /^Download/ }).length).toBe(list.items.length);
  });

  it('renders a stored report with tables and escaped cells', async () => {
    mockServer([{ path: `/reports/${incidentReport.id}`, body: incidentReport }], { role: 'viewer' });
    renderPage(<ReportViewPage />, { url: `/reports/${incidentReport.id}`, routePath: '/reports/:id' });
    expect(await screen.findByRole('heading', { level: 1, name: /Incident report INC-000001/ })).toBeInTheDocument();
    expect(screen.getAllByRole('table').length).toBeGreaterThan(0);
    expect(screen.getByRole('cell', { name: 'T1027, T1059.001' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Delete/ })).not.toBeInTheDocument();
  });
});
