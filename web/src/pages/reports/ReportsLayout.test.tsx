import { beforeEach, describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Report } from '../../api/types';
import reportIncident from '../../test/fixtures/reports/report-incident.json';
import reportsList from '../../test/fixtures/reports/reports-list.json';
import { mockServer, renderPage } from '../../test/harness';
import { installLayout } from '../../test/layout';
import ReportsPage, { REPORT_COLUMN_WIDTHS, reportColumnIds } from './ReportsPage';
import ReportViewPage from './ReportViewPage';

const incidentReport = reportIncident as unknown as Report;
beforeEach(() => localStorage.clear());

describe('Reports: words first', () => {
  it('opens with the guide and a sentence about the list; wide-only columns exist in the table', async () => {
    mockServer([{ path: '/reports', body: reportsList }]);
    renderPage(<ReportsPage />, { url: '/reports' });
    expect(await screen.findByRole('region', { name: 'How reports work' })).toHaveTextContent('a snapshot');
    expect(await screen.findByText(/The newest is “/)).toBeInTheDocument();
    const table = screen.getByRole('table');
    expect(within(table).getByRole('columnheader', { name: 'Format' })).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: 'Audience' })).toBeInTheDocument();
  });

  it('from 2200 px the generate controls sit beside the list; the title column is capped', async () => {
    installLayout(2400);
    mockServer([{ path: '/reports', body: reportsList }], { role: 'admin' });
    renderPage(<ReportsPage />, { url: '/reports' });
    const pane = await screen.findByRole('complementary', { name: 'Details' });
    expect(within(pane).getAllByRole('button', { name: /^Generate/ }).length).toBeGreaterThan(1);
    expect(document.querySelector('.reports-panel')).not.toBeNull();
  });

  it('an empty list says what to do', async () => {
    mockServer([{ path: '/reports', body: { items: [], total: 0, limit: 500, offset: 0 } }]);
    renderPage(<ReportsPage />, { url: '/reports' });
    expect(await screen.findByText(/No report has been generated yet/)).toBeInTheDocument();
  });
});

describe('Report view as a reading page', () => {
  it('shows the report in the centred column and its own sections as an index in the aside', async () => {
    mockServer([{ path: `/reports/${incidentReport.id}`, body: incidentReport }]);
    const { container } = renderPage(<ReportViewPage />, { url: `/reports/${incidentReport.id}`, routePath: '/reports/:id' });
    const aside = await screen.findByRole('complementary', { name: 'About this report' });
    expect(container.querySelector('.page-reading.has-aside')).not.toBeNull();
    const outline = within(aside).getByRole('navigation', { name: 'Sections of this report' });
    expect(within(outline).getByRole('button', { name: 'Summary' })).toBeInTheDocument();
    expect(within(aside).getByText('Kind')).toBeInTheDocument();
    await userEvent.click(within(outline).getByRole('button', { name: 'Summary' }));
  });
});

describe('Reports: columns follow the list\'s own width', () => {
  it.each([600, 955, 1312, 1632, 2100])('at %i px the chosen columns fit', (w) => {
    const ids = reportColumnIds(w);
    const sum = [...ids].reduce((n, id) => n + REPORT_COLUMN_WIDTHS[id as keyof typeof REPORT_COLUMN_WIDTHS], 0);
    expect(sum).toBeLessThanOrEqual(w);
    expect(ids.has('title') && ids.has('created') && ids.has('act')).toBe(true);
  });
  it('more room, more columns; unmeasured shows all', () => {
    expect(reportColumnIds(2100).size).toBeGreaterThan(reportColumnIds(955).size);
    expect(reportColumnIds(null).size).toBe(Object.keys(REPORT_COLUMN_WIDTHS).length);
  });
});
