import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import { IndicatorsPanel } from './IndicatorsPanel';
import { VulnerabilitiesPanel } from './VulnerabilitiesPanel';

describe('Threat indicators', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('bulk-imports and shows the per-line results', async () => {
    const { calls } = mockServer([
      { path: '/threat-indicators', body: fx.indicators },
      { method: 'POST', path: '/threat-indicators/import', body: fx.indicatorImport },
    ]);
    renderPage(<IndicatorsPanel />);
    expect(await screen.findByText('fi-b.example.invalid')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Bulk import/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/Source \/ list name/), 'fi-b-feed');
    fireEvent.change(within(dialog).getByLabelText(/^Values/), {
      target: { value: '# fi-b test list\n192.0.2.10\n192.0.2.11\nnot-an-ip\n192.0.2.10\n\n198.51.100.7' },
    });
    await userEvent.click(within(dialog).getByRole('button', { name: /Import 5 values/ }));
    const result = await within(dialog).findByLabelText('Import result');
    expect(within(result).getByText('not-an-ip')).toBeInTheDocument();
    expect(within(result).getByText('invalid IP address')).toBeInTheDocument();
    expect(within(result).getByText('repeated in this import')).toBeInTheDocument();
    // imported lines are hidden until "All lines" is chosen
    expect(within(result).queryByText('198.51.100.7')).not.toBeInTheDocument();
    const body = calls.find((c) => c.path === '/threat-indicators/import')?.body as Record<string, unknown>;
    expect(body).toMatchObject({ kind: 'ip', source: 'fi-b-feed', severity: 'high' });
    expect(String(body.values)).toContain('not-an-ip');
  });

  it('sends list filters to the server', async () => {
    const { calls } = mockServer([{ path: '/threat-indicators', body: fx.indicators }]);
    renderPage(<IndicatorsPanel />);
    await screen.findByText('fi-b.example.invalid');
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'domain');
    await waitFor(() => expect(calls.some((c) => c.path === '/threat-indicators' && c.query.get('kind') === 'domain')).toBe(true));
  });

  it('hides import and add for a viewer', async () => {
    mockServer([{ path: '/threat-indicators', body: fx.indicators }], { role: 'viewer' });
    renderPage(<IndicatorsPanel />);
    await screen.findByText('fi-b.example.invalid');
    expect(screen.queryByRole('button', { name: /Bulk import/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add indicator/ })).not.toBeInTheDocument();
  });
});

describe('Vulnerabilities', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows findings with the agent OS and changes a status', async () => {
    const id = fx.findings.items[0]?.id ?? '';
    const { calls } = mockServer([
      { path: '/vulnerabilities/findings', body: fx.findings },
      { path: '/vulnerabilities/advisories', body: fx.advisories },
      { path: '/agents', body: fx.agents },
      { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
      { method: 'PATCH', path: `/vulnerabilities/findings/${id}`, body: { id, status: 'accepted' } },
    ]);
    renderPage(<VulnerabilitiesPanel />);
    // once in findings, once in advisories (with its open-finding count)
    await waitFor(() => expect(screen.getAllByText('FI-B-TEST-0001')).toHaveLength(2));
    expect(screen.getByRole('link', { name: 'win-e2e' })).toBeInTheDocument();
    expect(screen.getAllByTitle('Windows').length).toBeGreaterThan(0);
    await userEvent.selectOptions(screen.getByRole('combobox', { name: /Status of FI-B-TEST-0001/ }), 'accepted');
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ status: 'accepted' }));
  });

  it('reports rejected OSV entries', async () => {
    mockServer([
      { path: '/vulnerabilities/findings', body: { items: [], total: 0, limit: 500, offset: 0 } },
      { path: '/vulnerabilities/advisories', body: fx.advisories },
      { method: 'POST', path: '/vulnerabilities/advisories/import', body: { errors: [{ index: 1, message: 'invalid OSV JSON: missing field `id`' }], findings_created: 1, imported: 1 } },
    ]);
    renderPage(<VulnerabilitiesPanel />);
    await userEvent.click(await screen.findByRole('button', { name: /Import OSV/ }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('OSV JSON'), { target: { value: '[{"id":"X","affected":[]},{"summary":"no id"}]' } });
    await userEvent.click(within(dialog).getByRole('button', { name: /^Import$/ }));
    expect(await within(dialog).findByText(/missing field `id`/)).toBeInTheDocument();
    expect(within(dialog).getByText('entry 2')).toBeInTheDocument();
  });
});
