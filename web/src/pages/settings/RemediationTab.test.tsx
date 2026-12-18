import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { page, remApprovedManual, remCatalog, remPolicies, remProposedManual } from '../../test/fixtures/incidents';
import { RemediationTab } from './RemediationTab';

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/remediation/catalog', body: remCatalog },
    { path: '/remediation/policies', body: remPolicies },
    {
      path: '/remediations',
      body: (req: { query: URLSearchParams }) => page(req.query.get('status') === 'approved' ? [remApprovedManual] : [remProposedManual]),
    },
  ];
}

describe('Settings → Remediation', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('PUTs only the changed policy field; approval is shown as always required', async () => {
    const { calls } = mockServer(
      routes([{ method: 'PUT', path: '/remediation/policies/add_threat_indicator', body: { ...remPolicies.items[0], enabled: true } }]),
      { role: 'admin' },
    );
    renderPage(<RemediationTab />);
    const sw = await screen.findByLabelText('Enabled for add_threat_indicator');
    await userEvent.click(sw);
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.path).toBe('/remediation/policies/add_threat_indicator');
    expect(put.body).toEqual({ enabled: true });
    expect(screen.getAllByText('required').length).toBe(remCatalog.length);
  });

  it('lists pending approvals and open manual tasks with OS, incident and actions', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<RemediationTab />);
    const pending = (await screen.findByText('Pending approvals')).closest('section')!;
    expect(await within(pending).findByText('INC-000001')).toBeInTheDocument();
    expect(within(pending).getByTitle('Windows')).toBeInTheDocument();
    expect(within(pending).getByRole('button', { name: 'Approve' })).toBeInTheDocument();
    const tasks = screen.getByText('Open manual tasks').closest('section')!;
    expect(await within(tasks).findByRole('button', { name: 'Record outcome' })).toBeInTheDocument();
  });

  it('turning the four-eyes rule off asks for confirmation, then PUTs the setting', async () => {
    const { calls } = mockServer(
      routes([
        { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } },
        {
          method: 'PUT',
          path: '/settings/remediation.require_distinct_approver',
          body: { key: 'remediation.require_distinct_approver', value: false },
        },
      ]),
      { role: 'admin' },
    );
    renderPage(<RemediationTab />);
    const sw = await screen.findByRole('switch', { name: 'Require a different approver (four-eyes rule)' });
    expect(sw).toHaveAttribute('aria-checked', 'true');
    await userEvent.click(sw);
    const dialog = await screen.findByRole('dialog', { name: 'Turn the four-eyes rule off?' });
    expect(dialog).toHaveTextContent(/A single person will be able to propose and approve a remediation/);
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Turn off' }));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.path).toBe('/settings/remediation.require_distinct_approver');
    expect(put.body).toEqual({ value: false });
  });

  it('operators (no settings:write, no remediation:approve) see read-only policies and no approve buttons', async () => {
    mockServer(routes([{ path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } }]), { role: 'operator' });
    renderPage(<RemediationTab />);
    expect(await screen.findByRole('switch', { name: 'Require a different approver (four-eyes rule)' })).toBeDisabled();
    expect(screen.getByText(/Changing this rule requires settings:write/)).toBeInTheDocument();
    expect(await screen.findByLabelText('Enabled for block_ip')).toBeDisabled();
    expect(screen.getByText(/Changing policies requires settings:write/)).toBeInTheDocument();
    expect((await screen.findAllByText('Needs remediation:approve')).length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });
});
