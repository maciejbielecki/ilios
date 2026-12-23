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

  it('no longer lists the queues; shows the waiting count with a link to Approvals', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<RemediationTab />);
    expect(await screen.findByText(/1 waiting for approval/)).toBeInTheDocument();
    expect(screen.getByText(/1 manual task to complete/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open Approvals' })).toHaveAttribute('href', '/approvals');
    expect(screen.queryByText('Pending approvals')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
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

  it('operators (no settings:write, no remediation:approve) see read-only policies', async () => {
    mockServer(routes([{ path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } }]), { role: 'operator' });
    renderPage(<RemediationTab />);
    expect(await screen.findByRole('switch', { name: 'Require a different approver (four-eyes rule)' })).toBeDisabled();
    expect(screen.getByText(/Changing this rule requires settings:write/)).toBeInTheDocument();
    expect(await screen.findByLabelText('Enabled for block_ip')).toBeDisabled();
    expect(screen.getByText(/Only administrators can change these policies/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('a read-only user cannot toggle the four-eyes rule or any policy switch', async () => {
    const { calls } = mockServer(routes([{ path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } }]), { role: 'operator' });
    renderPage(<RemediationTab />);
    const fourEyes = await screen.findByRole('switch', { name: 'Require a different approver (four-eyes rule)' });
    expect(fourEyes).toBeDisabled();
    expect(fourEyes.closest('[aria-disabled="true"]')).not.toBeNull();
    for (const a of ['block_ip', 'add_threat_indicator', 'mark_false_positive']) {
      expect(await screen.findByLabelText(`Enabled for ${a}`)).toBeDisabled();
      const ai = screen.getByLabelText(`AI may propose ${a}`);
      expect(ai).toBeDisabled();
      expect(ai.closest('[aria-disabled="true"]')).not.toBeNull();
    }
    await userEvent.click(fourEyes);
    await userEvent.click(screen.getByLabelText('AI may propose block_ip'));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('the AI switch of a disabled action reads as inactive, with a note, and keeps the stored value', async () => {
    const { calls } = mockServer(routes(), { role: 'admin' });
    renderPage(<RemediationTab />);
    // stored: disabled action with allow_ai_proposal = true
    const off = await screen.findByLabelText('AI may propose add_threat_indicator');
    expect(off).toBeDisabled();
    expect(off).toHaveAttribute('aria-checked', 'false');
    const row = off.closest('tr')!;
    expect(within(row).getByText(/Applies once the action is enabled/)).toBeInTheDocument();
    // an enabled action stays active
    const on = screen.getByLabelText('AI may propose block_ip');
    expect(on).toBeEnabled();
    expect(on).toHaveAttribute('aria-checked', 'true');
    expect(within(on.closest('tr')!).queryByText(/Applies once/)).not.toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
  });

  it('switches the host actions with a confirmation and explains the three locks', async () => {
    const { calls } = mockServer(
      routes([
        { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72, host_actions: false } },
        { method: 'PUT', path: '/settings/remediation.host_actions', body: {} },
      ]),
      { role: 'admin' },
    );
    renderPage(<RemediationTab />);
    const sw = await screen.findByLabelText('Let agents act on their computers');
    expect(sw).not.toBeChecked();
    expect(screen.getByText(/Three locks protect the computers.*agent\.toml on each computer.*the approval of every single action/)).toBeInTheDocument();
    await userEvent.click(sw);
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Turn on' }));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.path).toBe('/settings/remediation.host_actions');
    expect(put.body).toEqual({ value: true });
  });

  it('shows no switch for host actions on a server that has none, and a read-only one without the right', async () => {
    mockServer(routes([{ path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } }]), { role: 'admin' });
    const a = renderPage(<RemediationTab />);
    await screen.findByLabelText('Require a different approver (four-eyes rule)');
    expect(screen.queryByLabelText('Let agents act on their computers')).not.toBeInTheDocument();
    a.unmount();
    mockServer(routes([{ path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72, host_actions: true } }]), { role: 'viewer' });
    renderPage(<RemediationTab />);
    expect(await screen.findByLabelText('Let agents act on their computers')).toBeDisabled();
  });

  it('offers no AI switch for an action of an agent', async () => {
    const entry = { ...remCatalog[0]!, action_type: 'agent_isolate_host', label: 'Isolate host (by the agent)', executor: 'agent' as const };
    const policy = { ...remPolicies.items[0]!, action_type: 'agent_isolate_host', enabled: true, allow_ai_proposal: false };
    mockServer([{ path: '/remediation/catalog', body: [entry] }, { path: '/remediation/policies', body: page([policy]) }, { path: '/remediations', body: page([]) }], { role: 'admin' });
    renderPage(<RemediationTab />);
    expect(await screen.findByLabelText('Enabled for agent_isolate_host')).toBeInTheDocument();
    expect(screen.queryByLabelText('AI may propose agent_isolate_host')).not.toBeInTheDocument();
    expect(screen.getByText('never')).toBeInTheDocument();
    expect(screen.getByText('agent on the computer')).toBeInTheDocument();
  });
});
