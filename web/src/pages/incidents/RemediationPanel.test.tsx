import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage } from '../../test/harness';
import {
  incidentDetail,
  page,
  remApprovedManual,
  remBlocked,
  remCatalog,
  remPolicies,
  remProposedManual,
  remServerSucceeded,
} from '../../test/fixtures/incidents';
import { ManualInstructions, RemediationPanel } from './RemediationPanel';

const UUID = incidentDetail.id;
/** The harness user's id (see test/harness.tsx). */
const ME = '00000000-0000-0000-0000-0000000000aa';

describe('RemediationPanel', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('approves a proposal with POST /remediations/{id}/approve', async () => {
    const { calls } = mockServer(
      [
        { path: `/incidents/${UUID}/remediations`, body: page([remProposedManual, remBlocked, remServerSucceeded]) },
        { method: 'POST', path: `/remediations/${remProposedManual.id}/approve`, body: remApprovedManual },
      ],
      { role: 'admin' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/creates an operator task with instructions/)).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText('Note'), 'go');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(post.path).toBe(`/remediations/${remProposedManual.id}/approve`);
    expect(post.body).toEqual({ note: 'go' });
  });

  it('records the outcome of an approved manual task and shows its instructions', async () => {
    const { calls } = mockServer(
      [
        { path: `/incidents/${UUID}/remediations`, body: page([remApprovedManual]) },
        { method: 'POST', path: `/remediations/${remApprovedManual.id}/result`, body: { ...remApprovedManual, status: 'succeeded' } },
      ],
      { role: 'analyst' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    expect(await screen.findByText('Task pending')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Record outcome' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/New-NetFirewallRule/)).toBeInTheDocument();
    expect(within(dialog).getByTitle('Windows')).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/^Note/), 'rule added');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Record outcome' }));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(post.path).toBe(`/remediations/${remApprovedManual.id}/result`);
    expect(post.body).toEqual({ status: 'succeeded', note: 'rule added' });
  });

  it('analysts cannot approve; blocked proposals show the policy reason', async () => {
    mockServer([{ path: `/incidents/${UUID}/remediations`, body: page([remProposedManual, remBlocked]) }], { role: 'analyst' });
    renderPage(<RemediationPanel incident={incidentDetail} />);
    expect(await screen.findByText('Awaiting approval')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByText('Add threat indicator'));
    expect(await screen.findByText('the action is disabled by policy')).toBeInTheDocument();
  });

  it('shows a 409 refusal of an approval in the dialog', async () => {
    mockServer(
      [
        { path: `/incidents/${UUID}/remediations`, body: page([remProposedManual]) },
        { method: 'POST', path: `/remediations/${remProposedManual.id}/approve`, status: 409, body: apiError('expired', 'the proposal has expired') },
      ],
      { role: 'admin' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('the proposal has expired');
  });

  it('four-eyes: the proposer cannot approve their own proposal and may withdraw it', async () => {
    const own = { ...remProposedManual, proposed_by_type: 'user', proposed_by: ME };
    const { calls } = mockServer(
      [
        { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } },
        { path: `/incidents/${UUID}/remediations`, body: page([own]) },
        { method: 'POST', path: `/remediations/${own.id}/reject`, body: { ...own, status: 'rejected' } },
      ],
      { role: 'admin' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    const approve = await screen.findByRole('button', { name: 'Approve' });
    await vi.waitFor(() => expect(approve).toBeDisabled());
    expect(screen.getByText(/You proposed this\. Another approver is needed/)).toBeVisible();
    expect(approve).toHaveAccessibleDescription(/Another approver is needed/);
    expect(screen.getByRole('link', { name: 'Settings → Remediation' })).toHaveAttribute('href', '/settings?tab=remediation');
    await userEvent.click(screen.getByRole('button', { name: 'Withdraw' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Withdraw' }));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(post.path).toBe(`/remediations/${own.id}/reject`);
  });

  it('four-eyes off: the proposer may approve their own proposal', async () => {
    const own = { ...remProposedManual, proposed_by_type: 'user', proposed_by: ME };
    mockServer(
      [
        { path: '/remediation/settings', body: { require_distinct_approver: false, proposal_expiry_hours: 72 } },
        { path: `/incidents/${UUID}/remediations`, body: page([own]) },
      ],
      { role: 'admin' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    expect(await screen.findByRole('button', { name: 'Approve' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeInTheDocument();
    expect(screen.queryByText(/You proposed this/)).not.toBeInTheDocument();
  });

  it('shows the 409 self_approval_forbidden refusal with the setting name', async () => {
    mockServer(
      [
        { path: `/incidents/${UUID}/remediations`, body: page([remProposedManual]) },
        {
          method: 'POST',
          path: `/remediations/${remProposedManual.id}/approve`,
          status: 409,
          body: apiError('self_approval_forbidden', 'you proposed this action; another user must approve it', {
            setting: 'remediation.require_distinct_approver',
          }),
        },
      ],
      { role: 'admin' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('Another approver is needed.');
    expect(alert).toHaveTextContent('remediation.require_distinct_approver');
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled();
  });

  it('offers only actions allowed by policy and sends agent_id only for agent actions', async () => {
    const { calls } = mockServer(
      [
        { path: `/incidents/${UUID}/remediations`, body: page([]) },
        { path: '/remediation/catalog', body: remCatalog },
        { path: '/remediation/policies', body: remPolicies },
        { path: '/agents', body: page([]) },
        { method: 'POST', path: `/incidents/${UUID}/remediations`, status: 201, body: remProposedManual },
      ],
      { role: 'analyst' },
    );
    renderPage(<RemediationPanel incident={incidentDetail} />);
    await userEvent.click(await screen.findByRole('button', { name: /Propose action/ }));
    const dialog = await screen.findByRole('dialog');
    const select = await within(dialog).findByLabelText(/^Action/);
    const opt = (v: string) => within(select).getByRole('option', { name: new RegExp(v) }) as HTMLOptionElement;
    expect(opt('Add threat indicator').disabled).toBe(true);
    expect(opt('Add threat indicator').textContent).toContain('disabled by policy');
    expect(opt('Block IP address').disabled).toBe(false);
    await userEvent.selectOptions(select, 'block_ip');
    await userEvent.type(within(dialog).getByLabelText(/^ip/i), '198.51.100.77');
    await userEvent.type(within(dialog).getByLabelText(/^Rationale/), 'c2 address');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Propose' }));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(post.body).toMatchObject({
      action_type: 'block_ip',
      agent_id: incidentDetail.agent_id,
      params: { ip: '198.51.100.77' },
      rationale: 'c2 address',
    });
  });
  it('shows only the steps for the target OS, without the API call', async () => {
    mockServer([{ path: `/incidents/${UUID}/remediations`, body: page([remApprovedManual]) }], { role: 'analyst' });
    renderPage(<RemediationPanel incident={incidentDetail} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Record outcome' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/New-NetFirewallRule/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/POST \/api\/v1/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/alternatives/)).not.toBeInTheDocument();
    // the API call is available, closed, for automation
    await userEvent.click(within(dialog).getByRole('button', { name: /For automation/ }));
    expect(within(dialog).getByText(/POST \/api\/v1\/remediations\//)).toBeInTheDocument();
  });

  it('labels both OS variants as alternatives when the target is unknown', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: { ...remApprovedManual.result, instructions: { linux: ['Run: iptables -A INPUT -s 198.51.100.77 -j DROP'], windows: ['Run: New-NetFirewallRule'] } },
    };
    mockServer([{ path: `/incidents/${UUID}/remediations`, body: page([unknown]) }], { role: 'analyst' });
    renderPage(<RemediationPanel incident={{ ...incidentDetail, os_family: null }} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Record outcome' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/These are alternatives/)).toBeInTheDocument();
    expect(within(dialog).getByText(/iptables/)).toBeInTheDocument();
    expect(within(dialog).getByText(/New-NetFirewallRule/)).toBeInTheDocument();
  });

  it('without an agent target, shows only the steps for the incident\'s OS', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: { ...remApprovedManual.result, instructions: { linux: ['Run: iptables -A INPUT -s 198.51.100.77 -j DROP'], windows: ['Run: New-NetFirewallRule'] } },
    };
    mockServer([{ path: `/incidents/${UUID}/remediations`, body: page([unknown]) }], { role: 'analyst' });
    renderPage(<RemediationPanel incident={{ ...incidentDetail, os_family: 'windows' }} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Record outcome' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/New-NetFirewallRule/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/iptables/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/not known/)).not.toBeInTheDocument();
  });

  it('on the Approvals page the incident of the row supplies the OS when the dialog opens', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: { ...remApprovedManual.result, instructions: { linux: ['Run: iptables -A INPUT -s 198.51.100.77 -j DROP'], windows: ['Run: New-NetFirewallRule'] } },
    };
    const { calls } = mockServer([{ path: `/incidents/${UUID}`, body: { ...incidentDetail, os_family: 'linux' } }], { role: 'analyst' });
    renderPage(<ManualInstructions r={{ ...unknown, incident_id: UUID }} />);
    expect(await screen.findByText(/iptables/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/New-NetFirewallRule/)).not.toBeInTheDocument());
    expect(calls.filter((c) => c.path === `/incidents/${UUID}`)).toHaveLength(1);
  });

  it('shows a placeholder, never both variants, while the incident\'s OS is being looked up', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: { ...remApprovedManual.result, instructions: { linux: ['Run: iptables -A INPUT -s 198.51.100.77 -j DROP'], windows: ['Run: New-NetFirewallRule'] } },
    };
    mockServer([{ path: `/incidents/${UUID}`, body: { ...incidentDetail, os_family: 'windows' } }], { role: 'analyst' });
    // hold the incident request back so the pending state can be looked at
    const served = globalThis.fetch;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.includes(`/incidents/${UUID}`)) await gate;
      return served(input, init);
    });
    renderPage(<ManualInstructions r={{ ...unknown, incident_id: UUID }} />);
    expect(await screen.findByText(/Looking up the operating system/)).toBeInTheDocument();
    expect(screen.getByRole('status')).toBeInTheDocument();
    // neither OS's steps and no "alternatives" wording while it is pending
    expect(screen.queryByText(/iptables/)).not.toBeInTheDocument();
    expect(screen.queryByText(/New-NetFirewallRule/)).not.toBeInTheDocument();
    expect(screen.queryByText(/These are alternatives/)).not.toBeInTheDocument();
    release();
    expect(await screen.findByText(/New-NetFirewallRule/)).toBeInTheDocument();
    expect(screen.queryByText(/iptables/)).not.toBeInTheDocument();
    expect(screen.queryByText(/Looking up/)).not.toBeInTheDocument();
  });

  it('offers both alternatives once the lookup shows that the incident has no OS', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: { ...remApprovedManual.result, instructions: { linux: ['Run: iptables -A INPUT -s 198.51.100.77 -j DROP'], windows: ['Run: New-NetFirewallRule'] } },
    };
    mockServer([{ path: `/incidents/${UUID}`, body: { ...incidentDetail, os_family: null } }], { role: 'analyst' });
    renderPage(<ManualInstructions r={{ ...unknown, incident_id: UUID }} />);
    expect(await screen.findByText(/These are alternatives/)).toBeInTheDocument();
    expect(screen.getByText(/iptables/)).toBeInTheDocument();
    expect(screen.getByText(/New-NetFirewallRule/)).toBeInTheDocument();
  });

  it('names the host in the target line instead of "the affected host"', async () => {
    const unknown = {
      ...remApprovedManual,
      os_family: null,
      result: {
        ...remApprovedManual.result,
        instructions: {
          linux: ['Target host: the affected host (linux). Perform these steps yourself.'],
          windows: ['Target host: the affected host (windows). Perform these steps yourself.'],
        },
      },
    };
    mockServer([{ path: `/incidents/${UUID}`, body: { ...incidentDetail, os_family: 'windows', host: 'DESKTOP-AB12CD' } }], { role: 'analyst' });
    renderPage(<ManualInstructions r={{ ...unknown, incident_id: UUID }} />);
    expect(await screen.findByText(/Target host: DESKTOP-AB12CD \(Windows\)\./)).toBeInTheDocument();
    expect(screen.queryByText(/the affected host/)).not.toBeInTheDocument();
  });

  it('keeps decided-only remediation behind a history toggle', async () => {
    mockServer([{ path: `/incidents/${UUID}/remediations`, body: page([remServerSucceeded]) }], { role: 'analyst' });
    renderPage(<RemediationPanel incident={incidentDetail} />);
    const toggle = await screen.findByRole('button', { name: /Show remediation history \(1\)/ });
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    await userEvent.click(toggle);
    expect(await screen.findByRole('table')).toBeInTheDocument();
  });
});
