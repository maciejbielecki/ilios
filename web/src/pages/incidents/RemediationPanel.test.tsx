import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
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
import { RemediationPanel } from './RemediationPanel';

const UUID = incidentDetail.id;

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
});
