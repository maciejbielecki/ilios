import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { installLayout } from '../../test/layout';
import { incidentDetail, page, remProposedManual } from '../../test/fixtures/incidents';
import { ownProposal } from '../../test/fixtures/approvals';
import ApprovalsPage from './ApprovalsPage';

let layout: ReturnType<typeof installLayout> | undefined;
afterEach(() => {
  layout?.restore();
  layout = undefined;
  vi.unstubAllGlobals();
  localStorage.clear();
});

const routes = (): MockRoute[] => [
  { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } },
  { path: '/remediations', body: (req: { query: URLSearchParams }) => (req.query.get('status') === 'proposed' ? page([remProposedManual]) : page([])) },
  { path: `/incidents/${remProposedManual.incident_id}`, body: incidentDetail },
  { path: `/incidents/${remProposedManual.incident_id}/timeline`, body: page([]) },
  { path: `/incidents/${remProposedManual.incident_id}/remediations`, body: page([remProposedManual]) },
];
const render = () => renderPage(<main id="main"><ApprovalsPage /></main>);

describe('Approvals: explanation, sentence, side pane', () => {
  it('says what is true for this user: their own proposal waits for another administrator', async () => {
    mockServer([...routes().filter((r) => r.path !== '/remediations'), { path: '/remediations', body: (req: { query: URLSearchParams }) => (req.query.get('status') === 'proposed' ? page([ownProposal]) : page([])) }], { role: 'admin' });
    render();
    expect(await screen.findByText('1 action you proposed waits for another administrator.')).toBeInTheDocument();
    expect(screen.queryByText(/waits for your decision/)).not.toBeInTheDocument();
  });

  it('as the proposer, "You decide" is not marked as needing attention even when manual tasks wait', async () => {
    const task = { ...remProposedManual, id: 'task-1', status: 'approved', executor: 'manual' };
    const byStatus = (req: { query: URLSearchParams }) => (req.query.get('status') === 'proposed' ? page([ownProposal]) : req.query.get('status') === 'approved' ? page([task]) : page([]));
    mockServer([...routes().filter((r) => r.path !== '/remediations'), { path: '/remediations', body: byStatus }], { role: 'admin' });
    render();
    await screen.findByText(/for another administrator\./);
    const node = screen.getByText('You decide').closest('.flow-node')!;
    expect(node.className).not.toMatch(/tone-warn/);
    expect(within(node as HTMLElement).getByText(/another administrator approves or rejects/)).toBeInTheDocument();
  });

  it('keeps the selected action in the address, and does not link the pane to the page itself', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    const { router } = render();
    await userEvent.click((await screen.findByText(/^Block 198\.51\.100\.77/)).closest('tr')!);
    await screen.findByRole('complementary', { name: 'Block IP address' });
    expect(router.state.location.search).toContain(`selected=${remProposedManual.id}`);
    expect(screen.queryByRole('link', { name: 'Open approvals' })).not.toBeInTheDocument();
  });

  it('opens with the pipeline guide and one sentence saying what waits for you', async () => {
    mockServer(routes(), { role: 'admin' });
    render();
    expect(await screen.findByText(/1 action waits for your decision; the oldest for /)).toBeInTheDocument();
    const guide = screen.getByRole('heading', { name: 'How approvals work' }).closest('section')!;
    expect(within(guide).getByText('Policy check')).toBeInTheDocument();
    expect(within(guide).getByText('by the server, by the agent on the computer or by you')).toBeInTheDocument();
    await userEvent.click(within(guide).getByRole('button', { name: 'Got it' }));
    expect(screen.getByRole('button', { name: 'How this works' })).toBeInTheDocument();
  });

  it('shows each queued action as a sentence, with the raw parameters behind a disclosure', async () => {
    mockServer(routes(), { role: 'admin' });
    render();
    expect(await screen.findByText('Block 198.51.100.77 (inbound) on win-e2e, proposed by a user for INC-000001')).toBeInTheDocument();
    const details = document.querySelector('details.approval-params') as HTMLDetailsElement;
    expect(details.open).toBe(false);
    expect(within(details).getByText('block_ip')).toBeInTheDocument();
  });

  it('on a wide screen the selected action shows its incident beside the queue', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    render();
    const row = (await screen.findByText(/^Block 198\.51\.100\.77/)).closest('tr')!;
    await userEvent.click(row);
    const pane = await screen.findByRole('complementary', { name: 'Block IP address' });
    expect(await within(pane).findByText(/Medium severity incident on WIN-HOST-01/)).toBeInTheDocument();
    expect(within(pane).getByRole('link', { name: 'Open INC-000001' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('below the docking width a row opens the details dialog as before', async () => {
    layout = installLayout(1000);
    mockServer(routes(), { role: 'admin' });
    render();
    await userEvent.click((await screen.findByText(/^Block 198\.51\.100\.77/)).closest('tr')!);
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });
});
