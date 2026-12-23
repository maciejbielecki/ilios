import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { page, remApprovedManual, remProposedManual } from '../../test/fixtures/incidents';
import { decidedRows, ownProposal, withdrawnRow } from '../../test/fixtures/approvals';
import { hostOrder, hostRemediation } from '../../test/fixtures/hostActions';
import ApprovalsPage from './ApprovalsPage';

const SETTINGS = { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72 } };

function routes(opts: { proposed?: unknown[]; approved?: unknown[]; decided?: unknown[] } = {}): MockRoute[] {
  return [
    SETTINGS,
    {
      path: '/remediations',
      body: (req: { query: URLSearchParams }) => {
        const s = req.query.get('status');
        if (s === 'proposed') return page(opts.proposed ?? [remProposedManual]);
        if (s === 'approved') return page(opts.approved ?? [remApprovedManual]);
        return page(opts.decided ?? decidedRows);
      },
    },
  ];
}

describe('Approvals page', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('lists proposals and manual tasks with counts, incident links and actions', async () => {
    mockServer(routes(), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    const waiting = (await screen.findByText('Waiting for approval')).closest('section')!;
    expect(await within(waiting).findByRole('link', { name: 'INC-000001' })).toHaveAttribute('href', expect.stringContaining('/incidents/'));
    expect(within(waiting).getByRole('button', { name: 'Approve' })).toBeInTheDocument();
    expect(within(waiting).getByText('1')).toBeInTheDocument();
    const tasks = screen.getByText('Manual tasks to complete').closest('section')!;
    expect(await within(tasks).findByRole('button', { name: 'Record outcome' })).toBeInTheDocument();
  });

  it('hides the decision buttons without remediation:approve and says why', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<ApprovalsPage />);
    expect(await screen.findByText('Needs remediation:approve')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Record outcome' })).toBeInTheDocument();
  });

  it('viewers can read the queues but not act', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ApprovalsPage />);
    expect(await screen.findByText('Needs remediation:approve')).toBeInTheDocument();
    expect(screen.getByText('Needs remediation:propose')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Record outcome' })).not.toBeInTheDocument();
  });

  it("an approver cannot approve their own proposal under the four-eyes rule", async () => {
    mockServer(routes({ proposed: [ownProposal] }), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    const approve = await screen.findByRole('button', { name: 'Approve' });
    await vi.waitFor(() => expect(approve).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Withdraw' })).toBeInTheDocument();
  });

  it('shows one plain empty state when nothing is waiting', async () => {
    mockServer(routes({ proposed: [], approved: [] }), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    expect(await screen.findByText('Nothing is waiting for a decision.')).toBeInTheDocument();
    expect(screen.queryByText('Waiting for approval')).not.toBeInTheDocument();
  });

  it('keeps recently decided collapsed and lists them on demand without open tasks', async () => {
    const { calls } = mockServer(routes(), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    const toggle = await screen.findByRole('button', { name: /Recently decided/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(toggle);
    expect(await screen.findByText('mark_false_positive')).toBeInTheDocument();
    const decidedCalls = calls.filter((c) => c.path === '/remediations' && !['proposed', 'approved'].includes(c.query.get('status') ?? ''));
    expect(decidedCalls).toHaveLength(1);
    expect(decidedCalls[0]!.query.get('status')).toContain('rejected');
  });
  it('lists an approved order that the computer has not answered yet, with its state in words', async () => {
    const { calls } = mockServer(routes({ decided: [hostRemediation({ status: 'executing', order: hostOrder('waiting') })] }), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    await userEvent.click(await screen.findByRole('button', { name: /Recently decided/ }));
    expect(await screen.findByText('Waiting for the computer')).toBeInTheDocument();
    expect(screen.getByText(/The computer gets the order with its next report/)).toBeInTheDocument();
    expect(calls.some((c) => c.query.get('status')?.split(',').includes('executing'))).toBe(true);
  });
  it('lists a withdrawn proposal as "Withdrawn", not as rejected', async () => {
    mockServer(routes({ decided: [withdrawnRow] }), { role: 'admin' });
    renderPage(<ApprovalsPage />);
    await userEvent.click(await screen.findByRole('button', { name: /Recently decided/ }));
    expect(await screen.findByText('Withdrawn')).toBeInTheDocument();
    expect(screen.queryByText('Rejected')).not.toBeInTheDocument();
  });
});
