import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import detail from '../../test/fixtures/agents/agent-detail.json';
import systems from '../../test/fixtures/agents/systems.json';
import AgentsPage from './AgentsPage';

const agent = (id: string, x: Record<string, unknown> = {}) => ({ ...detail, id, name: id, hostname: id.toUpperCase(), machine_id: `m-${id}`, ...x });
const agents = [agent('web-01'), agent('web-02'), agent('old-03', { status: 'revoked', online: false })];
const list = (total = agents.length) => ({ items: agents, total, limit: 500, offset: 0 });
const routes = (extra: MockRoute[] = [], total?: number): MockRoute[] => [...extra, { path: '/agents', body: list(total) }, { path: '/systems', body: systems }];

const tick = async (name: string) => userEvent.click(await screen.findByRole('checkbox', { name: `Select ${name}` }));

describe('AgentsPage: several agents at once', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('moves the ticked agents after a confirmation, leaves out revoked ones, and reports on each', async () => {
    const { calls } = mockServer(
      routes([
        { method: 'PATCH', path: '/agents/web-01', body: {} },
        { method: 'PATCH', path: '/agents/web-02', status: 409, body: apiError('conflict', 'the agent was changed') },
      ]),
      { role: 'operator' },
    );
    const { router } = renderPage(<AgentsPage />, { url: '/agents' });
    await tick('web-01');
    await tick('web-02');
    await tick('old-03');
    expect(router.state.location.pathname).toBe('/agents'); // ticking does not open the row
    await userEvent.click(within(screen.getByRole('region', { name: 'Actions for the selected rows' })).getByRole('button', { name: 'Move to a system…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Move agents: 2' });
    expect(within(dialog).getByRole('button', { name: 'Move' })).toBeDisabled();
    await waitFor(() => expect(within(dialog).getByRole('option', { name: 'e2e' })).toBeInTheDocument());
    await userEvent.selectOptions(within(dialog).getByRole('combobox'), 'e2e');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Move' }));
    expect(await within(dialog).findByText('Done: 1. Failed: 1.')).toBeInTheDocument();
    expect(within(dialog).getByText(/the agent was changed/).closest('li')).toHaveTextContent('web-02');
    const sent = calls.filter((c) => c.method === 'PATCH');
    expect(sent.map((c) => c.path).sort()).toEqual(['/agents/web-01', '/agents/web-02']);
    expect(sent[0]!.body).toEqual({ system_id: systems.items[0]!.id });
  });

  it.each([
    ['Disable…', 'Disable', '/agents/web-01/disable'],
    ['Revoke…', 'Revoke permanently', '/agents/web-01/revoke'],
  ])('%s asks first', async (open, confirm, path) => {
    const { calls } = mockServer(routes([{ method: 'POST', path, body: {} }]), { role: 'operator' });
    renderPage(<AgentsPage />, { url: '/agents' });
    await tick('web-01');
    await userEvent.click(screen.getByRole('button', { name: open }));
    const dialog = await screen.findByRole('dialog');
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await userEvent.click(within(dialog).getByRole('button', { name: confirm }));
    expect(await within(dialog).findByText('All 1 are done.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.path)).toEqual([path]);
  });

  it('gives a viewer no checkboxes', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<AgentsPage />, { url: '/agents' });
    await screen.findByText('web-01');
    expect(screen.queryByRole('checkbox', { name: /^Select/ })).not.toBeInTheDocument();
  });

  it('pages through more than 500 agents instead of hiding the rest', async () => {
    const { calls } = mockServer(routes([], 1200), { role: 'viewer' });
    renderPage(<AgentsPage />, { url: '/agents' });
    await screen.findByText('web-01');
    expect(screen.getByText(/Search and filters look through all agents/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /next/i }));
    await waitFor(() => expect(calls.some((c) => c.path === '/agents' && c.query.get('offset') === '500')).toBe(true));
  });
});
