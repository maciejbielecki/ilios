import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent } from '../../api/types';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import { apiError, mockServer, renderPage } from '../../test/harness';
import AgentDetailPage from './AgentDetailPage';
import AgentsPage from './AgentsPage';

const base = { ...(agentJson as unknown as Agent), status: 'active' as const };
const SWITCH = 'Often switched off (for example a laptop)';
const page = () => renderPage(<AgentDetailPage />, { url: `/agents/${base.id}`, routePath: '/agents/:id' });

/** A server that remembers the switch. */
function server(agent: Agent, role: 'operator' | 'viewer' = 'operator') {
  let now = agent;
  return mockServer(
    [
      { path: `/agents/${agent.id}`, body: () => now },
      { method: 'PATCH', path: `/agents/${agent.id}`, body: (r: { body: unknown }) => (now = { ...now, ...(r.body as Partial<Agent>) }) },
    ],
    { role },
  );
}

describe('A computer that is often switched off', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('is marked with a switch that says what it does, and unmarked again', async () => {
    const { calls } = server({ ...base, online: true, often_off: false });
    page();
    const sw = await screen.findByRole('switch', { name: SWITCH });
    expect(sw).toHaveAccessibleDescription(/no notification is sent when this computer goes offline or comes back/);
    await userEvent.click(sw);
    await waitFor(() => expect(screen.getByRole('switch', { name: SWITCH })).toBeChecked());
    expect(screen.getByText('Often off')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('switch', { name: SWITCH })).toBeEnabled());
    await userEvent.click(screen.getByRole('switch', { name: SWITCH }));
    await waitFor(() => expect(screen.queryByText('Often off')).not.toBeInTheDocument());
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.body)).toEqual([{ often_off: true }, { often_off: false }]);
  });

  it('is offered where the page says that the computer is silent', async () => {
    const { calls } = server({ ...base, online: false, often_off: false });
    page();
    await userEvent.click(await screen.findByRole('button', { name: 'Mark as often switched off' }));
    expect(await screen.findByText(/That is nothing unusual: this computer is marked as often switched off/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Mark as often switched off' })).not.toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ often_off: true });
  });

  it('keeps the switch as it was and says why when the server refuses', async () => {
    mockServer([
      { path: `/agents/${base.id}`, body: { ...base, online: true, often_off: false } },
      { method: 'PATCH', path: `/agents/${base.id}`, status: 409, body: apiError('agent_revoked', 'the agent is revoked') },
    ]);
    page();
    await userEvent.click(await screen.findByRole('switch', { name: SWITCH }));
    expect(await screen.findByText('the agent is revoked')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: SWITCH })).not.toBeChecked();
  });

  it('shows a viewer the mark, but nothing to change', async () => {
    server({ ...base, online: false, often_off: true }, 'viewer');
    page();
    expect(await screen.findByText('Often off')).toBeInTheDocument();
    expect(screen.queryByRole('switch', { name: SWITCH })).not.toBeInTheDocument();
  });

  it('carries the mark in the list', async () => {
    const row = (id: string, often_off: boolean) => ({ ...base, id, name: id, hostname: id, machine_id: id, often_off });
    mockServer([
      { path: '/agents', body: { items: [row('laptop', true), row('server', false)], total: 2, limit: 500, offset: 0 } },
      { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
    ]);
    renderPage(<AgentsPage />, { url: '/agents' });
    const laptop = (await screen.findByText('laptop')).closest('tr')!;
    expect(within(laptop).getByText('Often off')).toBeInTheDocument();
    expect(within(screen.getByText('server').closest('tr')!).queryByText('Often off')).not.toBeInTheDocument();
  });
});
