import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { whileOrderOpen, type HostResponse } from '../../api/hostActions';
import type { Agent, RemediationAction, Role } from '../../api/types';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import { hostOrder, hostRemediation, hostResponse, isolation, switchedOff } from '../../test/fixtures/hostActions';
import { page } from '../../test/fixtures/incidents';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import AgentDetailPage from './AgentDetailPage';

const agent = { ...(agentJson as unknown as Agent), online: true };
const RESPONSE = `/agents/${agent.id}/response`;

function open(body: HostResponse | (() => HostResponse), o: { role?: Role; rows?: RemediationAction[]; routes?: MockRoute[]; agent?: Agent } = {}) {
  const server = mockServer(
    [
      ...(o.routes ?? []),
      { path: `/agents/${agent.id}`, body: o.agent ?? agent },
      { path: RESPONSE, body: typeof body === 'function' ? () => body() : body },
      { path: '/remediations', body: page(o.rows ?? []) },
      { path: '/remediation/settings', body: { require_distinct_approver: true, proposal_expiry_hours: 72, host_actions: true } },
    ],
    { role: o.role ?? 'admin' },
  );
  renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
  return server;
}
const panel = async () => (await screen.findByText('Isolate this computer, stop a process')).closest('.panel') as HTMLElement;

describe('Host actions on the page of a computer', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('says what is missing and gives the exact lines to copy', async () => {
    open(switchedOff());
    const p = await panel();
    expect(await within(p).findByText(/ILIOS cannot isolate this computer now. Actions of agents on their computers are switched off on this server/)).toBeInTheDocument();
    expect(within(p).queryByRole('button', { name: 'Isolate this computer' })).not.toBeInTheDocument();
    await userEvent.click(within(p).getByRole('button', { name: /What is missing/ }));
    expect(within(p).getByRole('link', { name: 'Settings, Remediation' })).toHaveAttribute('href', '/settings?tab=remediation');
    expect(within(p).getByText('privilege_mode = "separated"')).toBeInTheDocument();
    expect(within(p).getByText(/\[response\]\s+enabled = true\s+actions = \["isolate_host", "release_host", "stop_process"\]/)).toBeInTheDocument();
    // a second [response] keeps the agent from starting: added only where there is none
    expect(within(p).getByText(/Look for a line/)).toHaveTextContent('If there is none, add these lines at the end of the file. If there is one, change the lines below it instead');
    expect(within(p).getByText(/Change the line that starts with/)).toHaveTextContent('If there is none, add it above the first line in square brackets, such as [update].');
    // the check reads the file, so a mistake is found while the agent still runs
    const steps = within(p).getAllByRole('listitem').map((li) => li.textContent ?? '');
    const at = (text: string) => steps.findLastIndex((x) => x.includes(text));
    expect(at('response check')).toBeGreaterThan(at('[response]'));
    expect(at('Restart-Service ilios-agent-helper, ilios-agent')).toBeGreaterThan(at('response check'));
    expect(within(p).getByText('not known yet')).toBeInTheDocument();
  });

  it('changes only the line actions when the section is already there and on', async () => {
    open(hostResponse({ reported: { enabled: true, actions: ['release_host'], unavailable: {} } }, { code: 'host_action_not_allowed', reason: 'x' }));
    const p = await panel();
    await userEvent.click(await within(p).findByRole('button', { name: /What is missing/ }));
    expect(within(p).getByText('The file allows some of the actions. Not allowed: isolate the computer and stop a process.')).toBeInTheDocument();
    expect(within(p).getByText(/is already in the file/)).toHaveTextContent('Change its line actions to the line below');
    expect(within(p).getByText('actions = ["isolate_host", "release_host", "stop_process"]')).toBeInTheDocument();
    expect(within(p).queryByText(/enabled = true/)).not.toBeInTheDocument();
    expect(within(p).queryByText(/at the end of the file/)).not.toBeInTheDocument();
    expect(within(p).queryByText(/privilege_mode/)).not.toBeInTheDocument();
  });

  it('asks only for privilege_mode when the actions are allowed but the agent runs as one process', async () => {
    const why = 'host actions need the privileged helper (privilege_mode = "separated")';
    open(hostResponse({ reported: { enabled: true, actions: ['isolate_host', 'release_host', 'stop_process'], unavailable: { isolate_host: why, release_host: why, stop_process: why } } }, { code: 'host_action_unavailable', reason: why }));
    const p = await panel();
    await userEvent.click(await within(p).findByRole('button', { name: /What is missing/ }));
    expect(within(p).getByText('privilege_mode = "separated"')).toBeInTheDocument();
    expect(within(p).queryByText(/actions = \[/)).not.toBeInTheDocument();
  });

  it('tells an agent that says nothing from one that cannot do it, and says one reason once', async () => {
    const why = 'nft is missing; install the package nftables';
    open(
      hostResponse({ reported: { enabled: true, actions: ['isolate_host', 'release_host', 'stop_process'], unavailable: { isolate_host: why, release_host: why } } }, { code: 'host_action_unavailable', reason: `the agent cannot do this now: ${why}` }),
      { agent: { ...agent, os_family: 'linux' } },
    );
    const p = await panel();
    await userEvent.click(await within(p).findByRole('button', { name: /What is missing/ }));
    expect(within(p).getByText(`Not possible: isolate the computer and end the isolation. The reason: ${why}.`)).toBeInTheDocument();
    expect(within(p).queryByText(/privilege_mode/)).not.toBeInTheDocument();
  });

  it('proposes an isolation with hours and a reason, and says that another person approves it where', async () => {
    const { calls } = open(hostResponse(), { routes: [{ method: 'POST', path: RESPONSE, status: 201, body: hostRemediation() }] });
    await userEvent.click(await screen.findByRole('button', { name: 'Isolate this computer' }));
    const d = await screen.findByRole('dialog', { name: 'Isolate win-e2e' });
    expect(within(d).getByText(/Only the ILIOS server, DNS and DHCP stay reachable/)).toBeInTheDocument();
    expect(within(d).getByText(/Remote desktop, SSH and file shares stop working at once/)).toBeInTheDocument();
    expect(within(d).getByText('ilios-agent response release')).toBeInTheDocument();
    expect(within(d).getByText(/This is only a proposal.*another person/)).toBeInTheDocument();
    const propose = within(d).getByRole('button', { name: 'Propose' });
    expect(propose).toBeDisabled(); // no reason yet
    await userEvent.type(within(d).getByLabelText(/^Reason/), 'ransomware');
    const hours = within(d).getByLabelText(/^How long/);
    await userEvent.clear(hours);
    await userEvent.type(hours, '73');
    expect(propose).toBeDisabled();
    await userEvent.clear(hours);
    await userEvent.type(hours, '8');
    await userEvent.click(propose);
    await waitFor(() => expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action_type: 'agent_isolate_host', params: { hours: 8 }, rationale: 'ransomware' }));
    expect(await screen.findByRole('link', { name: 'Proposed, nothing has happened yet' })).toHaveAttribute('href', '/approvals');
    expect(screen.getByText('Another person, an administrator, has to approve it on the page Approvals.')).toBeInTheDocument();
  });

  it('keeps the dialog open with the reason when the server refuses', async () => {
    open(hostResponse(), { routes: [{ method: 'POST', path: RESPONSE, status: 409, body: apiError('update_running', 'the agent is being updated; try again in a few minutes') }] });
    await userEvent.click(await screen.findByRole('button', { name: 'Isolate this computer' }));
    await userEvent.type(await screen.findByLabelText(/^Reason/), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Propose' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The agent on this computer is being updated. Try again in a few minutes.');
  });

  it('shows an isolation in force and proposes its end', async () => {
    const { calls } = open(hostResponse({ isolation: isolation() }), { routes: [{ method: 'POST', path: RESPONSE, status: 201, body: hostRemediation({ action_type: 'agent_release_host', params: {} }) }] });
    const banner = (await screen.findByText(/This computer is isolated from the network until/)).closest('.banner') as HTMLElement;
    await userEvent.click(within(banner).getByRole('button', { name: 'End the isolation' }));
    await userEvent.type(await screen.findByLabelText(/^Reason/), 'clean again');
    await userEvent.click(screen.getByRole('button', { name: 'Propose' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ action_type: 'agent_release_host', params: {}, rationale: 'clean again' }));
    expect(screen.getByRole('button', { name: 'Isolate for longer' })).toBeInTheDocument();
  });

  it('shows no banner when the time of the isolation is over', async () => {
    open(hostResponse({ isolation: isolation(-1) }));
    expect(await screen.findByRole('button', { name: 'Isolate this computer' })).toBeInTheDocument();
    expect(screen.queryByText(/This computer is isolated/)).not.toBeInTheDocument();
  });

  it('lists the orders with state, approver and reason, and the proposals that wait', async () => {
    open(
      hostResponse({ orders: [hostOrder('refused', { detail: 'this process belongs to ILIOS', action: 'stop_process', params: { pid: 12, exe: '/usr/bin/x' } }), hostOrder('executed', { released_at: '2026-12-17T10:00:00Z', released_reason: 'the time is over', detail: 'isolated until 2026-12-17 10:00 UTC' })] }),
      { rows: [hostRemediation(), hostRemediation({ id: 'rem-2', status: 'proposed', rationale: 'later' })] },
    );
    const p = await panel();
    expect(await within(p).findByText('Refused by the computer')).toBeInTheDocument();
    expect(within(p).getByText('Stop process /usr/bin/x (pid 12)')).toBeInTheDocument();
    expect(within(p).getByText(/The computer refused and changed nothing: this process belongs to ILIOS\./)).toBeInTheDocument();
    expect(within(p).getByText(/The isolation ended at .*: the time is over\./)).toBeInTheDocument();
    expect(within(p).getAllByText('admin')).toHaveLength(2);
    expect((await within(p).findAllByText('Reason: ransomware note found')).length).toBeGreaterThan(0);
    expect(within(p).getAllByText(/Waiting for approval: Isolate the computer from the network for 4 hours, proposed by anna/)).toHaveLength(2);
  });

  it('a viewer sees the state but no buttons', async () => {
    open(hostResponse({ isolation: isolation(), orders: [hostOrder('executed')] }), { role: 'viewer' });
    expect(await screen.findByText(/This computer is isolated from the network until/)).toBeInTheDocument();
    expect(await screen.findByText('Carried out')).toBeInTheDocument();
    for (const name of ['End the isolation', 'Isolate this computer', 'Isolate for longer']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  });

  it('asks again only while an order is open', async () => {
    expect(whileOrderOpen([hostOrder('executed'), null])).toBe(false);
    expect(whileOrderOpen([hostOrder('executed'), hostOrder('running')])).toBe(5000);
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let state: 'waiting' | 'executed' = 'waiting';
    const { calls } = open(() => hostResponse({ orders: [hostOrder(state)] }));
    const asked = () => calls.filter((c) => c.path === RESPONSE).length;
    expect(await screen.findByText('Waiting for the computer')).toBeInTheDocument();
    const first = asked();
    state = 'executed';
    await vi.advanceTimersByTimeAsync(5100);
    expect(await screen.findByText('Carried out')).toBeInTheDocument();
    expect(asked()).toBe(first + 1);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(asked()).toBe(first + 1);
  });

  it('shows nothing for a server or a device without host actions', async () => {
    mockServer([{ path: `/agents/${agent.id}`, body: agent }]);
    renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
    await screen.findByRole('heading', { name: 'win-e2e' });
    await waitFor(() => expect(screen.queryByText('Isolate this computer, stop a process')).not.toBeInTheDocument());
  });
});
