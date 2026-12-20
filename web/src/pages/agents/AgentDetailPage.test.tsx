import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, ModuleReport } from '../../api/types';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import { mockServer, renderPage } from '../../test/harness';
import AgentDetailPage from './AgentDetailPage';
import { capabilityRows } from './capabilities';

const agent = agentJson as unknown as Agent;

function open(tab?: string) {
  mockServer([{ path: `/agents/${agent.id}`, body: agent }]);
  return renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}${tab ? `?tab=${tab}` : ''}`, routePath: '/agents/:id' });
}

describe('Agent detail', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('links back to the list and on to this host’s events and incidents', async () => {
    open();
    await screen.findByRole('heading', { name: 'win-e2e' });
    expect(screen.getByRole('link', { name: /Agents/ })).toHaveAttribute('href', '/agents');
    expect(screen.getByRole('link', { name: /Events from this host/ })).toHaveAttribute('href', `/logs?agent=${agent.id}`);
    expect(screen.getByRole('link', { name: /^Incidents$/ })).toHaveAttribute('href', `/incidents?agent=${agent.id}`);
  });

  it('names the system link by the system, not by its id, when the agent record has no system name', async () => {
    const bare = { ...agent, system_name: undefined } as unknown as Agent;
    mockServer([
      { path: `/agents/${agent.id}`, body: bare },
      { path: '/systems', body: { items: [{ id: agent.system_id, name: 'e2e' }], total: 1, limit: 500, offset: 0 } },
    ]);
    renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
    await screen.findByRole('heading', { name: 'win-e2e' });
    const link = await screen.findByRole('link', { name: 'e2e' });
    expect(link).toHaveAttribute('href', `/systems/${agent.system_id}`);
    expect(screen.queryByRole('link', { name: agent.system_id })).not.toBeInTheDocument();
  });

  it('explains dropped events only when some were dropped, and dates every figure of an offline agent', async () => {
    const withHealth = (online: boolean, dropped: number): Agent => ({ ...agent, online, health: { ...agent.health, sent_events: 10, dropped_events: dropped } });
    for (const [a, hint, asOf] of [
      [withHealth(true, 0), 'none dropped', 0],
      [withHealth(true, 3), 'buffer limit reached', 0],
      [withHealth(false, 0), 'none dropped', 1],
    ] as const) {
      mockServer([{ path: `/agents/${agent.id}`, body: a }]);
      const { unmount } = renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
      await screen.findByRole('heading', { name: 'win-e2e' });
      const dropped = screen.getByText('Dropped events').closest('div')!.parentElement!;
      expect(dropped).toHaveTextContent(hint);
      expect(dropped).not.toHaveTextContent(hint === 'none dropped' ? 'buffer limit reached' : 'none dropped');
      const sent = screen.getByText('Sent events').closest('div')!.parentElement!;
      expect(sent).toHaveTextContent('since agent start');
      if (asOf) {
        expect(sent).toHaveTextContent(/as of/);
        expect(dropped).toHaveTextContent(/as of/);
      } else {
        expect(sent).not.toHaveTextContent(/as of/);
      }
      unmount();
    }
  });

  it('explains module problems in plain words and keeps the raw text behind Details', async () => {
    open('modules');
    const table = await screen.findByRole('table');
    // degraded: a short sentence, the Rust debug output only on demand
    expect(within(table).getByText('The file or path was not found')).toBeInTheDocument();
    expect(within(table).queryByText(/kind: PathNotFound/)).not.toBeInTheDocument();
    await userEvent.click(within(table).getAllByRole('button', { name: 'Details' })[0]!);
    expect(within(table).getByText(/kind: PathNotFound/)).toBeInTheDocument();
    // disabled by configuration: says so and links to the configuration
    expect(within(table).getByText('Turned off in the module configuration')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'Configure' })).toHaveAttribute('href', `/modules?module=net.dns&scope_type=agent&scope_id=${agent.id}`);
    // healthy modules keep their plain detail
    expect(within(table).getByText('watching')).toBeInTheDocument();
  });

  it('lists limited and unavailable capabilities first and keeps Detail visible', async () => {
    open('capabilities');
    const table = await screen.findByRole('table');
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('fim.hash');
    expect(rows[1]).toHaveTextContent('net.dns.query');
    expect(rows.at(-1)).toHaveTextContent('proc.exec.start');
    expect(within(rows[0]!).getByText('Access denied')).toBeInTheDocument();
    const head = (name: string) => within(table).getByRole('columnheader', { name });
    expect(head('Mechanism')).toHaveClass('hide-xl');
    expect(head('Needs privilege')).toHaveClass('hide-lg');
    expect(head('Detail')).not.toHaveClass('hide-xl');
  });
});

describe('Agent detail — modules and offline state', () => {
  afterEach(() => vi.unstubAllGlobals());
  const etw = {
    manifest: { id: 'etw.trace', name: 'ETW tracing', version: '0.1.0', description: '', kind: 'windows', platforms: ['windows'], dependencies: [], config_schema: {}, default_settings: {}, enabled_by_default: false, capabilities: [], permissions: [], docs: '' },
    enabled: false,
    capabilities: [{ id: 'etw.session', status: 'not_implemented', mechanism: '', detail: 'Planned', requires_privilege: false }],
    health: { state: 'disabled', detail: 'disabled by configuration', events_emitted: 0, events_dropped: 0, errors: 0, restarts: 0 },
  };

  it('says "Not implemented yet" without a Configure link, and puts the human name first', async () => {
    const a = { ...agent, modules: [...(agent.modules ?? []), etw] } as unknown as Agent;
    mockServer([{ path: `/agents/${agent.id}`, body: a }]);
    renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}?tab=modules`, routePath: '/agents/:id' });
    const table = await screen.findByRole('table');
    const row = within(table).getByText('ETW tracing').closest('tr')!;
    expect(within(row).getByText('Not implemented yet')).toBeInTheDocument();
    expect(within(row).queryByRole('link', { name: 'Configure' })).not.toBeInTheDocument();
    expect(within(row).queryByText('Turned off in the module configuration')).not.toBeInTheDocument();
    const name = within(row).getByText('ETW tracing');
    const id = within(row).getByText(/etw\.trace · v/);
    expect(name.compareDocumentPosition(id) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('labels the live figures of an offline agent as of its last report', async () => {
    const a = { ...agent, online: false, last_seen_at: '2026-12-18T10:00:00Z' } as unknown as Agent;
    mockServer([{ path: `/agents/${agent.id}`, body: a }]);
    renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
    await screen.findByRole('heading', { name: 'win-e2e' });
    expect(screen.getAllByText(/^as of/).length).toBeGreaterThanOrEqual(2);
  });
});

describe('capabilityRows', () => {
  it('orders problems before what works, then by module and capability', () => {
    const rows = capabilityRows(agent.modules as ModuleReport[]);
    expect(rows.map((r) => r.status)).toEqual(['limited', 'unavailable', 'supported', 'supported', 'supported', 'supported']);
    expect(rows.slice(2).map((r) => r.id)).toEqual(['fim.watch.create', 'fim.watch.read', 'proc.exec.exit', 'proc.exec.start']);
  });
});
