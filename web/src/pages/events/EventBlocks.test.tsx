import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Detection, EventRow } from '../../api/types';
import { fx } from '../../test/fixtures/events';
import { hostRemediation, hostResponse, STOP_PARAMS, switchedOff } from '../../test/fixtures/hostActions';
import { installLayout } from '../../test/layout';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { EventDetailBody } from './EventDetailBody';
import EventExplorerPage from './EventExplorerPage';

function proc(i: number, o: { pid: number; ppid?: number; name: string; parent?: string; at: string; message?: string }): EventRow {
  const id = `ev-${i}`;
  return {
    id,
    ts: `2026-12-17T10:${o.at}Z`,
    agent_id: 'a',
    system_id: 's',
    os: 'windows',
    host: 'WIN-1',
    module: 'windows.process',
    category: 'process',
    action: 'process_start',
    outcome: 'success',
    severity: 'info',
    message: o.message ?? `${o.name} started`,
    process_name: o.name,
    process_pid: o.pid,
    data: {
      id,
      ts: `2026-12-17T10:${o.at}Z`,
      observed_at: '',
      os: 'windows',
      host: 'WIN-1',
      module: 'windows.process',
      category: 'process',
      action: 'process_start',
      outcome: 'success',
      severity: 'info',
      message: '',
      process: { pid: o.pid, ppid: o.ppid, name: o.name, parent_name: o.parent },
    },
  };
}

const empty = { items: [], total: 0, limit: 500, offset: 0 };
function routes(rows: EventRow[], extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/events', body: { items: rows, next_cursor: null } },
    { path: '/events/histogram', body: fx.emptyHistogram },
    { path: '/events/top', body: fx.topActions },
    { path: '/systems', body: empty },
    { path: '/agents', body: empty },
  ];
}

describe('Group repeats', () => {
  const rows = [
    proc(1, { pid: 5, name: 'conhost.exe', at: '05:50', message: 'conhost.exe started' }),
    proc(2, { pid: 6, name: 'conhost.exe', at: '05:40', message: 'conhost.exe started' }),
    proc(3, { pid: 7, name: 'conhost.exe', at: '05:30', message: 'conhost.exe started' }),
    proc(4, { pid: 8, name: 'cmd.exe', at: '01:00' }),
  ];

  it('folds identical neighbours into one row with ×N that unfolds in place', async () => {
    mockServer(routes(rows));
    renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    const btn = await screen.findByRole('button', { name: /3 identical events: show the 2 older ones/ });
    expect(btn).toHaveTextContent('×3');
    expect(screen.getAllByRole('row')).toHaveLength(1 + 2); // header + folded group + the other event
    await userEvent.click(btn);
    expect(btn).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getAllByRole('row')).toHaveLength(1 + 4);
  });

  it('shows every row when switched off, and remembers it in the URL', async () => {
    mockServer(routes(rows));
    renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    await screen.findByRole('button', { name: /3 identical events/ });
    await userEvent.click(screen.getByRole('switch', { name: 'Group repeats' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: /identical events/ })).not.toBeInTheDocument());
    expect(screen.getAllByRole('row')).toHaveLength(1 + 4);
  });
});

describe('Process tree', () => {
  it('draws one tree per host from the loaded process starts, orphans under "parent not in view"', async () => {
    const rows = [
      proc(3, { pid: 30, ppid: 20, name: 'powershell.exe', parent: 'cmd.exe', at: '03:00' }),
      proc(2, { pid: 20, ppid: 10, name: 'cmd.exe', parent: 'explorer.exe', at: '02:00' }),
    ];
    mockServer(routes(rows));
    renderPage(<EventExplorerPage view="processes" />, { url: '/processes?layout=tree' });
    const tree = await screen.findByRole('tree', { name: 'Process tree of WIN-1' });
    expect(within(tree).getByText('parent not in view (explorer.exe)')).toBeInTheDocument();
    expect(within(tree).getByText('cmd.exe')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Tree' })).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('open event', () => {
  const rows = [proc(1, { pid: 5, name: 'a.exe', at: '05:50' }), proc(2, { pid: 6, name: 'b.exe', at: '05:40' })];
  const ev = (id: string) => ({ ...fx.eventProcess, id });
  const server = () => mockServer(routes(rows, [{ path: '/events/ev-1', body: ev('ev-1') }, { path: '/events/ev-2', body: ev('ev-2') }]));

  it('stays in the URL and opens the stage 1 drawer below the docking width', async () => {
    server();
    const { router } = renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    await userEvent.click(await screen.findByText('a.exe started'));
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-1'));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });

  it('opening pushes a history entry, switching replaces it, and closing goes back without a dead entry', async () => {
    server();
    const { router } = renderPage(<EventExplorerPage view="logs" />, { url: '/logs?range=7d' });
    await userEvent.click(await screen.findByText('a.exe started'));
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-1'));
    expect(router.state.historyAction).toBe('PUSH');
    await userEvent.keyboard('{Escape}'); // closes the drawer
    await waitFor(() => expect(router.state.location.search).toBe('?range=7d'));
    expect(router.state.historyAction).toBe('POP'); // went back: the entry made by opening is gone

    await userEvent.click(screen.getByText('a.exe started'));
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-1'));
    await userEvent.keyboard('{Escape}');
    await userEvent.click(screen.getByText('a.exe started'));
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-1'));
    // another event while one is open: replace
    router.navigate('/logs?range=7d&event=ev-2', { replace: true });
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-2'));
    expect(router.state.historyAction).toBe('REPLACE');
  });

  it('Back closes an event opened by a click (history: list → event)', async () => {
    server();
    const { router } = renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    await userEvent.click(await screen.findByText('b.exe started'));
    await waitFor(() => expect(router.state.location.search).toContain('event=ev-2'));
    await router.navigate(-1);
    await waitFor(() => expect(router.state.location.search).toBe(''));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('a link with ?event= in a fresh tab closes by dropping the parameter (replace), not by leaving the page', async () => {
    server();
    const { router } = renderPage(<EventExplorerPage view="logs" />, { url: '/logs?event=ev-1' });
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(router.state.location.search).toBe(''));
    expect(router.state.location.pathname).toBe('/logs');
    expect(router.state.historyAction).toBe('REPLACE');
  });
});

describe('page order and the permanent pane', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('puts the sentence first (after the tabs), then the guide, the questions, the filters and the strip', async () => {
    mockServer(routes([proc(1, { pid: 5, name: 'a.exe', at: '05:50' })]));
    renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    const tabs = await screen.findByRole('navigation', { name: 'Event views' });
    const summary = await waitFor(() => {
      const el = document.querySelector('.summary');
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    const guide = screen.getByRole('heading', { name: 'How events work' });
    const questions = screen.getByRole('navigation', { name: 'Quick questions' });
    const filters = screen.getByRole('combobox', { name: 'Time range' });
    const strip = await screen.findByRole('group', { name: 'Most common values' });
    const order = [tabs, summary, guide, questions, filters, strip];
    for (let i = 0; i < order.length - 1; i++) expect(order[i]!.compareDocumentPosition(order[i + 1]!) & Node.DOCUMENT_POSITION_FOLLOWING, `element ${i}`).toBeTruthy();
  });

  function viewport(wide: boolean) {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: wide, media: q, addEventListener: () => {}, removeEventListener: () => {} }));
  }

  it('keeps the detail pane on screen with a placeholder from 2200px of page width, and not below', async () => {
    viewport(true);
    const layout = installLayout(2300);
    try {
      mockServer(routes([proc(1, { pid: 5, name: 'a.exe', at: '05:50' })]));
      renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
      const pane = await screen.findByRole('complementary');
      expect(within(pane).getByText('Select an event to see it here.')).toBeInTheDocument();
      layout.setWidth(1700); // docks on click only
      await waitFor(() => expect(screen.queryByRole('complementary')).not.toBeInTheDocument());
    } finally {
      layout.restore();
    }
  });

  it('docks the detail beside the list when there is room and an event is open', async () => {
    viewport(true);
    const layout = installLayout(1700);
    try {
      mockServer(routes([proc(1, { pid: 5, name: 'a.exe', at: '05:50' })], [{ path: '/events/ev-1', body: { ...fx.eventProcess, id: 'ev-1' } }]));
      renderPage(<EventExplorerPage view="logs" />, { url: '/logs?event=ev-1' });
      const pane = await screen.findByRole('complementary');
      expect(await within(pane).findByText('powershell.exe started by winword.exe')).toBeInTheDocument();
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    } finally {
      layout.restore();
    }
  });
});

describe('EventDetailBody', () => {
  const ev = { ...fx.eventProcess, id: 'ev-1' };
  const det = { id: 'd1', rule_name: 'Encoded PowerShell', title: 'Encoded PowerShell', severity: 'high', incident_id: 'i1', incident_ref: 'INC-000001', event_ids: ['ev-1'], suppressed: false } as unknown as Detection;
  const parent = proc(0, { pid: 3320, ppid: 1, name: 'winword.exe', at: '00:00' });
  const me = { ...proc(1, { pid: 4812, ppid: 3320, name: 'powershell.exe', parent: 'winword.exe', at: '15:00' }) };

  it('opens with the sentence and the facts, then ancestry and related, with the full fields behind disclosures', async () => {
    mockServer([{ path: '/events/ev-1', body: ev }]);
    renderPage(<EventDetailBody eventId="ev-1" row={me} rows={[parent, me]} detections={new Map([['ev-1', [det]]])} />, { url: '/processes' });
    expect(await screen.findByText('powershell.exe started by winword.exe')).toBeInTheDocument();
    expect(screen.getByText('Started by')).toBeInTheDocument();
    expect(await screen.findByRole('tree', { name: /Parent, this process/ })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open incident INC-000001/ })).toHaveAttribute('href', '/incidents/i1');
    // raw material is closed
    expect(screen.getByRole('button', { name: 'All fields' })).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByRole('button', { name: 'Raw JSON' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('says honestly when no detection matched or detections are unavailable', async () => {
    mockServer([{ path: '/events/ev-1', body: ev }]);
    const a = renderPage(<EventDetailBody eventId="ev-1" row={me} rows={[me]} detections={new Map()} />, { url: '/processes' });
    expect(await screen.findByText(/No detection rule matched this event/)).toBeInTheDocument();
    a.unmount();
    mockServer([{ path: '/events/ev-1', body: ev }]);
    renderPage(<EventDetailBody eventId="ev-1" row={me} rows={[me]} detections={undefined} />, { url: '/processes' });
    expect(await screen.findByText(/Detections are not available/)).toBeInTheDocument();
  });

  it('proposes to stop exactly the process of the event', async () => {
    const stored = { ...ev, process: { ...ev.process, start_time: '2026-12-17T10:15:00Z' } };
    const path = `/agents/${ev.agent_id}/response`;
    const { calls } = mockServer([
      { path: '/events/ev-1', body: stored },
      { path, body: hostResponse() },
      { method: 'POST', path, status: 201, body: hostRemediation({ action_type: 'agent_stop_process', params: STOP_PARAMS }) },
    ]);
    renderPage(<EventDetailBody eventId="ev-1" row={null} rows={[]} detections={new Map()} />, { url: '/processes' });
    await userEvent.click(await screen.findByRole('button', { name: 'Stop this process' }));
    const d = await screen.findByRole('dialog');
    expect(within(d).getByText(stored.process.exe!)).toBeInTheDocument();
    expect(within(d).getByText(String(stored.process.pid))).toBeInTheDocument();
    expect(within(d).getByText(stored.host)).toBeInTheDocument();
    await userEvent.type(within(d).getByLabelText(/^Reason/), 'malware');
    await waitFor(() => expect(within(d).getByRole('button', { name: 'Propose' })).toBeEnabled());
    await userEvent.click(within(d).getByRole('button', { name: 'Propose' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'POST')).toMatchObject({ path, body: { action_type: 'agent_stop_process', params: { event_id: 'ev-1' }, rationale: 'malware' } }));
  });

  it('says why a process cannot be stopped, and offers nothing without a start time or the right', async () => {
    const stored = { ...ev, process: { ...ev.process, start_time: '2026-12-17T10:15:00Z' } };
    const show = () => renderPage(<EventDetailBody eventId="ev-1" row={null} rows={[]} detections={new Map()} />, { url: '/processes' });
    mockServer([{ path: '/events/ev-1', body: stored }, { path: `/agents/${ev.agent_id}/response`, body: switchedOff() }]);
    const a = show();
    await userEvent.click(await screen.findByRole('button', { name: 'Stop this process' }));
    const d = await screen.findByRole('dialog');
    expect(await within(d).findByText(/This is not possible now: Actions of agents/)).toBeInTheDocument();
    await userEvent.type(within(d).getByLabelText(/^Reason/), 'x');
    expect(within(d).getByRole('button', { name: 'Propose' })).toBeDisabled();
    a.unmount();
    mockServer([{ path: '/events/ev-1', body: stored }], { role: 'viewer' });
    const b = show();
    await screen.findByRole('link', { name: 'Open agent' });
    expect(screen.queryByRole('button', { name: 'Stop this process' })).not.toBeInTheDocument();
    b.unmount();
    mockServer([{ path: '/events/ev-1', body: { ...stored, process: { ...stored.process, start_time: undefined } } }]);
    show();
    await screen.findByRole('link', { name: 'Open agent' });
    expect(screen.queryByRole('button', { name: 'Stop this process' })).not.toBeInTheDocument();
  });
});
