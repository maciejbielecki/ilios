import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Detection, IliosEvent, IncidentEventRow } from '../../api/types';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { installLayout } from '../../test/layout';
import { incidentDetail, incidentDetections, incidentList, incidentStats, incidentTimeline, page, remPolicies } from '../../test/fixtures/incidents';
import IncidentDetailPage from './IncidentDetailPage';
import IncidentsPage from './IncidentsPage';

const UUID = incidentDetail.id;
let layout: ReturnType<typeof installLayout> | undefined;
afterEach(() => {
  layout?.restore();
  layout = undefined;
  vi.unstubAllGlobals();
  localStorage.clear();
});

function ev(id: string, data: Partial<IliosEvent>): IncidentEventRow {
  const full = { id, ts: `2026-12-17T19:0${id.length}:00Z`, observed_at: '', os: 'windows', host: 'WIN-HOST-01', module: 'm', category: 'process', action: 'process_start', outcome: 'unknown', severity: 'info', message: `msg ${id}`, ...data } as IliosEvent;
  return { id, ts: full.ts, added_at: full.ts, agent_id: null, system_id: null, os: 'windows', host: full.host, module: 'm', category: full.category, action: full.action, outcome: 'unknown', severity: 'info', message: full.message, data: full };
}
const story = [
  ev('e1', { process: { pid: 4242, ppid: 100, name: 'powershell.exe', parent_name: 'winword.exe', cmdline: 'powershell -enc AAA' }, actor: { user: 'ola' } }),
  ev('e22', { category: 'network', action: 'connect', process: { pid: 4242, name: 'powershell.exe' }, network: { dst_ip: '198.51.100.7', dst_port: 443 } }),
];
const storyDetections = [{ ...incidentDetections.items[0]!, event_ids: ['e1'], rule_id: 'r1', rule_name: 'Encoded PowerShell' } as Detection];

function routes(extra: MockRoute[] = [], events = story): MockRoute[] {
  return [
    ...extra,
    { path: '/incidents/INC-000001', body: incidentDetail },
    { path: `/incidents/${UUID}`, body: incidentDetail },
    { path: `/incidents/${UUID}/timeline`, body: incidentTimeline },
    { path: `/incidents/${UUID}/events`, body: page(events) },
    { path: `/incidents/${UUID}/detections`, body: page(storyDetections) },
    { path: `/incidents/${UUID}/analyses`, body: [] },
    { path: `/incidents/${UUID}/remediations`, body: page([]) },
    { path: '/remediation/policies', body: remPolicies },
    { path: '/ai/status', body: { enabled: true, local_only: false, routed_tasks: ['investigation'] } },
    { path: '/ai/models', body: page([]) },
    { path: '/incidents', body: incidentList },
    { path: '/incidents/stats', body: incidentStats },
    { path: '/users/assignable', body: [] },
  ];
}
const renderDetail = (url = '/incidents/INC-000001') => renderPage(<main id="main"><IncidentDetailPage /></main>, { url, routePath: '/incidents/:id' });

describe('incident page: progress, story, guide', () => {
  it('opens with the progress stepper saying what to do next, and the explanation behind a trigger once dismissed', async () => {
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page([]) }]), { role: 'admin' });
    renderDetail();
    const steps = await screen.findByRole('list', { name: 'Incident progress' });
    expect(within(steps).getAllByRole('listitem')).toHaveLength(5);
    expect(within(steps).getByText('Decision').closest('li')).toHaveAttribute('aria-current', 'step');
    expect(await screen.findByText(/Nobody has decided what this is yet/)).toBeInTheDocument();
    // the stepper's buttons open the same dialogs as the header's, under their own names
    await userEvent.click(screen.getByRole('button', { name: 'Record a decision…' }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    // guide: expanded on the first visit, "Got it" folds it behind the trigger
    expect(screen.getByRole('heading', { name: 'How to read an incident' })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Got it' }));
    expect(screen.queryByRole('heading', { name: 'How to read an incident' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'How to read this page' })).toBeInTheDocument();
  });

  it('draws what happened from the evidence: a flow of entities and the process ancestry', async () => {
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    const flow = await screen.findByRole('group', { name: 'How the activity of this incident fits together' });
    expect(within(flow).getAllByText('powershell.exe').length).toBeGreaterThan(0);
    expect(within(flow).getAllByText('Where and who').length).toBeGreaterThan(0);
    const tree = await screen.findByRole('tree', { name: 'Process ancestry' });
    expect(within(tree).getAllByText('winword.exe').length).toBeGreaterThan(0);
    expect(within(tree).getByText('first detection')).toBeInTheDocument();
  });

  it('shows no picture for a single event', async () => {
    mockServer(routes([], story.slice(0, 1)), { role: 'admin' });
    renderDetail();
    await screen.findByRole('list', { name: 'Incident progress' });
    await waitFor(() => expect(screen.queryByText('What happened')).not.toBeInTheDocument());
    expect(screen.queryByRole('tree')).not.toBeInTheDocument();
  });
});

describe('incident page: wide layouts', () => {
  it('shows summary, evidence and timeline as three columns from about 2200 px, and no tabs', async () => {
    layout = installLayout(2300);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    await screen.findByRole('region', { name: 'Summary' });
    expect(screen.getByRole('region', { name: /^Evidence/ })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: /^Timeline/ })).toBeInTheDocument();
    expect(screen.queryByRole('tab')).not.toBeInTheDocument();
    expect(document.querySelector('.inc-cols-3')).not.toBeNull();
  });

  it('shows two columns (summary + a rail with facts and timeline) between 1600 and 2200 px', async () => {
    layout = installLayout(1900);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    const rail = await screen.findByRole('complementary', { name: 'Facts and timeline' });
    expect(within(rail).getByText('Facts')).toBeInTheDocument();
    expect(within(rail).getByRole('region', { name: /^Timeline/ })).toBeInTheDocument();
    expect(screen.queryByRole('tab')).not.toBeInTheDocument();
  });

  it('keeps the tabs below 1600 px, and ?tab= on a wide screen focuses the column instead of breaking', async () => {
    layout = installLayout(1200);
    mockServer(routes(), { role: 'admin' });
    const first = renderDetail();
    expect(await screen.findByRole('tab', { name: 'Summary' })).toBeInTheDocument();
    first.unmount();
    layout.restore();
    layout = installLayout(2400);
    mockServer(routes(), { role: 'admin' });
    renderDetail('/incidents/INC-000001?tab=evidence');
    const col = await screen.findByRole('region', { name: /^Evidence/ });
    await waitFor(() => expect(col).toHaveFocus());
  });

  it('uses two columns at the width a 1920 px screen with the sidebar open gives (about 1617 px)', async () => {
    layout = installLayout(1617);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    expect(await screen.findByRole('complementary', { name: 'Facts and timeline' })).toBeInTheDocument();
    expect(screen.queryByRole('tab')).not.toBeInTheDocument();
  });

  it('puts the picture and the actions in full-width rows above the columns, and starts with the sentence', async () => {
    layout = installLayout(2300);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    await screen.findByRole('group', { name: 'How the activity of this incident fits together' });
    const cols = document.querySelector('.inc-cols-3')!;
    expect(cols.contains(document.querySelector('.story'))).toBe(false);
    // the sentence comes before the stepper
    const sentence = await screen.findByText(/Medium severity incident on WIN-HOST-01/);
    const steps = screen.getByRole('list', { name: 'Incident progress' });
    expect(sentence.compareDocumentPosition(steps) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('three columns: the header sits beside the picture, remediation in the Summary column', async () => {
    layout = installLayout(2300);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    const graph = await screen.findByRole('group', { name: 'How the activity of this incident fits together' });
    const top = document.querySelector('.inc-top')!;
    expect(top.contains(graph)).toBe(true);
    expect(top.querySelector('h1')).not.toBeNull();
    const summaryCol = await screen.findByRole('region', { name: 'Summary' });
    await waitFor(() => expect(summaryCol.querySelector('#incident-remediation')).not.toBeNull());
  });

  it('without a picture the header takes the whole width instead of leaving an empty cell', async () => {
    layout = installLayout(2300);
    mockServer(routes([], story.slice(0, 1)), { role: 'admin' });
    renderDetail();
    await screen.findByRole('region', { name: 'Summary' });
    await waitFor(() => expect(document.querySelector('.inc-top')).toBeNull());
    expect(screen.getByRole('list', { name: 'Incident progress' })).toBeInTheDocument();
  });

  it('follows the width of the page, with a margin before it goes back', async () => {
    layout = installLayout(2300);
    mockServer(routes(), { role: 'admin' });
    renderDetail();
    await screen.findByRole('region', { name: 'Summary' });
    layout.setWidth(1000);
    expect(await screen.findByRole('tab', { name: 'Summary' })).toBeInTheDocument();
    act(() => layout!.setWidth(1700));
    expect(await screen.findByRole('complementary', { name: 'Facts and timeline' })).toBeInTheDocument();
  });
});

describe('timeline: routine entries', () => {
  const noise = Array.from({ length: 12 }, (_, i) => ({
    id: 200 + i, incident_id: UUID, ts: `2026-12-17T10:${String(i).padStart(2, '0')}:00Z`, kind: 'detection', actor_type: 'system', actor_name: '', summary: 'Detection', data: {},
  }));
  const human = incidentTimeline.items;

  it('folds repeated detections in a long history and shows them on demand, with an icon per entry', async () => {
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page([...noise, ...human]) }]), { role: 'viewer' });
    renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001?tab=timeline', routePath: '/incidents/:id' });
    const more = await screen.findByRole('button', { name: 'Show 12 routine entries' });
    expect(more).toHaveAttribute('aria-expanded', 'false');
    expect(document.querySelectorAll('.timeline .tl-icon').length).toBeGreaterThan(0);
    expect(screen.queryByText('×12')).not.toBeInTheDocument();
    await userEvent.click(more);
    expect(screen.getByText('×12')).toBeInTheDocument();
  });

  it('shows everything by default in a short history', async () => {
    mockServer(routes([{ path: `/incidents/${UUID}/timeline`, body: page([...noise.slice(0, 2), ...human.slice(0, 2)]) }]), { role: 'viewer' });
    renderPage(<IncidentDetailPage />, { url: '/incidents/INC-000001?tab=timeline', routePath: '/incidents/:id' });
    const toggle = await screen.findByRole('button', { name: 'Hide 2 routine entries' });
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
  });
});

describe('incident list: docked pane', () => {
  const renderList = (url = '/incidents') => renderPage(<main id="main"><IncidentsPage /></main>, { url });

  it('opens the incident beside the list, keeps it in the URL, and switches with the arrow keys', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    const { router } = renderList();
    const table = await screen.findByRole('table', { name: 'Incidents' });
    const first = incidentList.items[0]!;
    await userEvent.click(within(table).getByText(first.title));
    const pane = await screen.findByRole('complementary');
    expect(router.state.location.pathname).toBe('/incidents');
    expect(router.state.location.search).toContain(`open=${first.id}`);
    expect(await within(pane).findByRole('list', { name: 'Incident progress' })).toBeInTheDocument();
    expect(within(pane).getByRole('link', { name: /Open full page/ })).toHaveAttribute('href', `/incidents/${first.id}`);
    // arrow down: the table moves the focus, the pane follows it
    const second = incidentList.items[1]!;
    const rows = within(table).getAllByRole('row');
    act(() => rows[1]!.focus());
    await userEvent.keyboard('{ArrowDown}');
    await waitFor(() => expect(router.state.location.search).toContain(`open=${second.id}`));
    await userEvent.click(within(pane).getByRole('button', { name: 'Close details' }));
    expect(router.state.location.search).not.toContain('open=');
  });

  it('Back closes the pane; switching incidents does not add history entries; the close button goes back too', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    const { router } = renderList();
    const table = await screen.findByRole('table', { name: 'Incidents' });
    await userEvent.click(within(table).getByText(incidentList.items[0]!.title));
    await waitFor(() => expect(router.state.location.search).toContain('open='));
    expect(router.state.historyAction).toBe('PUSH');
    await userEvent.click(within(table).getByText(incidentList.items[1]!.title));
    await waitFor(() => expect(router.state.location.search).toContain(`open=${incidentList.items[1]!.id}`));
    expect(router.state.historyAction).toBe('REPLACE');
    // one Back removes the pane, whichever incident it showed
    await act(async () => { await router.navigate(-1); });
    await waitFor(() => expect(router.state.location.search).not.toContain('open='));
    expect(await screen.findByRole('table', { name: 'Incidents' })).toBeInTheDocument();
    expect(screen.queryByRole('complementary')).not.toBeInTheDocument();
    // the close button: no dead entry either
    await userEvent.click(within(screen.getByRole('table', { name: 'Incidents' })).getByText(incidentList.items[0]!.title));
    const pane = await screen.findByRole('complementary');
    await userEvent.click(within(pane).getByRole('button', { name: 'Close details' }));
    await waitFor(() => expect(router.state.location.search).not.toContain('open='));
    expect(router.state.historyAction).toBe('POP');
  });

  it('Escape closes the pane when the focus is in the list, and the open row says so', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    const { router } = renderList(`/incidents?open=${incidentList.items[0]!.id}`);
    const table = await screen.findByRole('table', { name: 'Incidents' });
    await screen.findByRole('complementary');
    const row = within(table).getAllByRole('row')[1]!;
    expect(row).toHaveAttribute('aria-current', 'true');
    act(() => row.focus());
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(router.state.location.search).not.toContain('open='));
  });

  it('on a very wide page the pane is always there: a placeholder with the figures of the list', async () => {
    layout = installLayout(2300);
    mockServer(routes(), { role: 'admin' });
    renderList();
    const pane = await screen.findByRole('complementary', { name: 'Details' });
    expect(within(pane).getByText('Select an incident to see it here.')).toBeInTheDocument();
    expect(await within(pane).findByText('Without an owner')).toBeInTheDocument();
    expect(within(pane).getByText('Oldest waiting')).toBeInTheDocument();
  });

  it('shows the optional columns after a fresh load with the pane open', async () => {
    // the fake layout gives every element the page width, so the page must be wide enough for the list to keep 1800 px beside the pane
    layout = installLayout(2900);
    mockServer(routes(), { role: 'admin' });
    renderList(`/incidents?open=${incidentList.items[0]!.id}`);
    const table = await screen.findByRole('table', { name: 'Incidents' });
    for (const h of ['System', 'Host', 'Assignee', 'Source', 'First seen']) expect(within(table).getByRole('columnheader', { name: h })).toBeInTheDocument();
  });

  it('the first table beside a pane that is not mounted yet is already the narrower one (no 14-column flash)', async () => {
    layout = installLayout(2560);
    mockServer(routes(), { role: 'admin' });
    renderList();
    const table = await screen.findByRole('table', { name: 'Incidents' });
    // the list will have about 2560 - 1024 - 16 px: room for the mid and wide sets, not for the widest
    expect(within(table).getByRole('columnheader', { name: 'Assignee' })).toBeInTheDocument();
    expect(within(table).queryByRole('columnheader', { name: 'Source' })).not.toBeInTheDocument();
    expect(within(table).queryByRole('columnheader', { name: 'First seen' })).not.toBeInTheDocument();
  });

  it('below the docking width a stale ?open= goes to the incident page', async () => {
    layout = installLayout(1000);
    mockServer(routes(), { role: 'admin' });
    const { router } = renderList(`/incidents?open=${incidentList.items[0]!.id}`);
    await waitFor(() => expect(router.state.location.pathname).toBe(`/incidents/${incidentList.items[0]!.id}`));
  });

  it('reopens the pane from the address (reload / Back)', async () => {
    layout = installLayout(1800);
    mockServer(routes(), { role: 'admin' });
    renderList(`/incidents?open=${incidentList.items[0]!.id}`);
    expect(await screen.findByRole('complementary')).toBeInTheDocument();
  });

  it('writes one sentence above the list', async () => {
    mockServer(routes(), { role: 'admin' });
    renderList();
    expect(await screen.findByText(/^\d+ open: /)).toBeInTheDocument();
  });

  it('below the docking width a click navigates to the page, as before, and no drawer opens', async () => {
    layout = installLayout(1000);
    mockServer(routes(), { role: 'admin' });
    const { router } = renderList();
    const table = await screen.findByRole('table', { name: 'Incidents' });
    await userEvent.click(within(table).getByText(incidentList.items[0]!.title));
    expect(router.state.location.pathname).toBe(`/incidents/${incidentList.items[0]!.id}`);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('adds the wide-only columns when there is room', async () => {
    layout = installLayout(1000);
    mockServer(routes(), { role: 'admin' });
    renderList();
    const table = await screen.findByRole('table', { name: 'Incidents' });
    const th = (name: string) => within(table).getByRole('columnheader', { name });
    expect(th('Source')).toHaveClass('hide-2xl');
    expect(th('First seen')).toHaveClass('hide-2xl');
    expect(th('Detections')).toHaveClass('hide-3xl');
  });
});
