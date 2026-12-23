import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage } from '../../test/harness';
import { incidentList, incidentStats } from '../../test/fixtures/incidents';
import IncidentsPage from './IncidentsPage';

const routes = [
  { path: '/incidents', body: incidentList },
  { path: '/incidents/stats', body: incidentStats },
];

describe('IncidentsPage (live payloads)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders rows of GET /incidents with OS, assignee and KPIs from /incidents/stats', async () => {
    const { calls } = mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    const table = await screen.findByRole('table', { name: 'Incidents' });
    expect(within(table).getByText('INC-000001')).toBeInTheDocument();
    expect(within(table).getByText('Encoded PowerShell command on WIN-HOST-01')).toBeInTheDocument();
    expect(within(table).getAllByTitle('Windows').length).toBeGreaterThan(0);
    expect(within(table).getByText('admin')).toBeInTheDocument();
    expect(screen.getByText('2 incidents')).toBeInTheDocument();
    // MTTA/MTTR medians (59 s / 104 s) from the stats payload
    expect(screen.getByText('59s')).toBeInTheDocument();
    expect(screen.getByText('1m 44s')).toBeInTheDocument();
    const list = calls.find((c) => c.path === '/incidents')!;
    expect(list.query.get('status')).toBe('live');
    expect(list.query.get('sort')).toBe('last_event_at');
    expect(list.query.get('order')).toBe('desc');
    expect(screen.getByRole('button', { name: /New incident/ })).toBeInTheDocument();
  });

  it('filters by "Unassigned" on the server when the address asks for it (the link from Overview)', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes, { role: 'admin' });
    const lists = () => calls.filter((c) => c.path === '/incidents');
    renderPage(<IncidentsPage />, { url: '/incidents?severity_min=high&assignee=unassigned' });
    await screen.findByRole('table', { name: 'Incidents' });
    const sel = screen.getByRole('combobox', { name: 'Assignee' });
    expect(sel).toHaveValue('unassigned');
    expect(within(sel).getByRole('option', { name: 'Unassigned' })).toBeInTheDocument();
    const first = lists().at(-1)!.query;
    expect([first.get('unassigned'), first.get('assignee_id'), first.get('severity_min')]).toEqual(['true', null, 'high']);
    // a person instead: back to the assignee id, without the flag
    await user.selectOptions(sel, 'Assigned to me');
    await waitFor(() => expect(lists().at(-1)!.query.get('assignee_id')).toBeTruthy());
    expect(lists().at(-1)!.query.get('unassigned')).toBeNull();
  });

  it('offers "Unassigned" in the assignee filter and sends it as unassigned=true', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(calls.filter((c) => c.path === '/incidents').every((c) => c.query.get('unassigned') === null)).toBe(true);
    await user.selectOptions(screen.getByRole('combobox', { name: 'Assignee' }), 'Unassigned');
    await waitFor(() => expect(calls.filter((c) => c.path === '/incidents').at(-1)!.query.get('unassigned')).toBe('true'));
    expect(calls.filter((c) => c.path === '/incidents').at(-1)!.query.get('assignee_id')).toBeNull();
  });

  it('closes the ticked incidents with one reason and says which one failed', async () => {
    const [a, b] = incidentList.items;
    const { calls } = mockServer(
      [
        ...routes,
        { method: 'POST', path: `/incidents/${a!.id}/decisions`, body: {} },
        { method: 'PATCH', path: `/incidents/${a!.id}`, body: {} },
        { method: 'POST', path: `/incidents/${b!.id}/decisions`, status: 409, body: apiError('incident_merged', 'merged into another incident') },
      ],
      { role: 'analyst' },
    );
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await userEvent.click(await screen.findByRole('checkbox', { name: /^Select all/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Close with a reason…' }));
    const dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Close incidents' });
    expect(confirm).toBeDisabled();
    await userEvent.selectOptions(within(dialog).getByLabelText(/^Outcome/), 'false_positive');
    await userEvent.type(within(dialog).getByLabelText(/^Reason/), 'our backup job');
    await userEvent.click(confirm);
    expect(await within(dialog).findByText('Done: 1. Failed: 1.')).toBeInTheDocument();
    expect(within(dialog).getByText(/merged into another incident/).closest('li')).toHaveTextContent(b!.ref);
    expect(calls.filter((c) => c.method === 'POST')[0]!.body).toEqual({ decision: 'false_positive', note: 'our backup job' });
    // nothing was changed on the incident whose decision was refused
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => c.path)).toEqual([`/incidents/${a!.id}`]);
  });

  it('repeats only what failed: no second decision, nothing again for the finished ones', async () => {
    const [a, b] = incidentList.items;
    let up = false;
    const { calls } = mockServer(
      [
        ...routes,
        { method: 'POST', path: /^\/incidents\/[^/]+\/decisions$/, body: {} },
        { method: 'PATCH', path: `/incidents/${a!.id}`, body: {} },
        { method: 'PATCH', path: `/incidents/${b!.id}`, status: () => (up ? 200 : 500), body: () => (up ? {} : apiError('internal', 'no luck')) },
      ],
      { role: 'analyst' },
    );
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await userEvent.click(await screen.findByRole('checkbox', { name: /^Select all/ }));
    const fill = async () => {
      await userEvent.click(screen.getByRole('button', { name: 'Close with a reason…' }));
      const dialog = await screen.findByRole('dialog');
      await userEvent.selectOptions(within(dialog).getByLabelText(/^Outcome/), 'false_positive');
      await userEvent.type(within(dialog).getByLabelText(/^Reason/), 'our backup job');
      await userEvent.click(within(dialog).getByRole('button', { name: 'Close incidents' }));
      return dialog;
    };
    const dialog = await fill();
    await within(dialog).findByText('Done: 1. Failed: 1.');
    await userEvent.click(within(dialog).getAllByRole('button', { name: 'Close' })[0]!);
    // the same again from the list
    await userEvent.click(await screen.findByRole('checkbox', { name: `Select ${b!.ref}` }));
    const again = await fill();
    await within(again).findByText('Done: 0. Failed: 1.');
    up = true;
    await userEvent.click(within(again).getByRole('button', { name: 'Try the failed ones again' }));
    expect(await within(again).findByText('All 1 are done.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST').map((c) => c.path).sort()).toEqual([`/incidents/${a!.id}/decisions`, `/incidents/${b!.id}/decisions`].sort());
    expect(calls.filter((c) => c.method === 'PATCH' && c.path === `/incidents/${a!.id}`)).toHaveLength(1);
  });

  it('assigns the ticked incidents to one person', async () => {
    const [a] = incidentList.items;
    const { calls } = mockServer(
      [...routes, { path: '/users/assignable', body: [{ id: 'u-ana', username: 'ana', display_name: 'Ana' }] }, { method: 'PATCH', path: /^\/incidents\/[^/]+$/, body: {} }],
      { role: 'analyst' },
    );
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await userEvent.click(await screen.findByRole('checkbox', { name: `Select ${a!.ref}` }));
    await userEvent.click(screen.getByRole('button', { name: 'Assign…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Assign incidents: 1' });
    await userEvent.selectOptions(await within(dialog).findByLabelText('Assignee'), 'Ana');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Assign' }));
    expect(await within(dialog).findByText('All 1 are done.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'PATCH').map((c) => [c.path, c.body])).toEqual([[`/incidents/${a!.id}`, { assignee_id: 'u-ana' }]]);
  });

  it('hides the manual-incident control from viewers (incidents:write)', async () => {
    mockServer(routes, { role: 'viewer' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(screen.queryByRole('button', { name: /New incident/ })).not.toBeInTheDocument();
  });

  it('calls the live chip "Active" (explained in a title) and the KPI "Active now"', async () => {
    mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    const chip = screen.getByRole('button', { name: 'Active' });
    expect(chip).toHaveAttribute('aria-pressed', 'true');
    expect(chip.getAttribute('title')).toMatch(/investigating/);
    expect(screen.queryByText(/Live \(open/)).not.toBeInTheDocument();
    expect(screen.getByText('Active now')).toBeInTheDocument();
    expect(screen.queryByText('Open now')).not.toBeInTheDocument();
  });

  it('explains MTTA, MTTR and Confidence with a Term', async () => {
    mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(screen.getByText('MTTA').getAttribute('title')).toMatch(/acknowledge/i);
    expect(screen.getByText('MTTR').getAttribute('title')).toMatch(/resolve/i);
    expect(screen.getByText('Confidence').getAttribute('title')).toBeTruthy();
    expect(screen.queryByText('Conf.')).not.toBeInTheDocument();
  });

  it('keeps the ref on one line', async () => {
    mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    const table = await screen.findByRole('table', { name: 'Incidents' });
    expect(within(table).getByText('INC-000001').closest('td')).toHaveClass('nowrap');
  });

  it('keeps system, agent, category and dates behind "More filters"', async () => {
    mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(screen.getByPlaceholderText(/Search title/)).toBeInTheDocument();
    expect(screen.getByLabelText('Min. severity')).toBeInTheDocument();
    expect(screen.getByLabelText('Assignee')).toBeInTheDocument();
    expect(screen.queryByLabelText('Category')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('System')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /More filters/ }));
    expect(screen.getByLabelText('Category')).toHaveAttribute('placeholder', 'Category');
    expect(screen.getByLabelText('System')).toBeInTheDocument();
    expect(screen.getByLabelText('Agent')).toBeInTheDocument();
    expect(screen.getByLabelText('From')).toBeInTheDocument();
    expect(screen.getByLabelText('To')).toBeInTheDocument();
  });

  it('suggests categories present in the loaded data', async () => {
    mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByRole('table', { name: 'Incidents' });
    await userEvent.click(screen.getByRole('button', { name: /More filters/ }));
    const input = screen.getByLabelText('Category');
    const list = document.getElementById(input.getAttribute('list') ?? '')!;
    const values = Array.from(list.querySelectorAll('option')).map((o) => o.getAttribute('value'));
    expect(values).toEqual(expect.arrayContaining(['execution', 'test']));
  });

  it('opens hidden filters taken from the URL, counts them and clears them', async () => {
    const { calls } = mockServer(routes, { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents?category=execution&system=sys-1' });
    await screen.findByRole('table', { name: 'Incidents' });
    expect(screen.getByLabelText('Category')).toHaveValue('execution');
    const more = screen.getByRole('button', { name: /More filters/ });
    expect(more).toHaveTextContent('2');
    const first = calls.filter((c) => c.path === '/incidents').at(-1)!;
    expect(first.query.get('category')).toBe('execution');
    expect(first.query.get('system_id')).toBe('sys-1');
    await userEvent.click(screen.getByRole('button', { name: /Clear filters/ }));
    await waitFor(() => expect(screen.getByLabelText('Category')).toHaveValue(''));
    await waitFor(() => {
      const last = calls.filter((c) => c.path === '/incidents').at(-1)!;
      expect(last.query.get('category')).toBeNull();
      expect(last.query.get('system_id')).toBeNull();
    });
    expect(screen.queryByRole('button', { name: /Clear filters/ })).not.toBeInTheDocument();
  });

  it('offers "Clear filters" in the empty state and resets every filter, hidden ones and the status chip included', async () => {
    const { calls } = mockServer(
      [
        { path: '/incidents', body: (req: { query: URLSearchParams }) => (req.query.get('q') || req.query.get('category') || req.query.get('status') !== 'live' ? { items: [], total: 0, limit: 50, offset: 0 } : incidentList) },
        { path: '/incidents/stats', body: incidentStats },
      ],
      { role: 'admin' },
    );
    renderPage(<IncidentsPage />, { url: '/incidents?status=closed&q=nothing&category=execution' });
    await screen.findByText('No incidents match these filters.');
    const empty = screen.getByText('No incidents match these filters.').closest('.table-empty') as HTMLElement;
    await userEvent.click(within(empty).getByRole('button', { name: 'Clear filters' }));
    expect(await screen.findByRole('table', { name: 'Incidents' })).toBeInTheDocument();
    const last = calls.filter((c) => c.path === '/incidents').at(-1)!;
    expect(last.query.get('status')).toBe('live');
    expect(last.query.get('q')).toBeNull();
    expect(last.query.get('category')).toBeNull();
    expect(screen.getByRole('button', { name: 'Active' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('shows no "Clear filters" in an empty list that is not filtered', async () => {
    mockServer([{ path: '/incidents', body: { items: [], total: 0, limit: 50, offset: 0 } }, { path: '/incidents/stats', body: incidentStats }], { role: 'admin' });
    renderPage(<IncidentsPage />, { url: '/incidents' });
    await screen.findByText('No incidents match these filters.');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();
  });
});

describe('links inside an incident row', () => {
  afterEach(() => vi.unstubAllGlobals());

  it.each(['click', 'Enter'])('the host link opens the computer, not the incident (%s)', async (how) => {
    mockServer(routes, { role: 'admin' });
    const { router } = renderPage(<IncidentsPage />, { url: '/incidents', routePath: '/incidents' });
    const table = await screen.findByRole('table', { name: 'Incidents' });
    const link = within(table).getAllByRole('link').find((l) => l.getAttribute('href')?.startsWith('/agents/'))!;
    if (how === 'click') await userEvent.click(link);
    else {
      link.focus();
      await userEvent.keyboard('{Enter}');
    }
    expect(router.state.location.pathname).toBe(link.getAttribute('href'));
  });
});
