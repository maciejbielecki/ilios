import { StrictMode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/events';
import { mockServer, permsOf, renderPage, type MockRoute } from '../../test/harness';
import EventExplorerPage from './EventExplorerPage';

const empty = { items: [], total: 0, limit: 500, offset: 0 };

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [
    { path: '/events', body: fx.emptyEvents },
    { path: '/events/histogram', body: fx.emptyHistogram },
    { path: '/events/top', body: fx.topActions },
    { path: '/systems', body: empty },
    { path: '/agents', body: empty },
    ...extra,
  ];
}

describe('Event explorer', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows one "Events" page with the six views as tabs, the current one marked', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="processes" />, { url: '/processes' });
    expect(await screen.findByRole('heading', { name: 'Events', level: 1 })).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Event views' });
    expect(within(nav).getAllByRole('link').map((a) => a.textContent)).toEqual(['Logs', 'Processes', 'Network', 'Files', 'Databases', 'Applications']);
    expect(within(nav).getByRole('link', { name: 'Processes' })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByText(/Process starts and stops/)).toBeInTheDocument();
  });

  it('carries the shared filters to the other views and drops the view-specific ones', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="logs" />, {
      url: '/logs?range=7d&system=s1&agent=a1&os=linux&severity_min=high&q=ssh&action=login_failed&user=root&host=web-01&process=bash',
    });
    const nav = await screen.findByRole('navigation', { name: 'Event views' });
    const href = within(nav).getByRole('link', { name: 'Network' }).getAttribute('href') ?? '';
    const [path, query] = href.split('?');
    expect(path).toBe('/network');
    expect(Object.fromEntries(new URLSearchParams(query))).toEqual({ range: '7d', system: 's1', agent: 'a1', os: 'linux', severity_min: 'high', q: 'ssh' });
  });

  it('keeps four filters visible and counts the ones in "More filters"', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="logs" />, { url: '/logs?user=root&host=web-01&process=bash' });
    await screen.findByRole('heading', { name: 'Events', level: 1 });
    expect(screen.getByRole('searchbox', { name: /Search message/ })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Time range' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'System' })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Min. severity' })).toBeInTheDocument();
    const more = screen.getByRole('button', { name: /More filters/ });
    expect(more).toHaveTextContent('2'); // user + host; the process facet is a chip
    expect(more).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getAllByRole('button', { name: 'Clear filters' }).length).toBeGreaterThan(0);
    expect(screen.getByRole('searchbox', { name: 'User' })).toHaveValue('root');
    // facet picks read as sentences, not as key=value
    expect(screen.getByRole('button', { name: /Process: bash/ })).toBeInTheDocument();
    expect(screen.queryByText('process=bash')).not.toBeInTheDocument();
  });

  it('hides agent, OS, action, user, host and the custom dates until "More filters" is opened', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    await screen.findByRole('heading', { name: 'Events', level: 1 });
    expect(screen.queryByRole('combobox', { name: 'Agent' })).not.toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Action' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /More filters/ }));
    for (const name of ['Agent', 'Operating system']) expect(screen.getByRole('combobox', { name })).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Action' })).toBeInTheDocument();
    for (const name of ['User', 'Host']) expect(screen.getByRole('searchbox', { name })).toBeInTheDocument();
    expect(screen.getByLabelText('From')).toBeInTheDocument();
    expect(screen.getByLabelText('To')).toBeInTheDocument();
  });

  it('suggests action names from the "Top actions" facet', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="processes" />, { url: '/processes?action=process_start' });
    const list = await screen.findByTestId('action-suggestions');
    await waitFor(() => expect(Array.from(list.querySelectorAll('option')).map((o) => o.getAttribute('value'))).toEqual(['process_start', 'process_stop', 'privilege_change']));
    expect(screen.getByRole('combobox', { name: 'Action' })).toHaveAttribute('list', list.id);
  });

  describe('empty view', () => {
    it('names the disabled collector and links to its settings', async () => {
      mockServer(routes([{ path: '/module-catalog', body: fx.moduleCatalog }, { path: '/module-configs', body: fx.moduleConfigsDatabaseOff }]));
      renderPage(<EventExplorerPage view="databases" />, { url: '/databases' });
      expect(await screen.findByText('No database events in the last 24 hours.')).toBeInTheDocument();
      expect(await screen.findByText('The Database security collector (agent.database) is turned off for all agents.')).toBeInTheDocument();
      expect(screen.getByRole('link', { name: 'Open module settings' })).toHaveAttribute('href', '/modules?module=agent.database');
    });

    it('says the collectors are on when they are, without a link', async () => {
      mockServer(routes([{ path: '/module-catalog', body: fx.moduleCatalog }, { path: '/module-configs', body: empty }]));
      renderPage(<EventExplorerPage view="files" />, { url: '/files?range=7d' });
      expect(await screen.findByText('No file events in the last 7 days.')).toBeInTheDocument();
      expect(await screen.findByText(/collectors for this view are turned on/)).toBeInTheDocument();
      expect(screen.queryByRole('link', { name: 'Open module settings' })).not.toBeInTheDocument();
    });

    it('blames the filters, not a collector, when filters are set, and clears them', async () => {
      const { calls } = mockServer(routes([{ path: '/module-catalog', body: fx.moduleCatalog }, { path: '/module-configs', body: fx.moduleConfigsDatabaseOff }]));
      renderPage(<EventExplorerPage view="databases" />, { url: '/databases?host=db-01' });
      expect(await screen.findByText('No database events match these filters in the last 24 hours.')).toBeInTheDocument();
      expect(screen.queryByText(/turned off/)).not.toBeInTheDocument();
      expect(calls.some((c) => c.path === '/module-catalog')).toBe(false);
      const clear = screen.getAllByRole('button', { name: 'Clear filters' });
      await userEvent.click(clear[clear.length - 1] as HTMLElement);
      expect(await screen.findByText('The Database security collector (agent.database) is turned off for all agents.')).toBeInTheDocument();
    });

    it('gives a neutral hint without the modules:read permission and does not ask for the modules', async () => {
      const perms = permsOf('viewer').filter((p) => p !== 'modules:read');
      const { calls } = mockServer(routes(), { perms });
      renderPage(<EventExplorerPage view="databases" />, { url: '/databases' });
      expect(await screen.findByText(/may be turned off, or no agent runs it/)).toBeInTheDocument();
      expect(screen.queryByRole('link', { name: 'Open module settings' })).not.toBeInTheDocument();
      expect(calls.some((c) => c.path === '/module-catalog' || c.path === '/module-configs')).toBe(false);
    });

    it('gives the neutral hint when the lookup fails', async () => {
      mockServer(routes([{ path: '/module-catalog', status: 500, body: { error: { code: 'internal', message: 'boom' } } }, { path: '/module-configs', body: empty }]));
      renderPage(<EventExplorerPage view="databases" />, { url: '/databases' });
      expect(await screen.findByText(/may be turned off, or no agent runs it/)).toBeInTheDocument();
    });
  });

  it('passes every active filter to /events/top and /events/histogram', async () => {
    const { calls } = mockServer(routes());
    renderPage(<EventExplorerPage view="processes" />, { url: '/processes?agent=a1&q=ssh&os=linux&user=root&severity_min=high' });
    await screen.findByRole('heading', { name: 'Events', level: 1 });
    await waitFor(() => expect(calls.some((c) => c.path === '/events/top')).toBe(true));
    await waitFor(() => expect(calls.some((c) => c.path === '/events/histogram')).toBe(true));
    for (const path of ['/events/top', '/events/histogram']) {
      for (const c of calls.filter((x) => x.path === path)) {
        expect(Object.fromEntries(c.query)).toMatchObject({ agent_id: 'a1', q: 'ssh', os: 'linux', user: 'root', severity_min: 'high', category: 'process' });
      }
    }
  });

  it('hides the "Top …" panels when the view has no events and no filter is active', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="databases" />, { url: '/databases' });
    await screen.findByRole('heading', { name: 'Events', level: 1 });
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Top actions' })).not.toBeInTheDocument());
    expect(screen.queryByRole('group', { name: 'Top values' })).not.toBeInTheDocument();
  });

  it('says on Processes that the search covers the command line (the server matches it in `q`)', async () => {
    mockServer(routes());
    renderPage(<EventExplorerPage view="processes" />, { url: '/processes' });
    expect(await screen.findByRole('searchbox', { name: /process name or command line/ })).toBeInTheDocument();
    expect(screen.queryByRole('searchbox', { name: /not command line/ })).not.toBeInTheDocument();
  });

  describe('"Top values" below 1900px', () => {
    function viewport(wide: boolean) {
      vi.stubGlobal('matchMedia', (q: string) => ({ matches: wide, media: q, addEventListener: () => {}, removeEventListener: () => {} }));
    }
    afterEach(() => window.localStorage.removeItem('ilios.events.topValuesOpen'));

    it('is a closed section above the table that makes no facet requests until opened, and remembers being opened', async () => {
      viewport(false);
      const { calls } = mockServer(routes());
      const first = renderPage(<EventExplorerPage view="processes" />, { url: '/processes?host=web-01' });
      const toggle = await screen.findByRole('button', { name: 'Top values' });
      expect(toggle).toHaveAttribute('aria-expanded', 'false');
      expect(screen.queryByRole('group', { name: 'Top values' })).not.toBeInTheDocument();
      expect(screen.queryByRole('heading', { name: 'Top processes' })).not.toBeInTheDocument();
      // above the table, after the histogram
      const hist = screen.getByText('Event volume');
      const events = screen.getByText(/^Events/, { selector: '.panel-title, h2, h3' });
      expect(hist.compareDocumentPosition(toggle) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(toggle.compareDocumentPosition(events) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      // the action filter suggestions still work: the "Top actions" request is made by the page itself
      await waitFor(() => expect(calls.some((c) => c.path === '/events/top' && c.query.get('field') === 'action')).toBe(true));
      const fields = () => new Set(calls.filter((c) => c.path === '/events/top').map((c) => c.query.get('field')));
      expect(fields()).toEqual(new Set(['action']));
      await userEvent.click(toggle);
      expect(toggle).toHaveAttribute('aria-expanded', 'true');
      await waitFor(() => expect(fields().size).toBeGreaterThan(1));
      expect(window.localStorage.getItem('ilios.events.topValuesOpen')).toBe('1');
      first.unmount();
      renderPage(<EventExplorerPage view="processes" />, { url: '/processes?host=web-01' });
      expect(await screen.findByRole('button', { name: 'Top values' })).toHaveAttribute('aria-expanded', 'true');
    });

    it('stays beside the table (no toggle) from 1900px', async () => {
      viewport(true);
      mockServer(routes());
      renderPage(<EventExplorerPage view="processes" />, { url: '/processes?host=web-01' });
      expect(await screen.findByRole('group', { name: 'Top values' })).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: 'Top values' })).not.toBeInTheDocument();
    });
  });

  it('requests every "Top values" facet once, also under StrictMode and after opening the section', async () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} }));
    window.localStorage.setItem('ilios.events.topValuesOpen', '1');
    try {
      const { calls } = mockServer(routes());
      renderPage(
        <StrictMode>
          <EventExplorerPage view="processes" />
        </StrictMode>,
        { url: '/processes?host=web-01' },
      );
      await screen.findByRole('heading', { name: 'Top processes' });
      await waitFor(() => expect(calls.filter((c) => c.path === '/events/top').length).toBeGreaterThanOrEqual(4));
      const perField: Record<string, number> = {};
      for (const c of calls.filter((x) => x.path === '/events/top')) perField[c.query.get('field') ?? ''] = (perField[c.query.get('field') ?? ''] ?? 0) + 1;
      expect(perField).toEqual({ process_name: 1, actor_user: 1, host: 1, action: 1 });
    } finally {
      window.localStorage.removeItem('ilios.events.topValuesOpen');
    }
  });

  it('renders the table inside the width budget (custom properties for the stylesheet)', async () => {
    mockServer(routes());
    const { container } = renderPage(<EventExplorerPage view="logs" />, { url: '/logs' });
    await screen.findByRole('heading', { name: 'Events', level: 1 });
    const tbl = await waitFor(() => {
      const el = container.querySelector<HTMLElement>('.events-tbl');
      expect(el).not.toBeNull();
      return el as HTMLElement;
    });
    expect(tbl.style.getPropertyValue('--ev-base')).toBe('418px');
    expect(tbl.style.getPropertyValue('--ev-lg')).toBe('140px');
    expect(tbl.style.getPropertyValue('--ev-xl')).toBe('260px');
    expect(tbl.style.getPropertyValue('--ev-key')).toBe('420px');
  });
});
