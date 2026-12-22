import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import RulesPage from './RulesPage';

function routes() {
  return [
    { path: '/rules', body: fx.rulesList },
    { path: '/pipeline/stats', body: fx.pipelineStats },
    { method: 'POST', path: '/rules/fi-b-powershell-start/enable', body: { ...fx.ruleCustom, enabled: true } },
    { path: '/suppressions', body: fx.suppressions },
    { path: '/agents', body: fx.agents },
    { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
  ];
}

describe('Detection rules list (live payloads)', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders rules with source, override marker, OS and pipeline figures', async () => {
    const { calls } = mockServer(routes());
    renderPage(<RulesPage />, { url: '/rules' });
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    expect(within(table).getByText('PowerShell with encoded command')).toBeInTheDocument();
    expect(within(table).getByText('fi-b: PowerShell process started')).toBeInTheDocument();
    // account-user-created was overridden on the server (PUT with edited YAML)
    expect(within(table).getByText('Overridden')).toBeInTheDocument();
    expect(within(table).getAllByText('Built-in').length).toBe(2);
    expect(within(table).getByText('Custom')).toBeInTheDocument();
    expect(within(table).getAllByText('Windows').length).toBeGreaterThan(0);
    // pipeline statistics from /pipeline/stats
    expect(await screen.findByText('Rules loaded')).toBeInTheDocument();
    expect(screen.getByText('56')).toBeInTheDocument();
    expect(screen.getByText('3 rules')).toBeInTheDocument();
    const list = calls.find((c) => c.path === '/rules');
    expect(list?.query.get('limit')).toBe('500');
  });

  it('enables a disabled rule through POST /rules/{id}/enable', async () => {
    const { calls } = mockServer(routes());
    renderPage(<RulesPage />, { url: '/rules' });
    const sw = await screen.findByRole('switch', { name: /Enable fi-b: PowerShell process started/ });
    expect(sw).toHaveAttribute('aria-checked', 'false');
    await userEvent.click(sw);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path === '/rules/fi-b-powershell-start/enable')).toBe(true));
  });

  it('hides write controls from a viewer', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<RulesPage />, { url: '/rules' });
    await screen.findByRole('table', { name: 'Detection rules' });
    expect(screen.queryByRole('button', { name: /New rule/ })).not.toBeInTheDocument();
    for (const sw of screen.getAllByRole('switch')) expect(sw).toBeDisabled();
  });

  it('shows suppressions with expiry and the scoped rule', async () => {
    mockServer(routes());
    renderPage(<RulesPage />, { url: '/rules?tab=suppressions' });
    expect(await screen.findByText('fi-b pwsh on test host')).toBeInTheDocument();
    expect(screen.getByText('fi-b-powershell-start')).toBeInTheDocument();
    expect(screen.getByText(/Computer name: WIN-HOST-\*/)).toBeInTheDocument();
  });

  it('explains the pipeline jargon and the Hits column', async () => {
    mockServer(routes());
    renderPage(<RulesPage />, { url: '/rules' });
    for (const label of ['Events evaluated', 'Pipeline lag', 'Events never checked']) {
      const term = await screen.findByText(label);
      expect(term.closest('abbr')).toHaveAttribute('title', expect.stringMatching(/.{40,}/));
    }
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    expect(within(table).getByText('Hits').closest('abbr')).toHaveAttribute('title', expect.stringContaining('raised a detection'));
  });

  it('drops the lower-value columns below 1600px so the table fits at 1280px', async () => {
    mockServer(routes());
    renderPage(<RulesPage />, { url: '/rules' });
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    expect(within(table).getByRole('columnheader', { name: /Kind/ })).toHaveClass('hide-xl');
    expect(within(table).getByRole('columnheader', { name: /MITRE/ })).toHaveClass('hide-xl');
  });
});

describe('Detection rules list: remembers its filter for the editor', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('opens a rule with the list query string in the navigation state', async () => {
    mockServer(routes());
    const { router } = renderPage(<RulesPage />, { url: '/rules?q=fi-b' });
    const table = await screen.findByRole('table', { name: 'Detection rules' });
    await userEvent.click(within(table).getByText('fi-b: PowerShell process started'));
    await waitFor(() => expect(router.state.location.pathname).toBe('/rules/fi-b-powershell-start'));
    expect(router.state.location.state).toEqual({ rulesSearch: '?q=fi-b' });
  });

  it('passes it on to a new rule as well', async () => {
    mockServer(routes());
    const { router } = renderPage(<RulesPage />, { url: '/rules?q=fi-b&tab=rules' });
    await userEvent.click(await screen.findByRole('button', { name: /New rule/ }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/rules/new'));
    expect(router.state.location.state).toEqual({ rulesSearch: '?q=fi-b&tab=rules' });
  });
});
