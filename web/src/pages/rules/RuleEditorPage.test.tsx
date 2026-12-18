import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import RuleEditorPage from './RuleEditorPage';

const BAD_YAML = `id: fi-b-bad
name: Bad rule
severity: extreme
category: execution
detect:
  match:
    category: process
    process.name|nosuchop: [x]
`;

const common = [
  { path: '/agents', body: fx.agents },
  { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
];

describe('Rule editor', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('marks the lines reported by the server and lists the diagnostics', async () => {
    mockServer([...common, { method: 'POST', path: '/rules/validate', body: fx.ruleInvalid.validate }]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = await screen.findByRole('textbox', { name: 'Rule YAML' });
    fireEvent.change(editor, { target: { value: BAD_YAML } });
    await userEvent.click(screen.getByRole('button', { name: 'Validate' }));
    const list = await screen.findByRole('list', { name: 'Rule diagnostics' });
    expect(within(list).getByRole('button', { name: 'line 3:11' })).toBeInTheDocument();
    expect(within(list).getByText(/invalid severity "extreme"/)).toBeInTheDocument();
    expect(screen.getByTestId('gutter-error-1')).toBeInTheDocument();
    expect(screen.getByTestId('gutter-error-3')).toHaveAttribute('title', expect.stringContaining('invalid severity'));
    expect(screen.getByTestId('gutter-error-8')).toBeInTheDocument();
    expect(screen.queryByTestId('gutter-error-2')).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('3 problems');
  });

  it('shows the 422 diagnostics of a refused save', async () => {
    const { calls } = mockServer([
      ...common,
      { method: 'POST', path: '/rules/validate', body: { valid: true, rule: { id: 'x' }, errors: [] } },
      { method: 'POST', path: '/rules', status: 422, body: fx.ruleInvalid.save422 },
    ]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = await screen.findByRole('textbox', { name: 'Rule YAML' });
    fireEvent.change(editor, { target: { value: BAD_YAML } });
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }));
    expect(await screen.findByText(/Not saved:/)).toBeInTheDocument();
    expect(screen.getByTestId('gutter-error-8')).toBeInTheDocument();
    const post = calls.find((c) => c.method === 'POST' && c.path === '/rules');
    expect(post?.body).toEqual({ yaml: BAD_YAML });
  });

  it('runs a dry-run and renders detections with the agent OS', async () => {
    const { calls } = mockServer([
      ...common,
      { path: '/rules/windows-powershell-encoded', body: fx.ruleBuiltin },
      { method: 'POST', path: '/rules/test', body: fx.ruleTest },
    ]);
    renderPage(<RuleEditorPage />, { url: '/rules/windows-powershell-encoded', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'PowerShell with encoded command' });
    await userEvent.click(screen.getByRole('button', { name: /Run test/ }));
    expect(await screen.findByText('Events scanned')).toBeInTheDocument();
    expect(screen.getByText(/Showing the first 2 of 9 detections/)).toBeInTheDocument();
    const hostCells = await screen.findAllByText('WIN-HOST-01');
    expect(hostCells.length).toBeGreaterThan(0);
    // agent link carries the OS chip (agent directory from /agents)
    expect(screen.getAllByRole('link', { name: 'win-e2e' }).length).toBe(2);
    expect(screen.getAllByTitle('Windows').length).toBeGreaterThan(1);
    const req = calls.find((c) => c.path === '/rules/test');
    expect(req?.body).toMatchObject({ range: '24h', yaml: fx.ruleBuiltin.yaml });
    expect((req?.body as Record<string, unknown>).limit).toBeUndefined();
  });

  it('offers reset (not delete) for an overridden built-in rule', async () => {
    const overridden = { ...fx.ruleBuiltin, overridden: true, version: 2 };
    const { calls } = mockServer([
      ...common,
      { path: '/rules/windows-powershell-encoded', body: overridden },
      { method: 'POST', path: '/rules/windows-powershell-encoded/reset', body: { ...fx.ruleBuiltin, version: 3 } },
    ]);
    renderPage(<RuleEditorPage />, { url: '/rules/windows-powershell-encoded', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'PowerShell with encoded command' });
    expect(screen.queryByRole('button', { name: /Delete rule/ })).not.toBeInTheDocument();
    expect(screen.getByText(/builtin_rule/)).toBeInTheDocument();
    expect(screen.getByText('Shipped version')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Reset to shipped version/ }));
    await userEvent.click(await screen.findByRole('button', { name: 'Reset rule' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path === '/rules/windows-powershell-encoded/reset')).toBe(true));
  });

  it('is read-only for a viewer but still allows validation and dry-runs', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }], { role: 'viewer' });
    renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'fi-b: PowerShell process started' });
    expect(screen.getByRole('textbox', { name: 'Rule YAML' })).toHaveAttribute('readonly');
    expect(screen.queryByRole('button', { name: /^Save/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete rule/ })).not.toBeInTheDocument();
    expect(screen.getByRole('switch')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Validate' })).toBeEnabled();
    expect(screen.getByRole('button', { name: /Run test/ })).toBeEnabled();
  });
});
