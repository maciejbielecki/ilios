import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx as eventFx } from '../../test/fixtures/events';
import { fx } from '../../test/fixtures/rules';
import { apiError, mockServer, renderPage } from '../../test/harness';
import RuleEditorPage from './RuleEditorPage';
import { RULE_TEMPLATES } from './ruleTemplates';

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

  it('says that another rule test is running and repeats this one on request', async () => {
    let busy = true;
    const { calls } = mockServer([
      ...common,
      { path: '/rules/windows-powershell-encoded', body: fx.ruleBuiltin },
      { method: 'POST', path: '/rules/test', status: () => (busy ? 429 : 200), headers: { 'Retry-After': '5' }, body: () => (busy ? apiError('dry_run_busy', 'other users are running dry-runs') : fx.ruleTest) },
    ]);
    renderPage(<RuleEditorPage />, { url: '/rules/windows-powershell-encoded', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'PowerShell with encoded command' });
    await userEvent.click(screen.getByRole('button', { name: /Run test/ }));
    expect(await screen.findByText('Another rule test is still running. Try again in a moment.')).toBeInTheDocument();
    expect(screen.queryByText('Events scanned')).not.toBeInTheDocument();
    busy = false;
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('Events scanned')).toBeInTheDocument();
    expect(screen.queryByText(/Another rule test/)).not.toBeInTheDocument();
    expect(calls.filter((c) => c.path === '/rules/test')).toHaveLength(2);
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
    expect(screen.getByText(/Built-in rules cannot be deleted/)).toBeInTheDocument();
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

describe('Rule editor: authoring help', () => {
  afterEach(() => vi.unstubAllGlobals());

  const validate = { method: 'POST', path: '/rules/validate', body: { valid: true, rule: { id: 'x' }, errors: [] } };

  it('offers six templates above the editor and starts from the first one, without internal paths', async () => {
    mockServer([...common, validate]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const group = await screen.findByRole('group', { name: 'Rule templates' });
    expect(within(group).getAllByRole('button')).toHaveLength(6);
    expect(within(group).getByRole('button', { name: /Process started by name/ })).toHaveAttribute('aria-pressed', 'true');
    const editor = screen.getByRole('textbox', { name: 'Rule YAML' }) as HTMLTextAreaElement;
    expect(editor.value).toBe(RULE_TEMPLATES[0]?.yaml);
    expect(editor.value).not.toMatch(/crates\/|ilios-detect/);
    expect(screen.queryByText(/crates\/ilios-detect/)).not.toBeInTheDocument();
  });

  it('replaces the content when a template is chosen, asking first only if the user edited it', async () => {
    mockServer([...common, validate]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    // untouched: no confirmation
    await userEvent.click(screen.getByRole('button', { name: /Repeated failed logins/ }));
    expect(editor.value).toBe(RULE_TEMPLATES[2]?.yaml);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    // edited: confirmation, "keep" leaves the text alone
    fireEvent.change(editor, { target: { value: `${editor.value}# my note\n` } });
    await userEvent.click(screen.getByRole('button', { name: /File changed under a path/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Keep my rule' }));
    expect(editor.value).toContain('# my note');
    // edited: confirm replaces
    await userEvent.click(screen.getByRole('button', { name: /File changed under a path/ }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Replace with template' }));
    expect(editor.value).toBe(RULE_TEMPLATES[3]?.yaml);
    expect(screen.getByRole('button', { name: /File changed under a path/ })).toHaveAttribute('aria-pressed', 'true');
  });

  it('prefills a rule from an event referenced in the query string', async () => {
    mockServer([...common, validate, { path: `/events/${eventFx.eventFile.id}`, body: eventFx.eventFile }]);
    renderPage(<RuleEditorPage />, { url: `/rules/new?event=${eventFx.eventFile.id}`, routePath: '/rules/new' });
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    await waitFor(() => expect(editor.value).toContain('file.path: /etc/sudoers.d/99-backdoor'));
    expect(editor.value.split('\n')[0]).toMatch(/^# Drafted from an event/);
    expect(within(screen.getByRole('group', { name: 'Rule templates' })).queryByRole('button', { pressed: true })).not.toBeInTheDocument();
  });

  it('has a collapsible "Fields and operators" reference whose entries copy to the clipboard', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    mockServer([...common, validate]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const toggle = await screen.findByRole('button', { name: /Fields and operators/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('process.cmdline')).not.toBeInTheDocument();
    await userEvent.click(toggle);
    expect(screen.getByRole('region', { name: /Fields and operators/ })).toBeInTheDocument();
    for (const g of ['Process', 'File', 'Network', 'Authentication']) expect(screen.getByRole('region', { name: /Fields and operators/ }).querySelector(`section[aria-label="${g}"]`)).not.toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Copy process.cmdline' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('process.cmdline'));
    expect(screen.getByRole('button', { name: 'Copy |contains_any' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy |basename' })).toBeInTheDocument();
  });

  it('explains what an override is next to "Save override" of a built-in rule', async () => {
    mockServer([...common, { path: '/rules/windows-powershell-encoded', body: fx.ruleBuiltin }]);
    renderPage(<RuleEditorPage />, { url: '/rules/windows-powershell-encoded', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'PowerShell with encoded command' });
    expect(screen.getByRole('button', { name: 'Save override' })).toBeInTheDocument();
    expect(screen.getByText(/An override is your edited copy of a built-in rule/)).toBeInTheDocument();
  });

  it('does not show the override note for a custom rule or the template picker for an existing rule', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }]);
    renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'fi-b: PowerShell process started' });
    expect(screen.queryByText(/An override is your edited copy/)).not.toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'Rule templates' })).not.toBeInTheDocument();
  });
});

describe('Rule editor: validation and unsaved work', () => {
  afterEach(() => vi.restoreAllMocks());

  it('does not call /rules/validate while typing, only on demand', async () => {
    const { calls } = mockServer([...common, { method: 'POST', path: '/rules/validate', body: { valid: true, rule: { id: 'x' }, errors: [] } }]);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = await screen.findByRole('textbox', { name: 'Rule YAML' });
    fireEvent.change(editor, { target: { value: `${(editor as HTMLTextAreaElement).value}# a\n` } });
    fireEvent.change(editor, { target: { value: `${(editor as HTMLTextAreaElement).value}# b\n` } });
    await new Promise((r) => setTimeout(r, 1200));
    expect(calls.filter((c) => c.path === '/rules/validate')).toHaveLength(0);
    await userEvent.click(screen.getByRole('button', { name: 'Validate' }));
    await screen.findByText(/Valid rule/);
    expect(calls.filter((c) => c.path === '/rules/validate')).toHaveLength(1);
  });

  it('warns before unload and before following an in-app link while changes are unsaved', async () => {
    mockServer([...common]);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = await screen.findByRole('textbox', { name: 'Rule YAML' });
    const clean = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(clean);
    expect(clean.defaultPrevented).toBe(false);
    fireEvent.change(editor, { target: { value: `${(editor as HTMLTextAreaElement).value}# edit\n` } });
    const ev = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(true);
    const link = screen.getByRole('link', { name: /All rules/ });
    await userEvent.click(link);
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(screen.getByRole('textbox', { name: 'Rule YAML' })).toBeInTheDocument();
    confirm.mockReturnValue(true);
    await userEvent.click(link);
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByRole('textbox', { name: 'Rule YAML' })).not.toBeInTheDocument());
  });

  it('asks on browser Back with unsaved edits; stay keeps the edit, leave goes back', async () => {
    mockServer([...common]);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    await router.navigate('/rules/new?x=1'); // a second entry to go back from
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: `${editor.value}# edit\n` } });
    await act(async () => {
      await router.navigate(-1);
    });
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(editor.value).toContain('# edit');
    expect(router.state.location.search).toBe('?x=1');
    confirm.mockReturnValue(true);
    await act(async () => {
      await router.navigate(-1);
    });
    await waitFor(() => expect(router.state.location.search).toBe(''));
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  it('"Discard changes" restores the saved text without a prompt and is disabled when clean', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }]);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    await waitFor(() => expect(editor.value).toBe(fx.ruleCustom.yaml));
    const discard = screen.getByRole('button', { name: 'Discard changes' });
    expect(discard).toBeDisabled();
    fireEvent.change(editor, { target: { value: 'changed' } });
    expect(discard).toBeEnabled();
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument();
    await userEvent.click(discard);
    expect(editor.value).toBe(fx.ruleCustom.yaml);
    expect(discard).toBeDisabled();
    expect(screen.queryByText('Unsaved changes')).not.toBeInTheDocument();
    await router.navigate('/rules');
    expect(confirm).not.toHaveBeenCalled();
  });

  it('creating a rule redirects to its page without a prompt', async () => {
    mockServer([...common, { method: 'POST', path: '/rules', body: { ...fx.ruleCustom, id: 'fi-b-new' } }]);
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    fireEvent.change(editor, { target: { value: `${editor.value}# edit\n` } });
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/rules/fi-b-new'));
    expect(confirm).not.toHaveBeenCalled();
  });
});

describe('Rule editor: return to the filtered list', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('"All rules" keeps the list filter it was opened from, and falls back to /rules', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }]);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'fi-b: PowerShell process started' });
    expect(screen.getByRole('link', { name: /All rules/ })).toHaveAttribute('href', '/rules');
    await act(async () => {
      await router.navigate('/rules/fi-b-powershell-start', { replace: true, state: { rulesSearch: '?q=fi-b' } });
    });
    await waitFor(() => expect(screen.getByRole('link', { name: /All rules/ })).toHaveAttribute('href', '/rules?q=fi-b'));
  });

  it('ignores a malformed remembered search', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }]);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'fi-b: PowerShell process started' });
    await act(async () => {
      await router.navigate('/rules/fi-b-powershell-start', { replace: true, state: { rulesSearch: 'http://evil.example' } });
    });
    expect(screen.getByRole('link', { name: /All rules/ })).toHaveAttribute('href', '/rules');
  });

  it('returns to the filtered list after deleting', async () => {
    mockServer([...common, { path: '/rules/fi-b-powershell-start', body: fx.ruleCustom }, { method: 'DELETE', path: '/rules/fi-b-powershell-start', status: 204 }]);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/fi-b-powershell-start', routePath: '/rules/:id' });
    await screen.findByRole('heading', { name: 'fi-b: PowerShell process started' });
    await act(async () => {
      await router.navigate('/rules/fi-b-powershell-start', { replace: true, state: { rulesSearch: '?q=fi-b' } });
    });
    await userEvent.click(await screen.findByRole('button', { name: /Delete rule/ }));
    await userEvent.click(await screen.findByRole('button', { name: 'Delete rule' }));
    await waitFor(() => expect(router.state.location.pathname + router.state.location.search).toBe('/rules?q=fi-b'));
  });

  it('keeps the filter when a new rule is created and redirected to its own page', async () => {
    mockServer([...common, { method: 'POST', path: '/rules', body: { ...fx.ruleCustom, id: 'fi-b-new' } }]);
    const { router } = renderPage(<RuleEditorPage />, { url: '/rules/new', routePath: '/rules/new' });
    const editor = (await screen.findByRole('textbox', { name: 'Rule YAML' })) as HTMLTextAreaElement;
    await act(async () => {
      await router.navigate('/rules/new', { replace: true, state: { rulesSearch: '?q=fi-b' } });
    });
    fireEvent.change(editor, { target: { value: `${editor.value}# edit\n` } });
    await userEvent.click(screen.getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(router.state.location.pathname).toBe('/rules/fi-b-new'));
    expect(router.state.location.state).toEqual({ rulesSearch: '?q=fi-b' });
  });
});

