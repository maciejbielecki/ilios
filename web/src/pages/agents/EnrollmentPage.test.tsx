import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, EnrollmentToken, Page, SystemRecord } from '../../api/types';
import { newSystemBody } from '../systems/SystemFormModal';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import systemsJson from '../../test/fixtures/agents/systems.json';
import tokensJson from '../../test/fixtures/agents/tokens.json';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import EnrollmentPage, { commandLines, connectedAgents, deadTokenState, validityLabel } from './EnrollmentPage';
import { EnrollmentTokens } from './EnrollmentTokens';

const systems = systemsJson as unknown as Page<SystemRecord>;
const tokens = tokensJson as unknown as Page<EnrollmentToken>;
const sysId = systems.items[0]!.id;
const empty = { items: [], total: 0, limit: 500, offset: 0 };
const record = { ...tokens.items[0]!, id: 'new-token', created_at: '2026-12-18T10:00:00Z', expires_at: new Date(Date.now() + 86_400_000).toISOString(), system_id: sysId };
const created = {
  record,
  bundle: 'ILIOS-BUNDLE-SECRET',
  install: { windows: 'ilios-agent.exe enroll --bundle WIN-CMD', linux: 'sudo ilios-agent enroll --bundle LINUX-CMD' },
};
const connected = { ...(agentJson as unknown as Agent), enrolled_at: '2026-12-18T10:00:30Z' };

function routes(extra: MockRoute[] = [], opts: { systems?: unknown; agents?: unknown } = {}): MockRoute[] {
  return [
    ...extra,
    { path: '/systems', body: opts.systems ?? systems },
    { path: '/enrollment-tokens', body: tokens },
    { path: '/agents', body: opts.agents ?? empty },
  ];
}

describe('Add a host', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('creates the first system inline, then the command with sensible defaults', async () => {
    const user = userEvent.setup();
    const newSys = { ...systems.items[0]!, id: 'new-system-id', name: 'Web shop' };
    const { calls } = mockServer(
      routes(
        [
          { method: 'POST', path: '/systems', status: 201, body: newSys },
          { method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: { ...record, system_id: newSys.id } } },
        ],
        { systems: empty },
      ),
    );
    renderPage(<EnrollmentPage />, { url: '/agents/enroll' });
    expect(await screen.findByText(/group of hosts that belong together/)).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create install command' });
    expect(create).toBeDisabled();
    await user.type(await screen.findByLabelText(/^New system name/), 'Web shop');
    await user.click(create);
    expect(await screen.findByText('ilios-agent.exe enroll --bundle WIN-CMD')).toBeInTheDocument();
    expect(screen.getByText('sudo ilios-agent enroll --bundle LINUX-CMD')).toBeInTheDocument();
    expect(screen.getByText(/shown only once/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST' && c.path === '/systems')?.body).toEqual(newSystemBody('Web shop'));
    expect(calls.find((c) => c.method === 'POST' && c.path === '/enrollment-tokens')?.body).toEqual({ system_id: 'new-system-id', max_uses: 1, expires_in_hours: 24 });
    // the raw bundle stays available, but folded away
    expect(screen.queryByText('ILIOS-BUNDLE-SECRET')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Raw enrollment bundle/ }));
    expect(screen.getByText('ILIOS-BUNDLE-SECRET')).toBeInTheDocument();
  });

  it('keeps the options folded, preselects ?system_id and sends the chosen options', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await waitFor(() => expect(screen.getByLabelText(/^System/)).toHaveValue(sysId));
    expect(screen.queryByLabelText('Label')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Options' }));
    expect(screen.getByLabelText(/^Hosts that may use this command/)).toHaveValue(1);
    expect(screen.getByLabelText(/^Valid for/)).toHaveValue(24);
    await user.type(screen.getByLabelText('Label'), 'db-01');
    await user.clear(screen.getByLabelText(/^Hosts that may use this command/));
    await user.type(screen.getByLabelText(/^Hosts that may use this command/), '3');
    await user.click(screen.getByRole('button', { name: 'Create install command' }));
    await screen.findByText('ilios-agent.exe enroll --bundle WIN-CMD');
    expect(calls.some((c) => c.method === 'POST' && c.path === '/systems')).toBe(false);
    expect(calls.find((c) => c.method === 'POST' && c.path === '/enrollment-tokens')?.body).toEqual({ system_id: sysId, name: 'db-01', max_uses: 3, expires_in_hours: 24 });
  });

  it('waits calmly, then reports the host that connected', async () => {
    let up = false;
    mockServer(
      routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }], {
        agents: undefined,
      }).map((r) => (r.path === '/agents' ? { ...r, body: () => (up ? { items: [connected], total: 1, limit: 500, offset: 0 } : empty) } : r)),
    );
    const { qc } = renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await userEvent.click(await screen.findByRole('button', { name: 'Create install command' }));
    expect(await screen.findByText('No host has connected yet.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Waiting for the host to connect/ })).toBeInTheDocument();
    expect(screen.getByText('ilios-agent status')).toBeInTheDocument();
    up = true;
    await qc.invalidateQueries({ queryKey: ['/agents'] });
    expect(await screen.findByText('Connected: win-e2e')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open win-e2e/ })).toHaveAttribute('href', `/agents/${connected.id}`);
  });

  it('tells how to get the agent onto the host before enrolling it, and locks the form afterwards', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await waitFor(() => expect(screen.getByLabelText(/^System/)).toHaveValue(sysId));
    await user.click(screen.getByRole('button', { name: 'Create install command' }));
    expect(await screen.findByRole('heading', { name: /Install the agent on the host/ })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Enroll it/ })).toBeInTheDocument();
    expect(screen.getByText(`pwsh .\\install\\install-agent.ps1 -Bundle 'ILIOS-BUNDLE-SECRET'`)).toBeInTheDocument();
    expect(screen.getByText(/sudo \.\/install\/install-agent\.sh --bundle 'ILIOS-BUNDLE-SECRET'/)).toBeInTheDocument();
    // one OS badge per command, no duplicated title
    expect(screen.queryByText('Windows', { selector: 'strong' })).not.toBeInTheDocument();
    // the form is replaced by a summary; the button to make another one is explicit
    expect(screen.queryByRole('button', { name: 'Create install command' })).not.toBeInTheDocument();
    expect(screen.getByText(/valid 24 h/)).toBeInTheDocument();
    // the step that waits for the host is not "done"
    expect(screen.getByRole('heading', { name: /Waiting for the host to connect/ })).not.toHaveTextContent('(done)');
    expect(calls.filter((c) => c.method === 'POST' && c.path === '/enrollment-tokens')).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: 'Create another command' }));
    expect(screen.getByRole('button', { name: 'Create install command' })).toBeInTheDocument();
  });

  it('lets the inline system get an environment', async () => {
    const user = userEvent.setup();
    const newSys = { ...systems.items[0]!, id: 'new-system-id', name: 'Lab box' };
    const { calls } = mockServer(
      routes(
        [
          { method: 'POST', path: '/systems', status: 201, body: newSys },
          { method: 'POST', path: '/enrollment-tokens', status: 201, body: created },
        ],
        { systems: empty },
      ),
    );
    renderPage(<EnrollmentPage />, { url: '/agents/enroll' });
    await user.type(await screen.findByLabelText(/^New system name/), 'Lab box');
    expect(screen.getByLabelText('Environment')).toHaveValue('production');
    await user.selectOptions(screen.getByLabelText('Environment'), 'lab');
    await user.click(screen.getByRole('button', { name: 'Create install command' }));
    await screen.findByText(/valid 24 h/);
    expect(calls.find((c) => c.method === 'POST' && c.path === '/systems')?.body).toEqual(newSystemBody('Lab box', 'lab'));
  });

  it('words the validity as a duration with the end date, not as "in 1d"', async () => {
    const user = userEvent.setup();
    const t0 = Date.now();
    const rec = { ...record, created_at: new Date(t0).toISOString(), expires_at: new Date(t0 + 86_400_000).toISOString() };
    mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: rec } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await user.click(await screen.findByRole('button', { name: 'Create install command' }));
    const banner = await screen.findByText(/shown only once/);
    expect(banner).toHaveTextContent(/Valid for 1 day \(until .+\), for 1 host\./);
    expect(banner).not.toHaveTextContent(/\bin 1d\b/);
  });

  it.each([
    ['2026-12-18T10:00:00Z', '2026-12-19T10:00:00Z', '1 day'],
    ['2026-12-18T10:00:00Z', '2026-12-20T10:00:00Z', '2 days'],
    ['2026-12-18T10:00:00Z', '2026-12-18T11:00:00Z', '1 hour'],
    ['2026-12-18T10:00:00Z', '2026-12-19T22:00:00Z', '36 hours'],
    ['2026-12-18T10:00:00Z', '2026-12-18T10:00:00Z', ''],
  ])('validityLabel %s → %s = %s', (a, b, want) => {
    expect(validityLabel(a, b)).toBe(want);
  });

  it('shows the server\'s Windows commands as one block, in its order, and adds no line of its own', async () => {
    const user = userEvent.setup();
    // what POST /enrollment-tokens returns: the state-folder ACL (docs/install/INSTALL.md §9.2) is part of it
    const win = [
      '# c',
      `'B' | & "$env:ProgramFiles\\ILIOS\\ilios-agent.exe" enroll --bundle-stdin`,
      'icacls "$env:ProgramData\\ILIOS\\agent\\state" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "NT SERVICE\\ilios-agent:(OI)(CI)M"',
      'icacls "$env:ProgramData\\ILIOS\\agent\\state\\*" /reset /T /C /Q',
      'SERVICE-START',
    ].join('\n');
    mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, install: { ...created.install, windows: win } } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await user.click(await screen.findByRole('button', { name: 'Create install command' }));
    const block = (await screen.findByText(/SERVICE-START/)).closest('pre') ?? (await screen.findByText(/SERVICE-START/));
    expect(block.textContent).toBe(commandLines(win));
    const text = document.body.textContent ?? '';
    expect(text.match(/\/inheritance:r/g)).toHaveLength(1);
    expect(text.indexOf('--bundle-stdin')).toBeLessThan(text.indexOf('/inheritance:r'));
    expect(text.indexOf('/inheritance:r')).toBeLessThan(text.indexOf('/reset'));
    expect(screen.queryByText(/^[123]\. /)).not.toBeInTheDocument();
    expect(text).toContain('ilios-<version>-windows-x86_64 inside it');
    expect(text).toContain('creates the folder ilios-<version>-linux-x86_64');
  });

  it('replaces the waiting state once the shown command was revoked, expired or used up', async () => {
    const user = userEvent.setup();
    const revoked = { ...record, revoked_at: '2026-12-18T11:00:00Z' };
    mockServer([
      { method: 'POST', path: '/enrollment-tokens', status: 201, body: created },
      { path: '/enrollment-tokens', body: { items: [revoked], total: 1, limit: 500, offset: 0 } },
      { path: '/systems', body: systems },
      { path: '/agents', body: empty },
    ]);
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await user.click(await screen.findByRole('button', { name: 'Create install command' }));
    expect((await screen.findAllByText(/This install command was revoked\./)).length).toBeGreaterThan(0);
    expect(screen.queryByText('No host has connected yet.')).not.toBeInTheDocument();
    const another = screen.getAllByRole('button', { name: 'Create another command' });
    expect(another.length).toBeGreaterThan(0);
    await user.click(another[another.length - 1]!);
    expect(screen.getByRole('button', { name: 'Create install command' })).toBeInTheDocument();
  });

  it('deadTokenState: unknown to the list is still usable; revoked, expired and used up are not', () => {
    const now = Date.parse('2026-12-18T12:00:00Z');
    const live = { ...record, expires_at: '2026-12-19T10:00:00Z', uses: 0, max_uses: 1, revoked_at: null };
    expect(deadTokenState([], live, now)).toBeNull();
    expect(deadTokenState([{ ...live, revoked_at: '2026-12-18T11:00:00Z' }], live, now)).toBe('revoked');
    expect(deadTokenState([{ ...live, uses: 1 }], live, now)).toBe('used');
    expect(deadTokenState([], { ...live, expires_at: '2026-12-18T11:00:00Z' }, now)).toBe('expired');
  });

  it('strips the explanatory comments from the server command', () => {
    expect(commandLines('# note\nA\n\n# more\nB')).toBe('A\nB');
  });

  it('ignores agents that enrolled before the command was created', () => {
    expect(connectedAgents([{ ...connected, enrolled_at: '2026-12-18T09:00:00Z' }], record.created_at)).toEqual([]);
    expect(connectedAgents([connected], record.created_at)).toHaveLength(1);
  });

  it('explains enrollment in plain words and tucks the crypto details away', async () => {
    mockServer(routes());
    renderPage(<EnrollmentPage />, { url: '/agents/enroll' });
    expect(await screen.findByText(/appears in the Agents list/)).toBeInTheDocument();
    expect(screen.queryByText(/CSR/)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Security details' }));
    expect(screen.getByText(/certificate signing request \(CSR\)/)).toBeInTheDocument();
  });
});

describe('Enrollment token list', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('shows only usable tokens, can show the rest, and never offers Revoke on dead ones', async () => {
    mockServer([{ path: '/enrollment-tokens', body: tokens }], { role: 'operator' });
    renderPage(<EnrollmentTokens />);
    const table = await screen.findByRole('table');
    expect(within(table).getByText('fresh')).toBeInTheDocument();
    expect(within(table).queryByText('old')).not.toBeInTheDocument();
    expect(within(table).getAllByRole('button', { name: 'Revoke' })).toHaveLength(1);
    await userEvent.click(screen.getByRole('checkbox', { name: 'Show expired and used (3)' }));
    await waitFor(() => expect(within(screen.getByRole('table')).getByText('old')).toBeInTheDocument());
    for (const name of ['spent', 'gone']) expect(within(screen.getByRole('table')).getByText(name)).toBeInTheDocument();
    expect(within(screen.getByRole('table')).getAllByRole('button', { name: 'Revoke' })).toHaveLength(1);
  });

  it('names the install command in the revoke dialog and says what happens', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(
      [{ path: '/enrollment-tokens', body: tokens }, { method: 'DELETE', path: `/enrollment-tokens/${tokens.items[0]!.id}`, status: 204, body: undefined }, { path: '/systems', body: systems }],
      { role: 'operator' },
    );
    renderPage(<EnrollmentTokens />);
    await screen.findByRole('table');
    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: 'Revoke install command "fresh"?' })).toBeInTheDocument();
    expect(dialog).toHaveTextContent('Hosts that are already connected stay connected');
    expect(dialog).toHaveTextContent('The command can no longer be used');
    expect(dialog.textContent).not.toMatch(/enrollment token/i);
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true));
    expect(await screen.findByText('Install command revoked')).toBeInTheDocument();
  });

  it('uses "install command" wording in the empty states', async () => {
    mockServer([{ path: '/enrollment-tokens', body: empty }, { path: '/systems', body: systems }], { role: 'operator' });
    renderPage(<EnrollmentTokens />);
    expect(await screen.findByText(/No install commands yet/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/enrollment token/i);
  });

  it('links a system by its name, never by a bare id, even when the record carries no system_name', async () => {
    const bare = { ...tokens, items: tokens.items.map((t) => ({ ...t, system_name: undefined })) };
    mockServer([{ path: '/enrollment-tokens', body: bare }, { path: '/systems', body: systems }], { role: 'operator' });
    renderPage(<EnrollmentTokens />);
    const link = await screen.findByRole('link', { name: systems.items[0]!.name });
    expect(link).toHaveAttribute('href', `/systems/${sysId}`);
    expect(screen.queryByRole('link', { name: sysId })).not.toBeInTheDocument();
  });

  it('falls back to "System <short id>" for an unknown system', async () => {
    const orphan = { ...tokens, items: tokens.items.map((t) => ({ ...t, system_id: 'deadbeef-0000-4000-8000-000000000000', system_name: undefined })) };
    mockServer([{ path: '/enrollment-tokens', body: orphan }, { path: '/systems', body: systems }], { role: 'operator' });
    renderPage(<EnrollmentTokens />);
    expect(await screen.findByRole('link', { name: 'System deadbeef' })).toBeInTheDocument();
  });
});
