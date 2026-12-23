import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent, EnrollmentToken, Page, SystemRecord } from '../../api/types';
import { newSystemBody } from '../systems/SystemFormModal';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import systemsJson from '../../test/fixtures/agents/systems.json';
import tokensJson from '../../test/fixtures/agents/tokens.json';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import EnrollmentPage, { connectedAgents, deadTokenState, enrollProgress, validityLabel } from './EnrollmentPage';
import { EnrollmentTokens } from './EnrollmentTokens';
import { commandLines } from './InstallSteps';

const systems = systemsJson as unknown as Page<SystemRecord>;
const tokens = tokensJson as unknown as Page<EnrollmentToken>;
const sysId = systems.items[0]!.id;
const empty = { items: [], total: 0, limit: 500, offset: 0 };
const NOW = Date.now();
const record = { ...tokens.items[0]!, id: 'new-token', created_at: new Date(NOW).toISOString(), expires_at: new Date(NOW + 86_400_000).toISOString(), system_id: sysId };
const created = {
  record,
  bundle: 'ILIOS-BUNDLE-SECRET',
  install: { windows: 'ilios-agent.exe enroll --bundle WIN-CMD', linux: 'sudo ilios-agent enroll --bundle LINUX-CMD' },
};
const connected = { ...(agentJson as unknown as Agent), enrolled_at: new Date(NOW + 30_000).toISOString() };

function routes(extra: MockRoute[] = [], opts: { systems?: unknown; agents?: unknown } = {}): MockRoute[] {
  return [
    ...extra,
    { path: '/systems', body: opts.systems ?? systems },
    { path: '/enrollment-tokens', body: tokens },
    { path: '/agents', body: opts.agents ?? empty },
  ];
}

/** The first question of the form. */
const choose = async (os: 'Windows' | 'Linux', user: Pick<typeof userEvent, 'click'> = userEvent) => user.click(await screen.findByRole('radio', { name: new RegExp(`^${os}`) }));

describe('Add computer', () => {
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
    expect(await screen.findByText(/of computers that belong together/)).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create install code' });
    expect(create).toBeDisabled();
    await user.type(await screen.findByLabelText(/^New system name/), 'Web shop');
    // the operating system is asked first and never guessed
    expect(create).toBeDisabled();
    await choose('Windows', user);
    await user.click(create);
    expect(await screen.findByTestId('install-code')).toHaveTextContent('ILIOS-BUNDLE-SECRET');
    expect(screen.queryByText('sudo ilios-agent enroll --bundle LINUX-CMD')).not.toBeInTheDocument();
    expect(screen.getByText(/shown only once/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST' && c.path === '/systems')?.body).toEqual(newSystemBody('Web shop'));
    expect(calls.find((c) => c.method === 'POST' && c.path === '/enrollment-tokens')?.body).toEqual({ system_id: 'new-system-id', max_uses: 1 });
  });

  it('keeps the options folded, preselects ?system_id and sends the chosen options', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: { ...created.record, max_uses: 3 } } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await waitFor(() => expect(screen.getByLabelText(/^System/)).toHaveValue(sysId));
    expect(screen.queryByLabelText('Label')).not.toBeInTheDocument();
    // how many computers is a plain question, not an option
    expect(screen.getByLabelText(/^Number of computers/)).toHaveValue(1);
    await user.click(screen.getByRole('button', { name: 'Options' }));
    // empty: the lifetime from the settings applies
    expect(screen.getByLabelText(/^Valid for/)).toHaveValue(null);
    await user.type(screen.getByLabelText(/^Valid for/), '48');
    await user.type(screen.getByLabelText('Label'), 'db-01');
    await user.clear(screen.getByLabelText(/^Number of computers/));
    await user.type(screen.getByLabelText(/^Number of computers/), '3');
    await choose('Linux', user);
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    await screen.findByText('sudo ilios-agent enroll --bundle LINUX-CMD');
    expect(screen.getByText('0 of 3 connected')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST' && c.path === '/systems')).toBe(false);
    expect(calls.find((c) => c.method === 'POST' && c.path === '/enrollment-tokens')?.body).toEqual({ system_id: sysId, name: 'db-01', max_uses: 3, expires_in_hours: 48 });
  });

  it('waits calmly, then reports the host that connected', async () => {
    let up = false;
    mockServer(
      routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }], {
        agents: undefined,
      }).map((r) => (r.path === '/agents' ? { ...r, body: () => (up ? { items: [connected], total: 1, limit: 500, offset: 0 } : empty) } : r)),
    );
    const { qc } = renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Linux');
    await userEvent.click(await screen.findByRole('button', { name: 'Create install code' }));
    expect(await screen.findByText('No computer has connected yet.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Wait until it connects/ })).not.toHaveTextContent('(done)');
    expect(screen.getByText('sudo ilios-agent status')).toBeInTheDocument();
    up = true;
    await qc.invalidateQueries({ queryKey: ['/agents'] });
    expect(await screen.findByText('Connected: win-e2e')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Open win-e2e/ })).toHaveAttribute('href', `/agents/${connected.id}`);
  });

  it('Windows: the setup wizard with the code is the main path, with the files of the server\'s own version', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }, { path: '/health', body: { status: 'ok', version: '0.2.7' } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    expect(await screen.findByRole('heading', { name: /Install the agent/ })).toBeInTheDocument();
    const msi = await screen.findByRole('link', { name: 'ilios-agent-0.2.7-x64.msi' });
    expect(msi).toHaveAttribute('href', 'https://github.com/maciejbielecki/ilios/releases/download/v0.2.7/ilios-agent-0.2.7-x64.msi');
    expect(document.body.textContent).toContain('Connect this computer to ILIOS');
    expect(document.body.textContent).not.toContain('<version>');
    // the other ways are there, folded away
    expect(screen.queryByText(/install-agent\.ps1/)).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'With a PowerShell script' }));
    expect(screen.getByText('pwsh .\\install\\install-agent.ps1 -BundleFile .\\bundle.txt')).toBeInTheDocument();
    // the form is replaced by a summary; the button to make another one is explicit
    expect(screen.queryByRole('button', { name: 'Create install code' })).not.toBeInTheDocument();
    expect(screen.getByText(/valid 24 h/)).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST' && c.path === '/enrollment-tokens')).toHaveLength(1);
    await user.click(screen.getByRole('button', { name: 'Create another code' }));
    expect(screen.getByRole('button', { name: 'Create install code' })).toBeInTheDocument();
  });

  it('copies the code', async () => {
    const user = userEvent.setup();
    mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    await user.click(await screen.findByRole('button', { name: 'Copy code' }));
    expect(await screen.findByRole('button', { name: 'Code copied' })).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe('ILIOS-BUNDLE-SECRET');
  });

  it('Linux: package files for both families, then the server\'s connect command', async () => {
    const user = userEvent.setup();
    mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: created }, { path: '/health', body: { status: 'ok', version: '0.2.7' } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Linux', user);
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    expect(await screen.findByText('sudo apt install ./ilios-agent_0.2.7-1_amd64.deb')).toBeInTheDocument();
    expect(screen.getByText('sudo dnf install ./ilios-agent-0.2.7-1.x86_64.rpm')).toBeInTheDocument();
    expect(screen.getByText('sudo ilios-agent enroll --bundle LINUX-CMD')).toBeInTheDocument();
    expect(screen.queryByText(/msiexec/)).not.toBeInTheDocument();
  });

  it('several computers: shows the unattended command and stays open until the last one connected', async () => {
    const user = userEvent.setup();
    const rec = { ...record, max_uses: 3, uses: 0 };
    let uses = 0;
    mockServer([
      { method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: rec } },
      { path: '/enrollment-tokens', body: () => ({ items: [{ ...rec, uses }], total: 1, limit: 500, offset: 0 }) },
      { path: '/systems', body: systems },
      { path: '/health', body: { status: 'ok', version: '0.2.7' } },
      { path: '/agents', body: () => (uses ? { items: [connected], total: 1, limit: 500, offset: 0 } : empty) },
    ]);
    const { qc } = renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.clear(screen.getByLabelText(/^Number of computers/));
    await user.type(screen.getByLabelText(/^Number of computers/), '3');
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    expect(await screen.findByText('msiexec /i ilios-agent-0.2.7-x64.msi /qn ENROLL_BUNDLE_FILE=C:\\path\\bundle.txt')).toBeInTheDocument();
    uses = 1;
    await qc.invalidateQueries();
    expect(await screen.findByText('1 of 3 connected', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByText('Waiting for the other computers.')).toBeInTheDocument();
    expect(screen.queryByText('All computers are connected.')).not.toBeInTheDocument();
    uses = 3;
    await qc.invalidateQueries();
    expect(await screen.findByText('All computers are connected.')).toBeInTheDocument();
  });

  it('refuses a number of computers the server would refuse', async () => {
    const user = userEvent.setup();
    mockServer(routes());
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.clear(screen.getByLabelText(/^Number of computers/));
    expect(screen.getByText('Enter a number from 1 to 10000.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create install code' })).toBeDisabled();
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
    await choose('Windows', user);
    await user.click(screen.getByRole('button', { name: 'Create install code' }));
    await screen.findByText(/valid 24 h/);
    expect(calls.find((c) => c.method === 'POST' && c.path === '/systems')?.body).toEqual(newSystemBody('Lab box', 'lab'));
  });

  it('leaves the lifetime to the setting, and names the one the server gave', async () => {
    const rec = { ...record, expires_at: new Date(NOW + 72 * 3_600_000).toISOString() };
    const { calls } = mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: rec } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Linux');
    await userEvent.click(await screen.findByRole('button', { name: 'Create install code' }));
    expect(await screen.findByText(/valid 72 h/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).not.toHaveProperty('expires_in_hours');
  });

  it('words the validity as a duration with the end date, not as "in 1d"', async () => {
    const user = userEvent.setup();
    const t0 = Date.now();
    const rec = { ...record, created_at: new Date(t0).toISOString(), expires_at: new Date(t0 + 86_400_000).toISOString() };
    mockServer(routes([{ method: 'POST', path: '/enrollment-tokens', status: 201, body: { ...created, record: rec } }]));
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.click(await screen.findByRole('button', { name: 'Create install code' }));
    const banner = await screen.findByText(/shown only once/);
    expect(banner).toHaveTextContent(/Valid for 1 day \(until .+\), for 1 computer\./);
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
    await choose('Windows', user);
    await user.click(await screen.findByRole('button', { name: 'Create install code' }));
    await user.click(await screen.findByRole('button', { name: 'The agent is installed already, only connect it' }));
    const block = (await screen.findByText(/SERVICE-START/)).closest('pre') ?? (await screen.findByText(/SERVICE-START/));
    expect(block.textContent).toBe(commandLines(win));
    const text = document.body.textContent ?? '';
    expect(text.match(/\/inheritance:r/g)).toHaveLength(1);
    expect(text.indexOf('--bundle-stdin')).toBeLessThan(text.indexOf('/inheritance:r'));
    expect(text.indexOf('/inheritance:r')).toBeLessThan(text.indexOf('/reset'));
  });

  it('replaces the waiting state once the shown code was revoked, expired or used up', async () => {
    const user = userEvent.setup();
    const revoked = { ...record, revoked_at: '2026-12-18T11:00:00Z' };
    mockServer([
      { method: 'POST', path: '/enrollment-tokens', status: 201, body: created },
      { path: '/enrollment-tokens', body: { items: [revoked], total: 1, limit: 500, offset: 0 } },
      { path: '/systems', body: systems },
      { path: '/agents', body: empty },
    ]);
    renderPage(<EnrollmentPage />, { url: `/agents/enroll?system_id=${sysId}` });
    await choose('Windows', user);
    await user.click(await screen.findByRole('button', { name: 'Create install code' }));
    expect((await screen.findAllByText(/This install code was revoked\./)).length).toBeGreaterThan(0);
    expect(screen.queryByText('No computer has connected yet.')).not.toBeInTheDocument();
    const another = screen.getAllByRole('button', { name: 'Create another code' });
    expect(another.length).toBeGreaterThan(0);
    await user.click(another[another.length - 1]!);
    expect(screen.getByRole('button', { name: 'Create install code' })).toBeInTheDocument();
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

  it('ignores agents that enrolled before the code was created', () => {
    expect(connectedAgents([{ ...connected, enrolled_at: new Date(NOW - 3_600_000).toISOString() }], record.created_at)).toEqual([]);
    expect(connectedAgents([connected], record.created_at)).toHaveLength(1);
  });

  it('counts by the code itself, never above the total, and by the new agents while the list does not know the code', () => {
    const r = { ...record, max_uses: 50, uses: 0 };
    expect(enrollProgress(r, [{ ...r, uses: 12 }], [connected])).toEqual({ connected: 12, total: 50, complete: false });
    expect(enrollProgress(r, [], [connected])).toEqual({ connected: 1, total: 50, complete: false });
    expect(enrollProgress(r, [{ ...r, uses: 50 }], [])).toMatchObject({ complete: true });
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

  it('names the install code in the revoke dialog and says what happens', async () => {
    const user = userEvent.setup();
    const { calls } = mockServer(
      [{ path: '/enrollment-tokens', body: tokens }, { method: 'DELETE', path: `/enrollment-tokens/${tokens.items[0]!.id}`, status: 204, body: undefined }, { path: '/systems', body: systems }],
      { role: 'operator' },
    );
    renderPage(<EnrollmentTokens />);
    await screen.findByRole('table');
    await user.click(screen.getByRole('button', { name: 'Revoke' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('heading', { name: 'Revoke install code "fresh"?' })).toBeInTheDocument();
    expect(dialog).toHaveTextContent('Computers that are already connected stay connected');
    expect(dialog).toHaveTextContent('The code can no longer be used');
    expect(dialog.textContent).not.toMatch(/enrollment token/i);
    await user.click(within(dialog).getByRole('button', { name: 'Revoke' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true));
    expect(await screen.findByText('Install code revoked')).toBeInTheDocument();
  });

  it('uses "install code" wording in the empty states', async () => {
    mockServer([{ path: '/enrollment-tokens', body: empty }, { path: '/systems', body: systems }], { role: 'operator' });
    renderPage(<EnrollmentTokens />);
    expect(await screen.findByText(/No install codes yet/)).toBeInTheDocument();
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
