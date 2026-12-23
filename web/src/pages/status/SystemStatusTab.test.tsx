import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { SystemStatus } from '../../api/types';
import { deadDatabase, lowDisk, starting, systemStatus } from '../../test/fixtures/status';
import { settingsPayload } from '../../test/fixtures/settings';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import SettingsPage from '../settings/SettingsPage';

const HEARTBEAT = '/settings/monitoring.heartbeat_url';
const URL_LABEL = 'Address of the monitoring service';

function open(status: SystemStatus | MockRoute, role: 'admin' | 'viewer' = 'admin', extra: MockRoute[] = []) {
  const route = 'path' in status ? (status as MockRoute) : { path: '/system/status', body: status };
  const server = mockServer([route, { path: '/settings', body: settingsPayload }, ...extra], { role });
  return { ...server, ...renderPage(<SettingsPage />, { url: '/settings?tab=status' }) };
}
const row = async (name: string) => within(await screen.findByRole('list', { name: 'Parts of ILIOS' })).getByText(name).closest('li')!;

describe('System status', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it('has one row per part with its state in words, and nothing to do while all works', async () => {
    open(systemStatus());
    expect(await screen.findByText('All parts of ILIOS work.')).toBeInTheDocument();
    const list = screen.getByRole('list', { name: 'Parts of ILIOS' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(7);
    expect(await row('Disk space')).toHaveTextContent('OK');
    expect(await row('Disk space')).toHaveTextContent('120.5 GB are free');
    expect(screen.queryByText('What to do:')).not.toBeInTheDocument();
  });

  it('leads from the intake of devices and the downloads to their pages', async () => {
    const status = systemStatus();
    const part = (id: string, name: string, detail: string) => ({ id, name, state: 'warning' as const, detail, data: {} });
    open({ ...status, state: 'warning', components: [...status.components, part('syslog', 'Syslog intake', 'Cannot receive syslog messages (udp 0.0.0.0:5514: in use).'), part('downloads', 'Downloads', 'Not up to date: OSV Debian: the download took too long.')] });
    expect(within(await row('Messages of devices (syslog)')).getByRole('link')).toHaveAttribute('href', '/agents?tab=devices');
    expect(within(await row('Downloaded lists')).getByRole('link')).toHaveAttribute('href', '/rules?tab=lists');
  });

  it('says what to do about the parts that do not work, and leads there', async () => {
    open(systemStatus({ database: deadDatabase, disk: lowDisk }));
    expect(await screen.findByText('2 parts of ILIOS need your attention.')).toBeInTheDocument();
    const database = await row('Database');
    expect(database).toHaveTextContent('Problem');
    expect(database).toHaveTextContent('The database does not answer.');
    expect(database).toHaveTextContent('What to do: Check that the PostgreSQL service is running');
    const disk = await row('Disk space');
    expect(disk).toHaveTextContent('Needs attention');
    expect(within(disk).getByRole('link', { name: 'Change how long events are kept' })).toHaveAttribute('href', '/settings?tab=general');
    expect(screen.getAllByText('What to do:')).toHaveLength(2);
  });

  it('names the channels that do not deliver, since when and why', async () => {
    const failing_channels = [{ id: 'c1', name: 'Team mail', since: '2026-12-22T08:00:00Z', last_failure_at: '2026-12-22T09:30:00Z', error: 'connect: os error 10061' }];
    open(systemStatus({ notifications: { state: 'warning', detail: 'The latest message to these channels did not arrive: Team mail. This ends when a message arrives; a test message counts.', data: { failing_channels } } }));
    const list = within(await row('Notifications')).getByRole('list', { name: 'Channels that do not deliver' });
    expect(within(list).getByRole('link', { name: 'Team mail' })).toHaveAttribute('href', '/notifications?tab=channels');
    expect(list).toHaveTextContent(/fails since .*2026.*, last attempt/);
    expect(list).toHaveTextContent('The target refused the connection');
  });

  it('shows a part this console does not know, with the words of the server', async () => {
    const s = systemStatus();
    open({ ...s, state: 'warning', components: [...s.components, { id: 'queue', name: 'Message queue', state: 'warning', detail: 'It is slow.', data: {} }] });
    expect(await row('Message queue')).toHaveTextContent('It is slow.');
    expect(await row('Message queue')).toHaveTextContent('The server log says more about it.');
  });

  it('does not raise an alarm while the server is starting', async () => {
    open(starting);
    expect(await screen.findByText(/The server has just started and is still checking itself/)).toBeInTheDocument();
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument();
  });

  it('says that the server cannot be asked, and asks again on request', async () => {
    let down = true;
    open({ path: '/system/status', status: () => (down ? 503 : 200), body: () => (down ? apiError('unavailable', 'the database is not available') : systemStatus()) });
    expect(await screen.findByText(/the database is not available/)).toBeInTheDocument();
    down = false;
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('All parts of ILIOS work.')).toBeInTheDocument();
  });

  it.each<[string, Partial<SystemStatus>, RegExp]>([
    ['off', {}, /No external monitor is set. If this server stops, nobody is told./],
    ['waiting', { heartbeat: { enabled: true, last_at: null, last_error: null } }, /The first sign of life is sent within a minute/],
    ['sent', { heartbeat: { enabled: true, last_at: '2026-12-22T09:59:30Z', last_error: null } }, /The monitor accepted the last sign of life/],
    ['refused', { heartbeat: { enabled: true, last_at: '2026-12-22T09:59:30Z', last_error: 'connection refused' } }, /The monitor did not accept the last sign of life .*connection refused/],
    ['paused', { state: 'failed', heartbeat: { enabled: true, last_at: null, last_error: null } }, /No sign of life is sent while a part of ILIOS has a problem/],
  ])('external monitor: %s', async (_name, over, text) => {
    open(systemStatus({}, over));
    const panel = (await screen.findByRole('heading', { name: 'External monitor' })).closest('section')!;
    expect(panel.textContent).toMatch(text);
  });

  it('saves the address and explains why a server cannot report its own end', async () => {
    const { calls } = open(systemStatus(), 'admin', [{ method: 'PUT', path: HEARTBEAT, body: {} }]);
    const field = await screen.findByLabelText(URL_LABEL);
    expect(screen.getByText(/A server that has stopped cannot report it itself/)).toBeInTheDocument();
    const form = field.closest('form')!;
    expect(within(form).getByRole('button', { name: 'Save' })).toBeDisabled();
    await userEvent.type(field, ' https://monitor.example.org/ping/1 ');
    await userEvent.click(within(form).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ value: 'https://monitor.example.org/ping/1' }));
  });

  it('keeps what was typed and says in plain words what is wrong with it', async () => {
    open(systemStatus(), 'admin', [
      { method: 'PUT', path: HEARTBEAT, status: 422, body: apiError('validation_failed', 'value: not a valid URL (relative URL without a base)', { fields: { value: 'x' } }) },
    ]);
    const field = await screen.findByLabelText(URL_LABEL);
    await userEvent.type(field, 'monitor{Enter}');
    expect(await screen.findByText('Enter a complete web address that starts with https:// or http://.')).toBeInTheDocument();
    expect(field).toHaveValue('monitor');
  });

  it('changes the limit of free disk space, whole numbers only', async () => {
    const { calls } = open(systemStatus(), 'admin', [{ method: 'PUT', path: '/settings/monitoring.min_free_disk_mb', body: {} }]);
    const field = await screen.findByLabelText('Warn when less is free than');
    expect(field).toHaveValue('2048');
    await userEvent.clear(field);
    await userEvent.type(field, '5 GB{Enter}');
    expect(await screen.findByText('Enter a whole number, for example 2048.')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
    await userEvent.clear(field);
    await userEvent.type(field, '5120{Enter}');
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ value: 5120 }));
  });

  it('shows a viewer the state, without settings and without links that lead nowhere', async () => {
    const { calls } = open(systemStatus({ disk: lowDisk }), 'viewer');
    expect(await row('Disk space')).toHaveTextContent('What to do:');
    expect(screen.queryByRole('link', { name: 'Change how long events are kept' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(URL_LABEL)).not.toBeInTheDocument();
    expect(calls.some((c) => c.path === '/settings')).toBe(false);
  });
});
