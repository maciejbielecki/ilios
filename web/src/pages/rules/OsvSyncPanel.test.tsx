import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { OsvSync } from '../../api/intake';
import type { Agent } from '../../api/types';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { ecosystemsOf, OsvSyncPanel } from './OsvSyncPanel';

const off: OsvSync = {
  enabled: false, base_url: 'https://osv-vulnerabilities.storage.googleapis.com', interval_hours: 24, ecosystems: [],
  available: [{ ecosystem: 'Debian', in_inventory: true }, { ecosystem: 'Ubuntu', in_inventory: true }, { ecosystem: 'npm', in_inventory: false }],
};
const eco = { ecosystem: 'Debian', last_result: 'ok' as const, last_error: '', last_counts: { read: 5, stored: 4000, withdrawn: 2, skipped: 1 }, failures: 0, next_run_at: '2026-12-24T00:00:00Z', last_attempt_at: null, last_success_at: '2026-12-23T00:00:00Z', last_changed_at: null };
const computer = (os_name: string, more: object = {}) => ({ id: os_name, name: os_name, hostname: os_name, os_family: 'linux', os_name, status: 'active', ...more }) as Agent;

const open = (sync: OsvSync, more: MockRoute[] = [], opts: Parameters<typeof mockServer>[1] = {}) => {
  const server = mockServer([{ path: '/vulnerabilities/sync', body: sync }, { path: '/agents', body: { items: [computer('Debian GNU/Linux')], total: 1 } }, ...more], opts);
  renderPage(<OsvSyncPanel />);
  return server;
};

describe('Synchronisation of vulnerability data', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('chooses what the computers run, says how large the download is and switches on', async () => {
    const { calls } = open(off, [{ method: 'PUT', path: '/vulnerabilities/sync', body: { ...off, enabled: true, ecosystems: [eco] } }]);
    await waitFor(() => expect(screen.getByRole('checkbox', { name: /^Debian \(1 of your computers\)/ })).toBeChecked());
    expect(screen.getByRole('checkbox', { name: 'Ubuntu' })).not.toBeChecked();
    expect(screen.queryByRole('checkbox', { name: 'npm' })).not.toBeInTheDocument();
    expect(screen.getByText(/up to 2 GiB/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('checkbox', { name: 'Ubuntu' }));
    await userEvent.click(screen.getByRole('button', { name: 'Switch on' }));
    expect(await screen.findByText('Synchronisation is on')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ enabled: true, ecosystems: ['Debian', 'Ubuntu'], interval_hours: 24, base_url: off.base_url });
  });

  it('cannot be switched on without a choice', async () => {
    open(off, [], {});
    const debian = await screen.findByRole('checkbox', { name: /^Debian/ });
    await waitFor(() => expect(debian).toBeChecked());
    await userEvent.click(debian);
    expect(screen.getByRole('button', { name: 'Switch on' })).toBeDisabled();
  });

  it('shows the state of each list with its error, starts a download and switches off after a question', async () => {
    const failed = { ...eco, ecosystem: 'Ubuntu', last_result: 'failed' as const, last_error: 'the download took too long' };
    const { calls } = open({ ...off, enabled: true, ecosystems: [eco, failed] }, [
      { method: 'POST', path: '/vulnerabilities/sync/run', status: 202, body: off },
      { method: 'PUT', path: '/vulnerabilities/sync', body: off },
    ]);
    const table = within(await screen.findByRole('table', { name: 'Lists of known vulnerabilities' }));
    expect(table.getByText('Up to date')).toBeInTheDocument();
    expect(table.getByText('the download took too long')).toBeInTheDocument();
    expect(screen.getByText(/1 list could not be updated/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Download now' }));
    expect(await screen.findByText('Download started')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Switch off' }));
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Switch off' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ enabled: false }));
  });

  it('a viewer reads that it is off and who can change it', async () => {
    open({ ...off, base_url: null }, [], { role: 'viewer' });
    expect(await screen.findByText(/role operator or administrator can switch it on/)).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
  });

  it('recognises the distributions by the name the agent reports', () => {
    const list = [computer('openSUSE Leap'), computer('SUSE Linux Enterprise Server'), computer('Red Hat Enterprise Linux'), computer('Ubuntu', { status: 'revoked' }), computer('Arch Linux'), computer('Windows 11 Pro', { os_family: 'windows' })];
    expect([...ecosystemsOf(list)]).toEqual([['openSUSE', 1], ['SUSE', 1], ['Red Hat', 1]]);
  });
});
