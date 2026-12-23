import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ProfileDiff } from '../../api/operations';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { resetUrlStatePending } from '../../lib/urlState';
import { ProfilesTab } from './ProfilesTab';
import { changeWords, diffSentence, keptWords } from './profileText';

const list = (items: unknown[]) => ({ items, total: items.length, limit: 500, offset: 0 });
const profile = (id: string, name: string) => ({ id, name, description: `${name} text`, version: 2, policy: {}, modules: {} });
const diff: ProfileDiff = {
  scope_type: 'global', scope_id: null, profile: 'minimal', version: 2, agents_affected: 5, agents_changed: 3, agents_with_own_profile: 1,
  changes: [
    { module_id: 'linux.process', field: 'enabled', from: true, to: false, os: ['linux'], agents: 3 },
    { module_id: null, field: 'buffer_max_mb', from: 256, to: 1024, os: ['linux', 'windows'], agents: 5 },
  ],
  kept: [{ module_id: 'agent.fim', field: 'enabled', value: true, profile_value: false, agents: 5 }],
};
const assignment = { scope_type: 'global', scope_id: null, scope_name: null, profile: 'server', version: 1, newer_version: 2, applied_by: null, applied_at: '2026-12-20T10:00:00Z' };
const routes = (assigned: unknown[]): MockRoute[] => [
  { path: '/collection-profiles', body: list([profile('workstation', 'Workstation'), profile('server', 'Server'), profile('minimal', 'Minimal')]) },
  { path: '/collection-profiles/assignments', body: list(assigned) },
  { path: '/module-catalog', body: list([{ id: 'linux.process', name: 'Processes' }, { id: 'agent.fim', name: 'File integrity' }]) },
  { path: '/systems', body: list([]) },
  { method: 'POST', path: '/collection-profiles/diff', body: diff },
  { method: 'PUT', path: '/collection-profiles/assignments', body: diff },
];

beforeEach(() => resetUrlStatePending());
afterEach(() => vi.unstubAllGlobals());

describe('Collection profiles', () => {
  it('puts changes into words', () => {
    expect(changeWords(diff.changes[0]!)).toBe('is turned off');
    expect(changeWords(diff.changes[1]!)).toBe('Local buffer limit (MiB): 256 → 1024');
    expect(keptWords(diff.kept[0]!)).toBe('stays on');
    expect(diffSentence(diff)).toBe('Something changes on 3 of 5 computers.');
    expect(diffSentence({ ...diff, changes: [] })).toMatch(/^Nothing changes/);
    expect(diffSentence({ ...diff, agents_affected: 0 })).toMatch(/^No computer is affected now/);
  });

  it('shows what changes and what stays before anything is applied', async () => {
    const { calls } = mockServer(routes([]));
    renderPage(<ProfilesTab canWrite />);
    expect(await screen.findByRole('radio', { name: /No profile \(in use\)/ })).toBeChecked();
    expect(calls.some((c) => c.path.endsWith('/diff'))).toBe(false);
    await userEvent.click(screen.getByRole('radio', { name: /Minimal/ }));
    const view = await screen.findByTestId('profile-diff');
    expect(view).toHaveTextContent('Something changes on 3 of 5 computers.');
    expect(await within(view).findByText('Processes')).toBeInTheDocument();
    expect(within(view).getByText('(3 computers)')).toBeInTheDocument();
    expect(view).toHaveTextContent('1 computer keeps the profile that was chosen for it');
    expect(view).toHaveTextContent(/Your own settings that stay.*File integrity.*stays on/);
    expect(calls.some((c) => c.method === 'PUT')).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'Apply the profile' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ scope_type: 'global', scope_id: null, profile: 'minimal' }));
  });

  it('offers the newer version of the profile in use', async () => {
    const { calls } = mockServer(routes([assignment]));
    renderPage(<ProfilesTab canWrite />);
    expect(await screen.findByText(/This profile changed with a newer version of ILIOS/)).toBeInTheDocument();
    await screen.findByTestId('profile-diff');
    expect(calls.find((c) => c.path.endsWith('/diff'))?.body).toMatchObject({ profile: 'server' });
    expect(screen.getByRole('button', { name: 'Apply the profile' })).toBeEnabled();
  });

  it('asks for the system first, and lets readers only look', async () => {
    mockServer(routes([]), { role: 'viewer' });
    const first = renderPage(<ProfilesTab canWrite={false} />, { url: '/?scope_type=system' });
    expect(await screen.findByText(/Choose a system to see/)).toBeInTheDocument();
    expect(screen.queryByRole('radio')).not.toBeInTheDocument();
    first.unmount();
    renderPage(<ProfilesTab canWrite={false} />);
    await userEvent.click(await screen.findByRole('radio', { name: /Minimal/ }));
    await screen.findByTestId('profile-diff');
    expect(screen.queryByRole('button', { name: 'Apply the profile' })).not.toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('modules:write');
  });
});
