import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import updates from '../../test/fixtures/reports/agent-updates.json';
import { apiError, mockServer, renderPage } from '../../test/harness';
import { AgentUpdatesTab } from './AgentUpdatesTab';

describe('Agent updates', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('lists published builds with OS chip and hash', async () => {
    mockServer([{ path: '/agent-updates', body: updates }]);
    renderPage(<AgentUpdatesTab />);
    expect(await screen.findByText('0.0.0-fib.1')).toBeInTheDocument();
    expect(screen.getByTitle('Windows')).toBeInTheDocument();
    expect(screen.getByText('fi-b integration test upload')).toBeInTheDocument();
    expect(screen.getByText('c36652e744cc1ac2…')).toBeInTheDocument();
  });

  it('shows the server field error of a refused upload', async () => {
    const { calls } = mockServer([
      { path: '/agent-updates', body: updates },
      { method: 'POST', path: '/agent-updates', status: 422, body: apiError('validation_failed', 'invalid input', { fields: { version: 'use letters, digits, ".", "-" and "+"' } }) },
    ]);
    renderPage(<AgentUpdatesTab />);
    await userEvent.click(await screen.findByRole('button', { name: /Publish build/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/^Version/), 'bad version');
    fireEvent.change(within(dialog).getByLabelText(/^File/), { target: { files: [new File(['x'], 'agent.deb')] } });
    await userEvent.click(within(dialog).getByRole('button', { name: 'Upload' }));
    expect(await within(dialog).findByText(/use letters, digits/)).toBeInTheDocument();
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path === '/agent-updates')).toBe(true));
  });

  it('keeps the warning on screen when the server could not read the version', async () => {
    mockServer([
      { path: '/agent-updates', body: updates },
      { method: 'POST', path: '/agent-updates', status: 201, body: { ...updates.items[0], version: '9.9.9', warning: 'the version could not be read from this file' } },
    ]);
    renderPage(<AgentUpdatesTab />);
    await userEvent.click(await screen.findByRole('button', { name: /Publish build/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/^Version/), '9.9.9');
    fireEvent.change(within(dialog).getByLabelText(/^File/), { target: { files: [new File(['x'], 'agent.deb')] } });
    await userEvent.click(within(dialog).getByRole('button', { name: 'Upload' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Make sure that it really is version 9.9.9');
  });

  it('admins (updates:manage) can publish and remove; the dialog says the build is offered at once', async () => {
    mockServer([{ path: '/agent-updates', body: updates }], { role: 'admin' });
    renderPage(<AgentUpdatesTab />);
    await screen.findByText('0.0.0-fib.1');
    expect(screen.getByRole('button', { name: /Remove/ })).toBeInTheDocument();
    expect(screen.queryByText(/reserved for administrators/)).not.toBeInTheDocument();
    expect(screen.getByText(/offered to every agent of the matching system type at its next check-in/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Publish build/ }));
    expect(within(await screen.findByRole('dialog')).getByText(/offered to every matching agent at once/)).toBeInTheDocument();
  });

  it('operators (agents:write but no updates:manage) see the list but cannot publish or remove', async () => {
    mockServer([{ path: '/agent-updates', body: updates }], { role: 'operator' });
    renderPage(<AgentUpdatesTab />);
    await screen.findByText('0.0.0-fib.1');
    expect(screen.queryByRole('button', { name: /Publish build/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Remove/ })).not.toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('Publishing and removing agent updates is reserved for administrators (permission updates:manage)');
  });

  it('says which computers updated and which need an installation by hand', async () => {
    const b = { ...updates.items[0]!, version: '0.2.0', os: 'windows', arch: 'x86_64', package: 'msi', enabled: true };
    const a = (id: string, agent_version: string, online = true) => ({ id, name: id, hostname: id, os_family: 'windows', arch: 'x86_64', status: 'active', online, agent_version });
    mockServer([
      { path: '/agent-updates', body: { ...updates, items: [b] } },
      { path: '/agents', body: { items: [a('pc-new', '0.2.0'), a('pc-old', '0.1.0'), a('pc-stuck', '0.1.0'), a('pc-off', '0.1.0', false)], total: 4, limit: 500, offset: 0 } },
      { path: '/agents/pc-stuck', body: { ...a('pc-stuck', '0.1.0'), health: { last_error: 'update 0.2.0 available — manual installation required (msi package; set update.allow_package_updates = true to install automatically)' } } },
      { path: '/agents/pc-old', body: { ...a('pc-old', '0.1.0'), health: {} } },
    ]);
    renderPage(<AgentUpdatesTab />);
    await waitFor(() => expect(screen.getByTestId('updates-manual')).toHaveTextContent('Install by hand1'));
    expect(screen.getByTestId('updates-updated')).toHaveTextContent('Updated1');
    expect(screen.getByTestId('updates-waiting')).toHaveTextContent('Waiting1');
    expect(screen.getByTestId('updates-offline')).toHaveTextContent('Not connected1');
    expect(screen.getByRole('link', { name: 'pc-stuck' })).toHaveAttribute('href', '/agents/pc-stuck');
    expect(screen.getByText('allow_package_updates = true')).toBeInTheDocument();
  });

  it('hides publish and remove from a viewer', async () => {
    mockServer([{ path: '/agent-updates', body: updates }], { role: 'viewer' });
    renderPage(<AgentUpdatesTab />);
    await screen.findByText('0.0.0-fib.1');
    expect(screen.queryByRole('button', { name: /Publish build/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Remove/ })).not.toBeInTheDocument();
  });
});
