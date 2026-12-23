import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router';
import type { Device, DeviceList } from '../../api/intake';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { systemSentence, systemsSentence } from '../systems/systemSummary';
import type { SystemRecord } from '../../api/types';
import AgentDetailPage from './AgentDetailPage';
import AgentsPage from './AgentsPage';
import { deviceState, devicesSummary } from './DevicesPanel';

const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
const device = (more: Partial<Device>): Device => ({
  id: 'd1', name: 'Office router', address: '192.168.1.1', description: '', system_id: 's1', system_name: 'Office', enabled: true, silence_minutes: 60, max_per_minute: 6000,
  last_message_at: ago(1), silent: false, received: 1200, dropped: 0, last_dropped_at: null, created_at: ago(9999), updated_at: ago(9999), ...more,
});
const on: DeviceList['listeners'] = { udp: { configured: '0.0.0.0:5514', listening: '0.0.0.0:5514', error: null } };
const sender = { address: '192.168.1.9', transport: 'udp', messages: 41, first_seen: ago(5), last_seen: ago(1), hostname: 'nas', app: 'sshd', sample: '<38>nas sshd: hello' };

const open = (list: DeviceList, more: MockRoute[] = [], opts: Parameters<typeof mockServer>[1] = {}, url = '/agents?tab=devices') => {
  const server = mockServer(
    [
      { path: '/devices', body: list },
      { path: '/devices/unknown', body: { items: [sender], dropped: 0 } },
      { path: '/systems', body: { items: [{ id: 's1', name: 'Office' }], total: 1 } },
      ...more,
    ],
    opts,
  );
  const view = renderPage(
    <Routes>
      <Route path="/agents" element={<AgentsPage />} />
      <Route path="/agents/:id" element={<AgentDetailPage />} />
    </Routes>,
    { url },
  );
  return { ...server, ...view };
};

describe('Devices without an agent', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('says step by step how to switch the intake on', async () => {
    open({ items: [], listeners: {} });
    expect(await screen.findByText(/udp_bind = "0\.0\.0\.0:5514"/)).toBeInTheDocument();
    expect(screen.getAllByRole('listitem').length).toBeGreaterThanOrEqual(5);
    expect(screen.getByText(/only for your own network/)).toBeInTheDocument();
    expect(screen.queryByText('Unknown senders')).not.toBeInTheDocument();
  });

  it('registers an unknown sender with its address filled in', async () => {
    const { calls } = open({ items: [], listeners: on }, [{ method: 'POST', path: '/devices', status: 201, body: device({}) }]);
    await userEvent.click(await screen.findByRole('button', { name: /^Register 192\.168\.1\.9/ }));
    const form = within(await screen.findByRole('dialog'));
    expect(form.getByLabelText(/^Address of the device/)).toHaveValue('192.168.1.9');
    expect(form.getByLabelText(/^Name/)).toHaveValue('nas');
    await userEvent.selectOptions(await form.findByRole('combobox', { name: 'System' }), 's1');
    await userEvent.click(form.getByRole('checkbox', { name: 'Tell me when it goes silent' }));
    const minutes = form.getByLabelText('Silent after (minutes)');
    await userEvent.clear(minutes);
    expect(form.getByRole('button', { name: 'Register' })).toBeDisabled();
    await userEvent.type(minutes, '90');
    await userEvent.click(form.getByRole('button', { name: 'Register' }));
    expect(await screen.findByText('Device registered')).toBeInTheDocument();
    // `enabled` is not a field of a new device: the server refuses it
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ name: 'nas', address: '192.168.1.9', system_id: 's1', description: '', silence_minutes: 90, max_per_minute: 6000 });
  });

  it('shows silent devices and dropped messages, opens one and changes it', async () => {
    const list = { items: [device({ silent: true }), device({ id: 'd2', name: 'Firewall', dropped: 77, last_dropped_at: ago(5) })], listeners: on };
    const { calls } = open(list, [{ method: 'PATCH', path: '/devices/d1', status: 409, body: apiError('address_in_use', '10.0.0.0/8 is already registered as Firewall') }]);
    expect(await screen.findByText(/1 device is silent\. 1 device sent more than it may/)).toBeInTheDocument();
    await userEvent.click(screen.getByText('Office router'));
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getByText(/silent for longer than you allowed/)).toBeInTheDocument();
    expect(drawer.getByRole('link', { name: 'Show its events' })).toHaveAttribute('href', '/logs?agent=d1');
    await userEvent.click(drawer.getByRole('button', { name: 'Edit' }));
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Tell me when it goes silent' }));
    await userEvent.click(screen.getByRole('switch', { name: 'Accept messages from this device' }));
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/already registered as Firewall/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PATCH')?.body).toMatchObject({ enabled: false, silence_minutes: null });
  });

  it('keeps the section with a wrong number open, so that the reason for the disabled button is in sight', async () => {
    const { calls } = open({ items: [], listeners: on }, [{ method: 'POST', path: '/devices', status: 201, body: device({}) }]);
    await userEvent.click(await screen.findByRole('button', { name: /^Register 192\.168\.1\.9/ }));
    const form = within(await screen.findByRole('dialog'));
    await userEvent.click(form.getByRole('button', { name: 'More settings' }));
    await userEvent.clear(form.getByLabelText(/^Most messages per minute/));
    await userEvent.click(form.getByRole('button', { name: 'More settings' }));
    expect(form.getByText('Enter a number.')).toBeInTheDocument();
    await userEvent.type(form.getByLabelText(/^Most messages per minute/), '100');
    expect(form.getByLabelText(/^Most messages per minute/)).toHaveValue('100');
  });

  it('a viewer sees the devices but no senders and no buttons', async () => {
    const { calls } = open({ items: [device({})], listeners: on }, [], { role: 'viewer' });
    expect(await screen.findByText('Office router')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add device' })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Install codes' })).not.toBeInTheDocument();
    expect(calls.some((c) => c.path === '/devices/unknown')).toBe(false);
  });

  it('a link to an agent that is a device arrives at the device', async () => {
    const { router } = open({ items: [device({})], listeners: on }, [{ path: '/agents/d1', status: 404, body: apiError('not_found', 'agent not found') }, { path: '/devices/d1', body: device({}) }], {}, '/agents/d1');
    await waitFor(() => expect(router.state.location.search).toBe('?tab=devices&device=d1'));
    expect(within(await screen.findByRole('dialog')).getByText('192.168.1.1')).toBeInTheDocument();
  });

  it('names the state of a device and of the port', () => {
    expect([{}, { enabled: false }, { silent: true }, { last_dropped_at: ago(5) }, { last_dropped_at: ago(500) }, { last_message_at: null, silent: null }].map((x) => deviceState(device(x)))).toEqual(['ok', 'off', 'silent', 'losing', 'ok', 'waiting']);
    const broken = devicesSummary({ items: [device({})], listeners: { udp: { configured: '0.0.0.0:514', listening: null, error: 'address in use' } } });
    expect(broken).toEqual({ tone: 'bad', text: 'ILIOS cannot receive messages of devices (UDP 0.0.0.0:514: address in use).' });
  });

  it('a system that has only devices is not called empty', () => {
    const s = { id: 's1', name: 'Office', agent_count: 0, online_count: 0, device_count: 2, open_incidents: 0 } as SystemRecord;
    expect(systemSentence(s).sentence).toMatch(/2 devices that send their log/);
    expect(systemsSentence([s]).sentence).not.toMatch(/without any host/);
  });
});
