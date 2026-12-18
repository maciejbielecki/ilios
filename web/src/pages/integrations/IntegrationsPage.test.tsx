import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ChannelKind, JsonSchema, NotificationChannel } from '../../api/types';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import kindsJson from '../../test/fixtures/integrations/channel-kinds.json';
import channelsJson from '../../test/fixtures/integrations/channels.json';
import policiesJson from '../../test/fixtures/integrations/policies.json';
import deliveriesJson from '../../test/fixtures/integrations/deliveries.json';
import IntegrationsPage, { channelConfigPatch, editableConfig, storedSecretPaths } from './IntegrationsPage';

const kinds = kindsJson as unknown as ChannelKind[];
const channels = channelsJson as unknown as NotificationChannel[];
const ntfy = channels.find((c) => c.name === 'fi-c-ntfy')!;
const ntfySchema = kinds.find((k) => k.kind === 'ntfy')!.config_schema as JsonSchema;

function routes(extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/notifications/channel-kinds', body: kinds },
    { path: '/notifications/channels', body: channels },
    { path: '/notifications/policies', body: policiesJson },
    { path: '/notifications/deliveries', body: deliveriesJson },
    { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
  ];
}

function rowOf(name: string): HTMLElement {
  const cell = screen.getByText(name, { selector: 'strong' });
  return cell.closest('tr')!;
}

describe('Integrations — channels', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('treats masked secrets as stored and never sends them back', () => {
    expect([...storedSecretPaths(ntfySchema, ntfy.config)]).toEqual(['access_token']);
    const form = editableConfig(ntfySchema, ntfy.config);
    expect(form).not.toHaveProperty('access_token');
    // unchanged form → empty patch (secret kept by omission)
    expect(channelConfigPatch(ntfySchema, ntfy.config, form)).toEqual({});
    // changed topic only
    expect(channelConfigPatch(ntfySchema, ntfy.config, { ...form, topic: 'ops' })).toEqual({ topic: 'ops' });
    // explicit removal of the stored token → null
    expect(channelConfigPatch(ntfySchema, ntfy.config, { ...form, access_token: null })).toEqual({ access_token: null });
    // new token typed → sent
    expect(channelConfigPatch(ntfySchema, ntfy.config, { ...form, access_token: 'tk_new' })).toEqual({ access_token: 'tk_new' });
  });

  it('lists real channels and shows the server result of a test send', async () => {
    const { calls } = mockServer(
      routes([
        {
          method: 'POST',
          path: `/notifications/channels/${ntfy.id}/test`,
          body: { attempts: 1, delivery_id: '01a28883-50bc-754f-b870-e61f16c77b39', detail: 'message published', error_code: null, ok: true },
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<IntegrationsPage />, { url: '/integrations' });
    await screen.findByText('fi-c-ntfy', { selector: 'strong' });
    await userEvent.click(within(rowOf('fi-c-ntfy')).getByRole('button', { name: /Test/ }));
    const status = await within(rowOf('fi-c-ntfy')).findByRole('status');
    expect(status).toHaveTextContent('Test delivered');
    expect(status).toHaveTextContent('1 attempt');
    expect(calls.some((c) => c.method === 'POST' && c.path === `/notifications/channels/${ntfy.id}/test`)).toBe(true);
  });

  it('shows a failed test with the server error code', async () => {
    mockServer(
      routes([
        {
          method: 'POST',
          path: `/notifications/channels/${ntfy.id}/test`,
          status: 502,
          body: apiError('delivery_failed', 'service unreachable: connection refused'),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<IntegrationsPage />, { url: '/integrations' });
    await screen.findByText('fi-c-ntfy', { selector: 'strong' });
    await userEvent.click(within(rowOf('fi-c-ntfy')).getByRole('button', { name: /Test/ }));
    const status = await within(rowOf('fi-c-ntfy')).findByRole('status');
    expect(status).toHaveTextContent('Test failed');
    expect(status).toHaveTextContent('delivery_failed');
    expect(status).toHaveTextContent('connection refused');
  });

  it('edit with no changes to a stored secret sends only the changed field', async () => {
    const { calls } = mockServer(routes([{ method: 'PATCH', path: `/notifications/channels/${ntfy.id}`, body: ntfy }]), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/integrations' });
    await screen.findByText('fi-c-ntfy', { selector: 'strong' });
    await userEvent.click(within(rowOf('fi-c-ntfy')).getByRole('button', { name: 'Edit channel' }));
    const dialog = await screen.findByRole('dialog');
    const name = within(dialog).getByLabelText(/^Name/);
    await userEvent.clear(name);
    await userEvent.type(name, 'fi-c-ntfy-2');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    const patch = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PATCH');
      if (!p) throw new Error('no PATCH yet');
      return p;
    });
    expect(patch.body).toEqual({ name: 'fi-c-ntfy-2' });
  });

  it('viewers see channels but no write controls', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/integrations' });
    await screen.findByText('fi-c-ntfy', { selector: 'strong' });
    expect(screen.queryByRole('button', { name: /Add channel/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Test/ })).not.toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Enable fi-c-ntfy' })).toBeDisabled();
  });
});
