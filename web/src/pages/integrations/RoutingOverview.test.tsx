import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ChannelKind, NotificationChannel } from '../../api/types';
import { installLayout } from '../../test/layout';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import kindsJson from '../../test/fixtures/integrations/channel-kinds.json';
import channelsJson from '../../test/fixtures/integrations/channels.json';
import policiesJson from '../../test/fixtures/integrations/policies.json';
import deliveriesJson from '../../test/fixtures/integrations/deliveries.json';
import IntegrationsPage from './IntegrationsPage';

const kinds = kindsJson as unknown as ChannelKind[];
const channels = channelsJson as unknown as NotificationChannel[];

function routes(extra: Partial<Record<string, unknown>> = {}): MockRoute[] {
  const body = (path: string, dflt: unknown) => (path in extra ? extra[path] : dflt);
  return [
    { path: '/notifications/channel-kinds', body: kinds },
    { path: '/notifications/channels', body: body('channels', channels) },
    { path: '/notifications/policies', body: body('policies', policiesJson) },
    { path: '/notifications/deliveries', body: deliveriesJson },
    { path: '/systems', body: { items: [], total: 0, limit: 500, offset: 0 } },
  ];
}

let layout: ReturnType<typeof installLayout> | null = null;
beforeEach(() => localStorage.clear());
afterEach(() => {
  layout?.restore();
  layout = null;
  vi.unstubAllGlobals();
});

describe('Notifications: the routing picture', () => {
  it('opens with a sentence, then the picture; the guide is expanded on the first visit', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    // the sentence names what goes where and what is wrong
    const sentence = await screen.findByText(/Policy 'e2e all incidents': 7 kinds of events go to 'e2e webhook'\. Incidents count from Low severity up\./);
    expect(sentence).toHaveTextContent('2 channels are not used by any active policy.');
    expect(screen.getByRole('group', { name: /Notification routing/ })).toBeInTheDocument();
    // the guide: the two sentences and a three-stage pipeline
    const guide = screen.getByRole('region', { name: 'How notifications work' });
    expect(guide).toHaveTextContent('A policy says when to tell someone; a channel says how. Nothing is sent until a policy points at a channel.');
    expect(within(guide).getByRole('list', { name: 'From an event to a message' })).toBeInTheDocument();
    // the stage 1 tables are still there under their tabs
    expect(screen.getByRole('tab', { name: 'Channels' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Delivery log' })).toBeInTheDocument();
  });

  it('after "Got it" the guide is behind the How this works button', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await userEvent.click(await screen.findByRole('button', { name: 'Got it' }));
    expect(screen.queryByRole('region', { name: 'How notifications work' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'How this works' }));
    expect(screen.getByRole('region', { name: 'How notifications work' })).toBeInTheDocument();
  });

  it('with no policies and no channels it says so and offers the two first steps', async () => {
    mockServer(routes({ channels: [], policies: [] }), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    expect(await screen.findByText(/Nobody is told about anything yet/)).toBeInTheDocument();
    expect(screen.getByText('Nothing routes anywhere yet')).toBeInTheDocument();
    expect(screen.queryByRole('group', { name: /Notification routing/ })).not.toBeInTheDocument();
    const summary = screen.getByText(/Nobody is told about anything yet/).closest('.summary') as HTMLElement;
    expect(within(summary).getByRole('button', { name: 'Add channel' })).toBeInTheDocument();
    expect(within(summary).getByRole('button', { name: 'New policy' })).toBeInTheDocument();
  });

  it('a policy node opens its detail; a writer can edit it from there', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    const picture = await screen.findByRole('group', { name: /Notification routing/ });
    await userEvent.click(within(picture).getByRole('link', { name: /e2e all incidents/ }));
    const detail = await screen.findByRole('heading', { name: 'Policy: e2e all incidents' });
    const panel = detail.closest('section') as HTMLElement;
    expect(panel).toHaveTextContent('Low and above');
    expect(panel).toHaveTextContent('All systems · all categories');
    await userEvent.click(within(panel).getByRole('button', { name: 'Edit policy' }));
    expect(await screen.findByRole('dialog', { name: 'Edit policy e2e all incidents' })).toBeInTheDocument();
  });

  it('a viewer sees the detail but no edit button', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: `/notifications?sel=channel:${channels[0]!.id}` });
    const heading = await screen.findByRole('heading', { name: `Channel: ${channels[0]!.name}` });
    expect(within(heading.closest('section') as HTMLElement).queryByRole('button', { name: 'Edit channel' })).not.toBeInTheDocument();
  });

  it('side by side from 2200 px: the delivery log sits beside the picture until something is selected', async () => {
    layout = installLayout(2400);
    mockServer(routes(), { role: 'viewer' });
    const { container } = renderPage(<IntegrationsPage />, { url: '/notifications' });
    expect(await screen.findByRole('heading', { name: 'Latest deliveries' })).toBeInTheDocument();
    expect(container.querySelector('.notif-overview.is-wide')).not.toBeNull();
  });

  it('narrower than 2200 px the picture has the full width and there is no side panel', async () => {
    layout = installLayout(1600);
    mockServer(routes(), { role: 'viewer' });
    const { container } = renderPage(<IntegrationsPage />, { url: '/notifications' });
    await screen.findByRole('group', { name: /Notification routing/ });
    expect(container.querySelector('.notif-overview.is-wide')).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Latest deliveries' })).not.toBeInTheDocument();
  });
});

describe('Notifications dialogs', () => {
  it('the policy dialog keeps the tuning fields under Advanced, closed by default, with the current limits in words', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    const adv = dialog.querySelector('details.notif-advanced') as HTMLDetailsElement;
    expect(adv.open).toBe(false);
    expect(within(adv).getByText('Advanced: limits and repeats')).toBeInTheDocument();
    expect(adv).toHaveTextContent('At most 10 per 5 min · repeats suppressed for 15 min');
    expect(adv.querySelector('#np-tw')).not.toBeNull();
  });

  it('opens by itself when a number in it is wrong', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'p');
    const tw = within(dialog).getByLabelText(/^Throttle window/);
    await userEvent.clear(tw);
    await userEvent.type(tw, '99999');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await within(dialog).findByText('Enter a whole number between 0 and 86400.');
    expect((dialog.querySelector('details.notif-advanced') as HTMLDetailsElement).open).toBe(true);
  });

  it('Add channel: a type can be changed before saving', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await userEvent.click(await screen.findByRole('button', { name: /Add channel/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('radio', { name: /Webhook/ }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change type' }));
    expect(within(dialog).getByRole('radiogroup', { name: 'Channel type' })).toBeInTheDocument();
  });
});

describe('Notifications: wording of deliveries and requests', () => {
  it('the sentence comes before the guide', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    const s = await screen.findByText(/not used by any active policy/);
    const g = screen.getByRole('region', { name: 'How notifications work' });
    expect(s.compareDocumentPosition(g) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('a channel row says last delivered (success) and last failure (from the log) separately', async () => {
    const failing = { ...channels[0]!, last_delivery_status: 'failed', last_sent_at: '2026-12-16T10:00:00Z' };
    const failed = { ...(deliveriesJson as { items: Record<string, unknown>[] }).items[0], status: 'failed', channel_id: failing.id, ts: '2026-12-18T10:00:00Z' };
    mockServer(
      [
        ...routes({ channels: [failing, ...channels.slice(1)] }).filter((r) => r.path !== '/notifications/deliveries'),
        { path: '/notifications/deliveries', body: { items: [failed], total: 1, limit: 100, offset: 0 } },
      ],
      { role: 'viewer' },
    );
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    const cell = (await screen.findByText('Last attempt failed')).closest('span.notif-used-by') as HTMLElement;
    await vi.waitFor(() => expect(cell).toHaveTextContent(/delivered .*; failed /));
  });

  it('deleting a channel never asks the server for that channel again', async () => {
    const { calls } = mockServer(routes().concat([{ method: 'DELETE', path: `/notifications/channels/${channels[0]!.id}`, status: 204 }]), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    const row = (await screen.findByText(channels[0]!.name, { selector: 'strong' })).closest('tr') as HTMLElement;
    await userEvent.click(within(row).getByRole('button', { name: /Delete/ }));
    await userEvent.click(await screen.findByRole('button', { name: 'Delete', hidden: false }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true));
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.filter((c) => c.method === 'GET' && c.path.includes(channels[0]!.id))).toEqual([]);
  });
});
