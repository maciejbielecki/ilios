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
import { describeThrottle, durationWords, policyScope, triggerLabel } from './notify';
import type { NotificationPolicy } from '../../api/types';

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
    // the sentence is shown; the raw text and the error code are behind "Details"
    expect(status).toHaveTextContent('The target refused the connection');
    expect(status).not.toHaveTextContent('delivery_failed');
    await userEvent.click(within(status).getByRole('button', { name: 'Details' }));
    expect(status).toHaveTextContent('service unreachable: connection refused');
    expect(status).toHaveTextContent('delivery_failed');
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
    expect(screen.getByRole('switch', { name: 'Enable channel fi-c-ntfy' })).toBeDisabled();
  });

  it('has the plain-words title and subtitle', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    expect(await screen.findByRole('heading', { name: 'Notifications' })).toBeInTheDocument();
    expect(screen.getByText(/Where alerts are sent \(channels\)/)).toBeInTheDocument();
  });

  it('lists the enabled policies a channel is used by and warns about channels no active policy uses', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await screen.findByText('fi-c-ntfy', { selector: 'strong' });
    // "e2e webhook" is referenced by the enabled "e2e all incidents" policy
    const used = rowOf('e2e webhook');
    expect(within(used).getByText('e2e all incidents')).toBeInTheDocument();
    expect(within(used).queryByText('Not used by any active policy')).not.toBeInTheDocument();
    // fi-c-ntfy / fi-c-webhook are only in the disabled "fi-c-policy"
    for (const name of ['fi-c-ntfy', 'fi-c-webhook']) {
      const badge = within(rowOf(name)).getByText('Not used by any active policy');
      expect(badge).toHaveAttribute('title', expect.stringMatching(/No enabled policy sends to this channel/));
    }
    // there is an enabled policy, so no page-level banner
    expect(screen.queryByText(/No notification will be sent until a policy routes incidents/)).not.toBeInTheDocument();
  });

  it('warns when there is no enabled policy and offers to create one', async () => {
    const off = (policiesJson as unknown as NotificationPolicy[]).map((p) => ({ ...p, enabled: false }));
    mockServer(routes().map((r) => (r.path === '/notifications/policies' ? { ...r, body: off } : r)), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    const banner = await screen.findByText(/No notification will be sent until a policy routes incidents to a channel/);
    await userEvent.click(within(banner.closest('.banner') as HTMLElement).getByRole('button', { name: 'Create a policy' }));
    expect(await screen.findByRole('dialog', { name: 'New notification policy' })).toBeInTheDocument();
  });

  it('offers a policy for a freshly created channel with that channel preselected', async () => {
    const created = { ...ntfy, id: '01a28999-0000-7000-8000-000000000001', name: 'brand-new' };
    const { calls } = mockServer(
      routes([{ method: 'POST', path: '/notifications/channels', status: 201, body: created }, { method: 'POST', path: '/notifications/policies', body: {} }]),
      { role: 'operator' },
    );
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await userEvent.click(await screen.findByRole('button', { name: /Add channel/ }));
    const dialog = await screen.findByRole('dialog');
    // the first screen is a choice of type, one line each; nothing else is asked yet
    const chooser = within(dialog).getByRole('radiogroup', { name: 'Channel type' });
    expect(within(chooser).getAllByRole('radio')).toHaveLength(kinds.length);
    expect(within(chooser).getByRole('radio', { name: /Webhook.*to another system/ })).toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/^Name/)).not.toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/^Topic/)).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Create' })).toBeDisabled();
    await userEvent.click(within(chooser).getByRole('radio', { name: /ntfy/ }));
    // choosing a type shows its settings and proposes its name
    expect(within(dialog).getByLabelText(/^Name/)).toHaveValue('ntfy');
    expect(within(dialog).getByLabelText(/^Kind/)).toHaveValue('ntfy');
    await userEvent.clear(within(dialog).getByLabelText(/^Name/));
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'brand-new');
    await userEvent.type(within(dialog).getByLabelText(/^Topic/), 'ops');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
    await vi.waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.path === '/notifications/channels')).toBe(true));
    const next = await screen.findByRole('button', { name: 'Create a policy for this channel' });
    expect(next.closest('[role="status"]')).toHaveTextContent('brand-new');
    await userEvent.click(next);
    const pdialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    await userEvent.type(within(pdialog).getByLabelText(/^Name/), 'p1');
    await userEvent.click(within(pdialog).getByRole('button', { name: 'Save' }));
    const post = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'POST' && c.path === '/notifications/policies');
      if (!p) throw new Error('no policy POST');
      return p;
    });
    expect((post.body as { channel_ids: string[] }).channel_ids).toEqual([created.id]);
  });

  it('writes throttling in words in the policy table and shows the AI trigger name', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    const row = (await screen.findByText('e2e all incidents', { selector: 'strong' })).closest('tr')!;
    expect(within(row).getByText('At most 10 per 5 min')).toBeInTheDocument();
    expect(within(row).getByText('repeats suppressed for 15 min')).toBeInTheDocument();
    expect(row).toHaveTextContent('Incident analysed by AI');
    const off = screen.getByText('fi-c-policy', { selector: 'strong' }).closest('tr')!;
    expect(within(off).getByText('No limit')).toBeInTheDocument();
  });

  it('explains a failed delivery through ErrorDetail', async () => {
    const failed = {
      ...(deliveriesJson as { items: Record<string, unknown>[] }).items[0],
      id: 'x1', status: 'failed', error: 'error sending request: tcp connect error (os error 10061)',
    };
    mockServer(
      routes().map((r) => (r.path === '/notifications/deliveries' ? { ...r, body: { items: [failed], total: 1, limit: 100, offset: 0 } } : r)),
      { role: 'viewer' },
    );
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=deliveries' });
    expect(await screen.findByText('The target refused the connection')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Details' })).toBeInTheDocument();
  });
});

describe('Notifications wording helpers', () => {
  it('describeThrottle writes limits and repeat suppression in words', () => {
    expect(describeThrottle(10, 300, 900).text).toBe('At most 10 per 5 min · repeats suppressed for 15 min');
    expect(describeThrottle(0, 300, 900).limit).toBe('No limit');
    expect(describeThrottle(5, 0, 0).text).toBe('No limit · repeats not suppressed');
    expect(describeThrottle(3, 3600, 0).limit).toBe('At most 3 per 1 h');
  });

  it('durationWords and triggerLabel', () => {
    expect(durationWords(30)).toBe('30 s');
    expect(durationWords(90)).toBe('1 min 30 s');
    expect(durationWords(5400)).toBe('1 h 30 min');
    expect(durationWords(172800)).toBe('2 days');
    expect(triggerLabel('incident_ai_analyzed')).toBe('Incident analysed by AI');
    expect(triggerLabel('something_new')).toBe('Something new');
  });

  it('policy dialog: Channels is required and the messages are sentences', async () => {
    const { calls } = mockServer(routes([{ method: 'POST', path: '/notifications/policies', body: {} }]), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await userEvent.click(await screen.findByRole('tab', { name: 'Policies' }));
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    expect(within(dialog).getByText('Channels').closest('label')).toHaveTextContent('*');
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'p2');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('Choose at least one channel.')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST' && c.path === '/notifications/policies')).toBe(false);
  });

  it('policy dialog: a new policy covers new and escalated incidents, offline computers and ILIOS itself, and says what each means', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    const ticked = within(dialog).getAllByRole('checkbox').filter((c) => (c as HTMLInputElement).checked).map((c) => c.closest('label')!.textContent);
    expect(ticked).toEqual([triggerLabel('incident_created'), triggerLabel('incident_escalated'), triggerLabel('agent_offline'), 'ILIOS itself has a problem']);
    expect(dialog).toHaveTextContent('You are told about every offline computer, whatever the minimum severity is.');
    expect(dialog).toHaveTextContent('has had a problem for a minute, and when it works again');
    await userEvent.click(within(dialog).getByRole('checkbox', { name: triggerLabel('agent_offline') }));
    expect(dialog).not.toHaveTextContent('You are told about every offline computer');
    // a limited policy names ILIOS itself in vain
    expect(dialog).not.toHaveTextContent('are not sent by a policy that is limited');
    await userEvent.type(within(dialog).getByLabelText(/^Incident categories/), 'malware{Enter}');
    expect(dialog).toHaveTextContent('Messages about ILIOS itself are not sent by a policy that is limited to systems or incident categories.');
  });

  it('delivery log: a message on its way is not a failure, and says that ILIOS tries again by itself', async () => {
    const base = (deliveriesJson as { items: Record<string, unknown>[] }).items[0];
    const items = [
      { ...base, id: 'd1', status: 'queued', attempts: 0, error: '', sent_at: null },
      { ...base, id: 'd2', status: 'queued', attempts: 3, error: '[unreachable] service unreachable: connection refused', sent_at: null },
    ];
    const { calls } = mockServer(
      routes().map((r) => (r.path === '/notifications/deliveries' ? { ...r, body: { items, total: 2, limit: 100, offset: 0 } } : r)),
      { role: 'operator' },
    );
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=deliveries' });
    expect(await screen.findByText('Being sent')).toBeInTheDocument();
    const retried = screen.getByText('Will be tried again').closest('tr')!;
    expect(retried).toHaveTextContent('Attempts so far: 3');
    expect(retried.querySelector('.error-detail')).toHaveClass('tone-warn');
    expect(screen.getByText(/ILIOS repeats them by itself at growing intervals of up to 30 minutes/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'Not sent yet');
    await vi.waitFor(() => expect(calls.some((c) => c.path === '/notifications/deliveries' && c.query.get('status') === 'queued')).toBe(true));
  });

  it('policy dialog: shows typed categories humanised, with the id in the title', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications' });
    await userEvent.click(await screen.findByRole('tab', { name: 'Policies' }));
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    const input = within(dialog).getByLabelText(/^Incident categories/);
    await userEvent.type(input, 'credential_access{Enter}lateral movement,');
    expect(within(dialog).getByText('Credential access').closest('li')).toHaveAttribute('title', 'credential_access');
    expect(within(dialog).getByText('Lateral movement').closest('li')).toHaveAttribute('title', 'lateral_movement');
    expect(input).toHaveValue('');
    // Backspace on the empty box removes the last chip; the x button removes a given one
    await userEvent.type(input, '{Backspace}');
    expect(within(dialog).queryByText('Lateral movement')).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove Credential access' }));
    expect(within(dialog).queryByText('Credential access')).not.toBeInTheDocument();
  });

  it('validates the policy numbers in the app, in English, without native bubbles', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    expect(dialog.querySelector('form')).toHaveAttribute('novalidate');
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'p');
    const tw = within(dialog).getByLabelText(/^Throttle window/);
    await userEvent.clear(tw);
    await userEvent.type(tw, '99999');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('Enter a whole number between 0 and 86400.')).toBeInTheDocument();
  });

  it('policies: a compact Scope cell says which systems and categories a policy covers', async () => {
    const scoped = [
      { ...(policiesJson as unknown as NotificationPolicy[])[0]!, id: 'p-all', name: 'p-all', system_ids: [], categories: [] },
      { ...(policiesJson as unknown as NotificationPolicy[])[0]!, id: 'p-some', name: 'p-some', system_ids: ['s1', 's2'], categories: ['credential_access', 'execution'] },
    ];
    mockServer(routes([{ path: '/notifications/policies', body: scoped }]), { role: 'operator' });
    const { container } = renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    // the picture above the tables names the same policies: look only at the policies table
    await vi.waitFor(() => expect(container.querySelector('.policies-tbl')).not.toBeNull());
    const tbl = within(container.querySelector('.policies-tbl') as HTMLElement);
    await tbl.findByText('p-all');
    expect(tbl.getByRole('columnheader', { name: 'Scope' })).toBeInTheDocument();
    // the text also appears as the second line under the name (hidden by CSS from 1440px): pick the Scope cell
    const allRow = tbl.getByText('p-all').closest('tr')!;
    const scopeCell = within(allRow).getAllByText('All systems · all categories').find((el) => !el.classList.contains('policy-scope-line'))!;
    expect(scopeCell).toBeInTheDocument();
    expect(scopeCell).toHaveAttribute('title', 'All systems · all categories');
    const someRow = tbl.getByText('p-some').closest('tr')!;
    const some = within(someRow).getAllByText('2 systems · Credential access +1').find((el) => !el.classList.contains('policy-scope-line'))!;
    expect(some).toHaveAttribute('title', expect.stringContaining('Credential access, Execution'));
    // Scope is a capped, truncating cell; Name is the flexible column
    expect(some).toHaveClass('truncate');
    expect(some.closest('td')).not.toHaveClass('cell-grow');
    expect(tbl.getByText('p-all').closest('td')).toHaveClass('cell-grow');
    expect(policyScope({ system_ids: ['s1'], categories: ['impact'] }, () => 'Web servers').text).toBe('Web servers · Impact');
  });

  it('policies: fixed-layout wrapper, Name carries the scope in its title and a muted second line, channel names stay whole', async () => {
    const scoped = [{ ...(policiesJson as unknown as NotificationPolicy[])[0]!, id: 'p-x', name: 'p-x', system_ids: ['s1'], categories: ['impact'] }];
    mockServer(routes([{ path: '/notifications/policies', body: scoped }]), { role: 'operator' });
    const { container } = renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    await vi.waitFor(() => expect(container.querySelector('.policies-tbl table')).not.toBeNull());
    const cell = within(container.querySelector('.policies-tbl') as HTMLElement).getByText('p-x').closest('div')!;
    expect(cell.getAttribute('title')).toContain('p-x\n');
    const line = cell.querySelector('.policy-scope-line')!;
    expect(line.textContent).toMatch(/ · Impact$/);
    expect(line.getAttribute('data-scope')).toBeNull();
    expect(cell.getAttribute('title')).toContain(line.textContent!);
    expect(container.querySelectorAll('.policies-tbl th[style*="width"]').length).toBeGreaterThanOrEqual(6);
    for (const nm of container.querySelectorAll('.policies-tbl .notif-nm')) expect(nm.textContent).not.toContain(',');
  });

  it('names every switch after its row and the category input after its field', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<IntegrationsPage />, { url: '/notifications?tab=policies' });
    expect(await screen.findByRole('switch', { name: 'Enable policy e2e all incidents' })).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: /New policy/ }));
    const dialog = await screen.findByRole('dialog', { name: 'New notification policy' });
    expect(within(dialog).getByRole('combobox', { name: 'Incident categories' })).toBeInTheDocument();
  });
});
