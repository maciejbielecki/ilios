import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage } from '../../test/harness';
import { settingsPayload } from '../../test/fixtures/settings';
import { GeneralSettings } from './GeneralSettings';

const showExpert = async () => userEvent.click(await screen.findByRole('switch', { name: 'Show expert settings' }));
const GET = { path: '/settings', body: settingsPayload };
const section = (title: string) => screen.getByRole('heading', { name: new RegExp('^' + title) }).closest('section')!;

describe('Settings → General', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
  });

  it('shows the everyday settings first and the expert ones on request; a search finds both', async () => {
    mockServer([GET], { role: 'admin' });
    const first = renderPage(<GeneralSettings />);
    expect(await screen.findByLabelText('Keep events for')).toBeInTheDocument();
    expect(screen.queryByText('pipeline.tick_secs')).not.toBeInTheDocument();
    expect(screen.queryByText('ingest.max_batch_events')).not.toBeInTheDocument();
    expect(screen.getByText(/Expert settings not shown: \d+/)).toBeInTheDocument();
    await userEvent.type(screen.getByPlaceholderText('Filter settings…'), 'ingest.max_batch');
    expect(await screen.findByText('ingest.max_batch_events')).toBeInTheDocument();
    await showExpert();
    first.unmount();
    // remembered
    renderPage(<GeneralSettings />);
    expect(await screen.findByText('ingest.max_batch_events')).toBeInTheDocument();
  });

  it('a link to one setting puts the cursor there; the web address says what depends on it', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />, { url: '/settings?tab=general&setting=notifications.public_base_url' });
    const field = await screen.findByLabelText('Web address of this console');
    await waitFor(() => expect(field).toHaveFocus());
    expect(field.closest('.settings-row')).toHaveTextContent('after you change it, the existing ones no longer work');
  });

  it('groups keys into sections with labels, raw key and units; unknown keys land in Other', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    await showExpert();
    const agents = section('Agents');
    expect(within(agents).getByLabelText('Mark an agent offline after')).toBeInTheDocument();
    expect(within(agents).getByText('agents.offline_after_secs')).toBeInTheDocument();
    expect(within(agents).getByText('seconds')).toBeInTheDocument();
    expect(within(section('Retention')).getByLabelText('Keep events for')).toHaveValue('30');
    const other = section('Other');
    expect(within(other).getByLabelText('Some new flag')).toBeInTheDocument();
    expect(within(other).getByText('custom.some_new_flag_days')).toBeInTheDocument();
    expect(within(other).getByText('days')).toBeInTheDocument();
  });

  it.each([
    ['Retention', 'Keep closed incidents for', 'retention.closed_incidents_days', 'days', /0 keeps them for good/],
    ['Retention', 'Keep the notification delivery log for', 'retention.deliveries_days', 'days', /0 keeps them for good/],
    ['Notifications', 'Try to send a message again for', 'notifications.retry_hours', 'hours', /tries again for this long/],
    ['Detection pipeline', 'Events waiting in memory: largest size', 'pipeline.max_queue_mb', 'MB', /wait in the database and are checked later/],
    ['Detection pipeline', 'Events waiting in the database: give up after', 'pipeline.backlog_max_hours', 'hours', /stay stored and searchable/],
    ['Detection pipeline', 'Notify again about an open incident after a quiet time of', 'pipeline.recurrence_notify_hours', 'hours', /0 means never/],
  ])('%s: “%s” is an expert setting with a name, a unit and an explanation', async (title, label, key, unit, help) => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    await screen.findByLabelText('Keep events for');
    expect(screen.queryByLabelText(label)).not.toBeInTheDocument();
    await showExpert();
    const field = within(section(title)).getByLabelText(label);
    const line = field.closest('[data-setting]') as HTMLElement;
    expect(line).toHaveAttribute('data-setting', key);
    expect(within(line).getByText(unit)).toBeInTheDocument();
    expect(line.querySelector('.field-hint')!.textContent).toMatch(help);
  });

  it('puts the everyday settings of a section before the expert ones', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    await showExpert();
    const retention = section('Retention');
    const head = within(retention).getByRole('heading', { name: 'Expert settings' });
    const before = (el: HTMLElement) => !!(el.compareDocumentPosition(head) & Node.DOCUMENT_POSITION_FOLLOWING);
    expect(before(within(retention).getByLabelText('Keep metrics for'))).toBe(true);
    expect(before(within(retention).getByLabelText('Keep closed incidents for'))).toBe(false);
    // switches are named as well
    expect(screen.getByRole('switch', { name: /Faster search in events of past days/ })).toBeChecked();
    expect(screen.getByRole('switch', { name: /Allow channels in your own network/ })).toBeChecked();
  });

  it('links to the System status tab instead of listing the settings that are edited there', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    await showExpert();
    expect(screen.getByRole('link', { name: 'Open System status' })).toHaveAttribute('href', '/settings?tab=status');
    expect(screen.queryByText('monitoring.heartbeat_url')).not.toBeInTheDocument();
  });

  it('shows one AI card instead of keys the AI page edits; other ai.* keys stay editable', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    expect(await screen.findByText('AI analysis settings are on the AI page')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open AI settings' })).toHaveAttribute('href', '/ai');
    expect(screen.queryByText('ai.enabled')).not.toBeInTheDocument();
    expect(screen.queryByText('ai.external.allow_cmdline')).not.toBeInTheDocument();
    await showExpert();
    expect(within(section('AI')).getByText('ai.future_knob_hours')).toBeInTheDocument();
  });

  it('links to the Remediation tab instead of editing the four-eyes rule; other remediation keys stay editable', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    expect(await screen.findByText('The approval rule is on the Remediation tab')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open Remediation settings' })).toHaveAttribute('href', '/settings?tab=remediation');
    expect(screen.queryByText('remediation.require_distinct_approver')).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/four-eyes/)).not.toBeInTheDocument();
    expect(within(section('Remediation')).getByText('remediation.proposal_expiry_hours')).toBeInTheDocument();
  });

  it('tracks changes per section, saves only changed keys and can discard', async () => {
    const { calls } = mockServer([GET, { method: 'PUT', path: /^\/settings\/.+/, body: {} }], { role: 'admin' });
    renderPage(<GeneralSettings />);
    const retention = await screen.findByRole('heading', { name: /Retention/ });
    const sec = retention.closest('section')!;
    const save = within(sec).getByRole('button', { name: 'Save changes' });
    expect(save).toBeDisabled();
    expect(within(sec).queryByText('Unsaved changes')).not.toBeInTheDocument();
    const input = within(sec).getByLabelText('Keep events for');
    await userEvent.clear(input);
    await userEvent.type(input, '45');
    expect(within(sec).getByText('Unsaved changes')).toBeInTheDocument();
    expect(save).toBeEnabled();
    // other sections stay clean
    expect(within(section('Agents')).getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await userEvent.click(within(sec).getByRole('button', { name: 'Discard' }));
    expect(input).toHaveValue('30');
    expect(within(sec).queryByText('Unsaved changes')).not.toBeInTheDocument();

    await userEvent.clear(input);
    await userEvent.type(input, '45');
    await userEvent.click(save);
    await vi.waitFor(() => expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(1));
    const put = calls.find((c) => c.method === 'PUT')!;
    expect(put.path).toBe('/settings/retention.events_days');
    expect(put.body).toEqual({ value: 45 });
  });

  it('reset to default stages the default; flags drafts with beforeunload guard', async () => {
    mockServer([GET], { role: 'admin' });
    const add = vi.spyOn(window, 'addEventListener');
    const changed = { ...settingsPayload, 'retention.metrics_days': { ...settingsPayload['retention.metrics_days']!, value: 20 } };
    mockServer([{ path: '/settings', body: changed }], { role: 'admin' });
    renderPage(<GeneralSettings />);
    const sec = (await screen.findByRole('heading', { name: /Retention/ })).closest('section')!;
    expect(within(sec).getByText('Changed from default')).toBeInTheDocument();
    await userEvent.click(within(sec).getByRole('button', { name: 'Reset to default' }));
    expect(within(sec).getByLabelText('Keep metrics for')).toHaveValue('14');
    expect(within(sec).getByText('Unsaved changes')).toBeInTheDocument();
    expect(add.mock.calls.some(([t]) => t === 'beforeunload')).toBe(true);
    const ev = new Event('beforeunload', { cancelable: true });
    fireEvent(window, ev);
    expect(ev.defaultPrevented).toBe(true);
    add.mockRestore();
  });

  it('on partial failure keeps the failed edit with the reason in plain words and clears the saved one', async () => {
    const { calls } = mockServer(
      [
        GET,
        { method: 'PUT', path: '/settings/retention.events_days', body: {} },
        { method: 'PUT', path: '/settings/retention.metrics_days', status: 422, body: apiError('validation_failed', 'must be between 1 and 3650') },
      ],
      { role: 'admin' },
    );
    renderPage(<GeneralSettings />);
    const sec = (await screen.findByRole('heading', { name: /Retention/ })).closest('section')!;
    const a = within(sec).getByLabelText('Keep events for');
    const b = within(sec).getByLabelText('Keep metrics for');
    await userEvent.clear(a);
    await userEvent.type(a, '40');
    await userEvent.clear(b);
    await userEvent.type(b, '99999');
    await userEvent.click(within(sec).getByRole('button', { name: 'Save changes' }));
    expect(await within(sec).findByText('Enter a number from 1 to 3650.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(2);
    expect(b).toHaveValue('99999');
    expect(within(sec).getByText('Unsaved changes')).toBeInTheDocument();
  });

  it('filters by label, key and description; read-only users get no editing controls', async () => {
    mockServer([GET], { role: 'viewer', perms: ['settings:read'] });
    renderPage(<GeneralSettings />);
    await screen.findByLabelText('Keep events for');
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument();
    expect(screen.getByLabelText('Keep events for')).toHaveAttribute('readonly');
    await userEvent.type(screen.getByPlaceholderText('Filter settings…'), 'heartbeat');
    expect(await screen.findByLabelText('Mark an agent offline after')).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByLabelText('Keep events for')).not.toBeInTheDocument());
  });

  it('writes switch defaults as Off/On and never as true/false', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    const row = (await screen.findByText('security.require_mfa_for_admins')).closest('.settings-row')!;
    expect(row).toHaveTextContent('Default: Off');
    expect(row).not.toHaveTextContent(/Default: false/);
  });

  it('shows plain-language help instead of the server description, which stays under Technical details', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    await showExpert();
    const row = (await screen.findByText('ingest.max_batch_events')).closest('.settings-row') as HTMLElement;
    expect(within(row).getByText(/The most events the server accepts from an agent in one delivery/)).toBeInTheDocument();
    expect(within(row).getByText('Technical details')).toBeInTheDocument();
    // the jargon is only inside the collapsed details block
    expect(within(row).getByText(/SendEvents batch/).closest('details')).not.toBeNull();
    // the raw key sits on the label line, not next to the disclosure
    const key = within(row).getByText('ingest.max_batch_events');
    expect(key.closest('.settings-row-label')).not.toBeNull();
    expect(key.closest('details')).toBeNull();
    const range = (screen.getByText('events.default_range_hours', { exact: true }) as HTMLElement).closest('.settings-row') as HTMLElement;
    expect(range).toHaveTextContent('How far back the event list looks');
  });

  it('the Save changes button is secondary while clean and primary with unsaved changes', async () => {
    mockServer([GET], { role: 'admin' });
    renderPage(<GeneralSettings />);
    const sec = (await screen.findByRole('heading', { name: /Retention/ })).closest('section')!;
    const save = within(sec).getByRole('button', { name: 'Save changes' });
    expect(save).toHaveClass('btn-secondary');
    await userEvent.type(within(sec).getByLabelText('Keep events for'), '1');
    expect(save).toHaveClass('btn-primary');
    expect(save).toBeEnabled();
  });
});
