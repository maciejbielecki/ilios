import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { SummarySchedule } from '../../api/operations';
import type { NotificationChannel } from '../../api/types';
import { mockServer, renderPage } from '../../test/harness';
import { SummaryTab, summaryState, toForm } from './SummaryTab';

const channels = [{ id: 'c1', name: 'ops-mail', enabled: true }, { id: 'c2', name: 'old-chat', enabled: false }] as NotificationChannel[];
const off: SummarySchedule = { enabled: false, frequency: 'daily', weekday: 'mon', hour: 8, time_zone: 'UTC', channel_ids: [], next_at: null, last_period_end: null };
const on: SummarySchedule = { ...off, enabled: true, time_zone: 'Europe/Warsaw', channel_ids: ['c1'], next_at: '2026-12-24T07:00:00Z' };

afterEach(() => vi.unstubAllGlobals());

describe('Regular summary', () => {
  it('says what happens, and that a summary without a usable channel reaches nobody', () => {
    expect(summaryState(off, channels).text).toMatch(/^No summary is sent/);
    expect(summaryState(on, channels)).toMatchObject({ tone: 'ok', text: expect.stringMatching(/^The next summary is sent on .*24/) });
    expect(summaryState({ ...on, channel_ids: ['c2'] }, channels).tone).toBe('warn');
  });

  it('suggests the own time zone only while nothing was set up', () => {
    vi.spyOn(Intl.DateTimeFormat.prototype, 'resolvedOptions').mockReturnValue({ timeZone: 'Europe/Paris' } as Intl.ResolvedDateTimeFormatOptions);
    expect(toForm(off).time_zone).toBe('Europe/Paris');
    expect(toForm({ ...off, channel_ids: ['c1'] }).time_zone).toBe('UTC');
    vi.restoreAllMocks();
  });

  it('is turned on for a channel and saved', async () => {
    let saved = off;
    const { calls } = mockServer([
      { path: '/summary', body: () => saved },
      { method: 'PUT', path: '/summary', body: () => (saved = on) },
    ]);
    renderPage(<SummaryTab canWrite channels={channels} />);
    await userEvent.click(await screen.findByRole('switch', { name: 'Send a summary regularly' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Choose at least one channel.');
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    await userEvent.click(screen.getByRole('checkbox', { name: 'ops-mail' }));
    expect(screen.getByRole('button', { name: 'Send now' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toMatchObject({ enabled: true, frequency: 'daily', hour: 8, channel_ids: ['c1'] }));
    expect(await screen.findByText(/The next summary is sent on/)).toBeInTheDocument();
  });

  it('sends one now', async () => {
    const { calls } = mockServer([{ path: '/summary', body: on }, { method: 'POST', path: '/summary/send', status: 202, body: { channels: 1 } }]);
    renderPage(<SummaryTab canWrite channels={channels} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Send now' }));
    expect(await screen.findByText('It goes to 1 channel. The delivery log shows whether it arrived.')).toBeInTheDocument();
    expect(calls.some((c) => c.path === '/summary/send')).toBe(true);
  });

  it('cannot be changed without the permission', async () => {
    mockServer([{ path: '/summary', body: on }], { role: 'viewer' });
    renderPage(<SummaryTab canWrite={false} channels={channels} />);
    expect(await screen.findByRole('note')).toHaveTextContent('integrations:write');
    expect(screen.getByRole('checkbox', { name: 'ops-mail' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Send now' })).not.toBeInTheDocument();
  });
});
