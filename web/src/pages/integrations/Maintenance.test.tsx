import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { MaintenanceWindow } from '../../api/operations';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import { resetUrlStatePending } from '../../lib/urlState';
import { MaintenanceTab } from './MaintenanceTab';
import { bodyOf, formErrors, heldWords, newForm, scheduleWords, toForm } from './maintenanceModel';

const page = (items: unknown[]) => ({ items, total: items.length, limit: 200, offset: 0 });
const HOUR = 3_600_000;
const iso = (hours: number) => new Date(Date.now() + hours * HOUR).toISOString();
const win = (o: Partial<MaintenanceWindow> = {}): MaintenanceWindow => ({
  id: 'w1', name: 'Patch night', reason: '', enabled: true, state: 'scheduled', scope_type: 'all', scope_id: null, scope_name: null,
  schedule: { type: 'weekly', weekdays: ['sat', 'sun'], start_time: '22:00', end_time: '02:00', time_zone: 'Europe/Warsaw' },
  hold_critical: false, next: { starts_at: iso(5), ends_at: iso(9) }, last: null, created_by: null, created_at: iso(-50), updated_at: iso(-50), ...o,
});
const systems: MockRoute = { path: '/systems', body: page([{ id: 's1', name: 'Web shop' }]) };

beforeEach(() => resetUrlStatePending());
afterEach(() => vi.unstubAllGlobals());

describe('maintenance windows in words', () => {
  it('says when, also over midnight and for every day', () => {
    const s = win().schedule;
    expect(scheduleWords(s)).toBe('Every week: Saturday and Sunday, from 22:00 to 02:00 the next day.');
    if (s.type !== 'weekly') throw new Error();
    expect(scheduleWords({ ...s, weekdays: ['mon'], start_time: '01:00' })).toBe('Every week: Monday, from 01:00 to 02:00.');
    expect(scheduleWords({ ...s, weekdays: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], end_time: '22:00' })).toBe('Every day from 22:00 to 22:00 the next day.');
  });

  it('says what was held back', () => {
    const last = { starts_at: iso(-9), ends_at: iso(-5), finished: true, held_incidents: 2, silent_agents: 1 };
    expect(heldWords({ state: 'over', last })).toBe('Held back: 2 incidents and 1 silent computer.');
    expect(heldWords({ state: 'scheduled', last })).toBe('Held back last time: 2 incidents and 1 silent computer.');
    expect(heldWords({ state: 'active', last: { ...last, finished: false, silent_agents: 0 } })).toBe('Held back so far: 2 incidents.');
    expect(heldWords({ state: 'over', last: { ...last, held_incidents: 0, silent_agents: 0 } })).toBe('Nothing was held back.');
    expect(heldWords({ state: 'scheduled', last: null })).toBeNull();
  });

  it('finds what is missing before the server does', () => {
    const f = { ...newForm(), name: 'x' };
    expect(formErrors(f)).toEqual({});
    expect(formErrors({ ...f, ends: f.starts })).toHaveProperty(['schedule.ends_at'], 'The end must be after the start.');
    expect(formErrors({ ...f, starts: '2020-01-01T10:00', ends: '2020-01-01T11:00' })).toHaveProperty(['schedule.ends_at'], 'The end is in the past.');
    expect(formErrors({ ...f, ends: toForm(win({ schedule: { type: 'once', starts_at: iso(0), ends_at: iso(24 * 40) } })).ends })).toHaveProperty(['schedule.ends_at'], 'A maintenance window may last at most 31 days.');
    expect(Object.keys(formErrors({ ...f, name: ' ', scope_type: 'agent', kind: 'weekly', weekdays: [], time_zone: 'Mars/Base' }))).toEqual(['name', 'scope_id', 'schedule.weekdays', 'schedule.time_zone']);
  });

  it('survives the way through the form', () => {
    const w = win({ scope_type: 'system', scope_id: 's1', reason: 'why', hold_critical: true });
    expect(bodyOf(toForm(w))).toEqual({ name: w.name, reason: 'why', enabled: true, scope_type: 'system', scope_id: 's1', schedule: w.schedule, hold_critical: true });
  });
});

describe('Maintenance tab', () => {
  it('plans maintenance for a system from its page and sends what the server expects', async () => {
    const { calls } = mockServer([systems, { path: '/maintenance-windows', body: page([]) }, { method: 'POST', path: '/maintenance-windows', status: 201, body: win() }]);
    renderPage(<MaintenanceTab />, { url: '/notifications?tab=maintenance&plan=system:s1' });
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByRole('option', { name: 'Web shop' })).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('Enter a name.')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'Patches');
    await userEvent.click(within(dialog).getByRole('radio', { name: /Every week/ }));
    expect(within(dialog).getByText('Every week: Sunday, from 22:00 to 02:00 the next day.')).toBeInTheDocument();
    expect(within(dialog).getByText('Critical incidents are still reported at once.')).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      name: 'Patches', scope_type: 'system', scope_id: 's1', hold_critical: false, schedule: { type: 'weekly', weekdays: ['sun'], start_time: '22:00', end_time: '02:00' },
    });
  });

  it('lists windows with their state and turns one off', async () => {
    const { calls } = mockServer([
      { path: '/maintenance-windows', body: page([win({ state: 'active', next: { starts_at: iso(-1), ends_at: iso(1) } }), win({ id: 'w2', name: 'Old', state: 'over', next: null })]) },
      { method: 'PATCH', path: '/maintenance-windows/w1', body: win({ enabled: false, state: 'disabled', next: null }) },
    ]);
    renderPage(<MaintenanceTab />);
    expect(await screen.findByText('In progress')).toBeInTheDocument();
    expect(screen.getByText(/^until /)).toBeInTheDocument();
    // one that is over cannot be turned off
    expect(screen.getAllByRole('switch')).toHaveLength(1);
    await userEvent.click(screen.getByRole('switch'));
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ enabled: false }));
    expect(await screen.findByText(/What was held back is sent in one message/)).toBeInTheDocument();
  });

  it('shows analysts the windows and who may change them', async () => {
    mockServer([{ path: '/maintenance-windows', body: page([win()]) }], { role: 'analyst' });
    renderPage(<MaintenanceTab />, { url: '/?plan=agent:a1' });
    expect(await screen.findByText('Patch night')).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('needs the permission rules:write');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Plan maintenance|Delete/ })).not.toBeInTheDocument();
  });

  it('has short, named buttons in each row, and names the cells for the phone layout', async () => {
    const last = { starts_at: iso(-170), ends_at: iso(-166), finished: true, held_incidents: 2, silent_agents: 0 };
    const { calls } = mockServer([{ path: '/maintenance-windows', body: page([win({ last })]) }, { method: 'DELETE', path: '/maintenance-windows/w1', status: 204 }]);
    renderPage(<MaintenanceTab />);
    const row = (await screen.findByText('Patch night')).closest('tr')!;
    expect(row.closest('table')).toHaveClass('table-stack');
    // what was held back stands with the state, not in a column that a narrow window hides
    expect(within(row).getByText('Held back last time: 2 incidents.').closest('td')).toHaveAttribute('data-label', 'State');
    expect(within(row).getByRole('button', { name: 'Edit Patch night' })).toBeInTheDocument();
    await userEvent.click(within(row).getByRole('button', { name: 'Delete Patch night' }));
    const ask = await screen.findByRole('dialog');
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await userEvent.click(within(ask).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.path === '/maintenance-windows/w1')).toBe(true));
  });
});
