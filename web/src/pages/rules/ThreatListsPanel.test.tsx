import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ThreatList } from '../../api/intake';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import RulesPage from './RulesPage';
import { listsSummary, listState } from './ThreatListsPanel';

const list = (more: Partial<ThreatList>): ThreatList => ({
  id: 'l1', name: 'Spamhaus DROP', source: 'list: Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop.txt', has_secret: false, kind: 'ip', format: 'text', csv_column: null, severity: 'high',
  description: '', enabled: true, interval_hours: 24, keep_days: 14, max_entries: 200000, last_result: 'ok', last_error: '', last_counts: { added: 3, removed: 1, invalid: 0, excluded: 0 }, failures: 0,
  entries: 1400, active: true, valid_until: '2027-01-10T00:00:00Z', next_run_at: '2026-12-24T00:00:00Z', last_attempt_at: '2026-12-23T00:00:00Z', last_success_at: '2026-12-23T00:00:00Z', last_changed_at: '2026-12-23T00:00:00Z', ...more,
});
const suggestion = (more: object) => ({ name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop.txt', kind: 'ip', format: 'text', csv_column: null, interval_hours: 24, needs_secret: false, license: 'Free for any use.', terms_url: 'https://www.spamhaus.org/terms', note: 'Networks controlled by criminals.', ...more });
const SUGGESTIONS = { items: [suggestion({}), suggestion({ name: 'MalwareBazaar', url: 'https://mb.example/{secret}/recent.csv', kind: 'sha256', format: 'csv', csv_column: 2, needs_secret: true })] };

const open = (items: ThreatList[], more: MockRoute[] = [], opts: Parameters<typeof mockServer>[1] = {}, url = '/rules?tab=lists') => {
  const server = mockServer([{ path: '/threat-lists', body: { items } }, { path: '/threat-lists/suggestions', body: SUGGESTIONS }, ...more], opts);
  return { ...server, ...renderPage(<RulesPage />, { url }) };
};

describe('Threat lists', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('offers known lists with their terms, checks the chosen one and adds it switched on', async () => {
    const { calls } = open([], [
      { method: 'POST', path: '/threat-lists/preview', body: { ok: true, entries: 1400, invalid: 1, excluded: 1, samples: [{ kind: 'cidr', value: '1.10.16.0/20' }], left_out: [{ value: '10.0.0.0/8', reason: 'private or reserved address' }] } },
      { method: 'POST', path: '/threat-lists', status: 201, body: list({}) },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Add a list' }));
    const cards = within(await screen.findByRole('list', { name: 'Suggested lists' }));
    expect(cards.getAllByText(/Free for any use\./)).toHaveLength(2);
    expect(cards.getAllByRole('link', { name: 'Read the terms' })[0]).toHaveAttribute('href', 'https://www.spamhaus.org/terms');
    await userEvent.click(cards.getByRole('button', { name: 'Choose Spamhaus DROP' }));
    expect(screen.queryByRole('button', { name: 'Add and switch on' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Check the list' }));
    expect(await screen.findByText(/ILIOS would take 1,?400 entries/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /^Left out/ }));
    expect(screen.getByText(/private or reserved address/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add and switch on' }));
    expect(await screen.findByText('List added')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST' && c.path === '/threat-lists')?.body).toMatchObject({ name: 'Spamhaus DROP', kind: 'ip', format: 'text', enabled: true, interval_hours: 24, keep_days: 14, max_entries: 200000 });
  });

  it('does not call a list usable that is longer than allowed, and leads to the number', async () => {
    const { calls } = open([], [
      { method: 'POST', path: '/threat-lists/preview', body: { ok: true, entries: 300000, invalid: 0, excluded: 0, samples: [], left_out: [] } },
      { method: 'POST', path: '/threat-lists', status: 201, body: list({}) },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Add a list' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Choose Spamhaus DROP' }));
    await userEvent.click(screen.getByRole('button', { name: 'Check the list' }));
    expect(await screen.findByText(/longer than “Most entries” allows/)).toBeInTheDocument();
    expect(screen.queryByText(/The list works/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add and switch on' })).toBeDisabled();
    const most = screen.getByLabelText(/^Most entries/);
    expect(screen.getByText(/The list has 300,?000 entries/)).toBeInTheDocument();
    await userEvent.clear(most);
    await userEvent.type(most, '400000');
    expect(await screen.findByText(/The list works/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Add and switch on' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'POST' && c.path === '/threat-lists')?.body).toMatchObject({ max_entries: 400000 }));
  });

  it('shows the answer to the newest question, not an older refusal', async () => {
    let checks = 0;
    open([], [
      { method: 'POST', path: '/threat-lists/preview', status: () => (++checks === 1 ? 200 : 422), body: () => (checks === 1 ? { ok: true, entries: 5, invalid: 0, excluded: 0, samples: [], left_out: [] } : apiError('validation_failed', 'the second answer')) },
      { method: 'POST', path: '/threat-lists', status: 409, body: apiError('conflict', 'the first answer') },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Add a list' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Choose Spamhaus DROP' }));
    await userEvent.click(screen.getByRole('button', { name: 'Check the list' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Add and switch on' }));
    expect(await screen.findByText('the first answer')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Address of the list/), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Check the list' }));
    expect(await screen.findByText('the second answer')).toBeInTheDocument();
    expect(screen.queryByText('the first answer')).not.toBeInTheDocument();
  });

  it('asks for the key where the address needs one, and says why a list cannot be used', async () => {
    const { calls } = open([], [{ method: 'POST', path: '/threat-lists/preview', body: { ok: false, error: 'the server answered with HTTP status 403 (access denied)' } }]);
    await userEvent.click(await screen.findByRole('button', { name: 'Add a list' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Choose MalwareBazaar' }));
    const check = screen.getByRole('button', { name: 'Check the list' });
    expect(check).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Key of the publisher/), 'k3y');
    await userEvent.click(check);
    expect(await screen.findByText(/This list cannot be used: .*access denied/)).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith('/preview'))?.body).toEqual({ url: 'https://mb.example/{secret}/recent.csv', secret: 'k3y', kind: 'sha256', format: 'csv', csv_column: 2 });
    expect(screen.queryByRole('button', { name: 'Add and switch on' })).not.toBeInTheDocument();
  });

  it('explains a list that shrank and accepts it only after a question', async () => {
    const held = list({ last_result: 'held', last_error: 'the list shrank from 1400 to 10 entries; the previous entries are kept until you accept the shorter list' });
    const { calls } = open([held], [{ method: 'POST', path: '/threat-lists/l1/run', status: 202, body: held }]);
    expect(await screen.findByText(/1 list became much shorter/)).toBeInTheDocument();
    await userEvent.click(screen.getByText('Spamhaus DROP'));
    expect(await screen.findByText(/usually broken at the publisher/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Accept the shorter list' }));
    expect(calls.some((c) => c.path.endsWith('/run'))).toBe(false);
    await userEvent.click(await screen.findByRole('button', { name: 'Accept' }));
    await waitFor(() => expect(calls.find((c) => c.path.endsWith('/run'))?.body).toEqual({ accept_shrink: true }));
    expect(screen.getByRole('link', { name: 'Show its entries', hidden: true })).toHaveAttribute('href', '/rules?tab=indicators&list_source=list%3A%20Spamhaus%20DROP');
  });

  it('keeps a stored key when a list is changed, and shows a refusal at its field', async () => {
    const stored = list({ url: 'https://mb.example/{secret}/recent.csv', has_secret: true });
    const { calls } = open([stored], [{ method: 'PATCH', path: '/threat-lists/l1', status: 422, body: apiError('validation_failed', 'x', { fields: { interval_hours: 'must be between 1 and 168' } }) }], {}, '/rules?tab=lists&list=l1');
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Save' }));
    expect(await screen.findByText('must be between 1 and 168')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'PATCH')?.body).not.toHaveProperty('secret');
  });

  it('a viewer sees the state but cannot change anything', async () => {
    open([list({ url: null })], [], { role: 'viewer' }, '/rules?tab=lists&list=l1');
    const drawer = within(await screen.findByRole('dialog'));
    expect(drawer.getByText('Up to date')).toBeInTheDocument();
    for (const name of ['Edit', 'Remove', 'Download now']) expect(drawer.queryByRole('button', { name })).not.toBeInTheDocument();
    expect(drawer.queryByRole('switch')).not.toBeInTheDocument();
  });

  it('entries of a list can be switched off among the indicators, not deleted', async () => {
    const indicator = { id: 'i1', kind: 'ip', value: '1.10.16.1', severity: 'high', source: 'list: Spamhaus DROP', description: '', enabled: true, expires_at: null, expired: false, hit_count: 0, last_hit_at: null, created_by: null, created_at: '2026-12-23T00:00:00Z' };
    const { calls } = open([], [{ path: '/threat-indicators', body: { items: [{ ...indicator, list_id: 'l1' }, { ...indicator, id: 'i2', value: '5.6.7.8', list_id: null }], total: 2 } }], {}, '/rules?tab=indicators&list_source=list%3A%20Spamhaus%20DROP');
    expect(await screen.findByRole('link', { name: 'from a list' })).toHaveAttribute('href', '/rules?tab=lists&list=l1');
    expect(screen.getAllByRole('button', { name: 'Delete' })).toHaveLength(1);
    expect(screen.getByRole('switch', { name: 'Enable 1.10.16.1' })).toBeEnabled();
    expect(calls.find((c) => c.path === '/threat-indicators')?.query.get('source')).toBe('list: Spamhaus DROP');
  });

  it('names the states', () => {
    expect([{}, { enabled: false }, { last_result: 'never' }, { last_result: 'held' }, { last_result: 'failed' }, { last_result: 'failed', active: false }].map((x) => listState(list(x as Partial<ThreatList>)))).toEqual(['ok', 'off', 'waiting', 'held', 'failed', 'expired']);
    expect(listsSummary([list({ last_result: 'failed', active: false })])).toMatchObject({ tone: 'bad' });
  });
});
