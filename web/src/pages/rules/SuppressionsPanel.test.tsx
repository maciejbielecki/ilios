import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fx } from '../../test/fixtures/rules';
import { mockServer, renderPage } from '../../test/harness';
import { fromPattern, isSimple, toPattern } from './conditions';
import { SuppressionsPanel } from './SuppressionsPanel';

const empty = { items: [], total: 0, limit: 500, offset: 0 };

function start() {
  const server = mockServer(
    [
      { path: '/suppressions', body: fx.suppressions },
      { path: '/rules', body: empty },
      { path: '/systems', body: empty },
      { path: '/agents', body: empty },
      { path: '/events/top', body: [{ value: 'backup.exe', count: 9 }] },
      { method: 'POST', path: '/suppressions', status: 201, body: fx.suppressions.items[0] },
    ],
    { role: 'operator' },
  );
  renderPage(<SuppressionsPanel />);
  return server;
}

describe('conditions', () => {
  it.each([
    ['is', 'a.exe', 'a.exe'],
    ['starts', '/srv/', '/srv/*'],
    ['ends', '.tmp', '*.tmp'],
    ['contains', 'nightly', '*nightly*'],
  ] as const)('%s "%s" is stored as %s and read back', (mode, text, stored) => {
    expect(toPattern(mode, text)).toBe(stored);
    expect(fromPattern(stored)).toEqual({ mode, text });
  });
  it.each(['pwsh*.exe', 'a?c', '*', '**'])('%s needs the expert mode', (v) => {
    expect(isSimple({ key: 'process.name', value: v })).toBe(false);
  });
  it('an unknown path needs the expert mode', () => expect(isSimple({ key: 'fields.app', value: 'x' })).toBe(false));
});

describe('SuppressionsPanel dialog', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('builds a condition by picking the field and the comparison', async () => {
    const { calls } = start();
    await userEvent.click(await screen.findByRole('button', { name: 'New suppression' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText(/^Name/), 'Backups');
    const save = within(dialog).getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    expect(dialog).toHaveTextContent('Otherwise every alert would be hidden.');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add condition' }));
    await userEvent.selectOptions(within(dialog).getByLabelText('Condition 1 field'), 'Program (file name)');
    await userEvent.selectOptions(within(dialog).getByLabelText('Condition 1 comparison'), 'starts with');
    await userEvent.type(within(dialog).getByLabelText('Condition 1 value'), 'backup');
    expect(within(dialog).getByLabelText('Condition 1 comparison')).toHaveValue('starts');
    // real values of the last day are offered
    await waitFor(() => expect(calls.find((c) => c.path === '/events/top')?.query.get('field')).toBe('process_name'));
    await userEvent.click(save);
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    expect(calls.find((c) => c.method === 'POST')!.body).toMatchObject({ name: 'Backups', conditions: { 'process.name': 'backup*' } });
  });

  it('refuses two conditions on one field instead of dropping one', async () => {
    const { calls } = start();
    await userEvent.click(await screen.findByRole('button', { name: 'New suppression' }));
    const dialog = within(await screen.findByRole('dialog'));
    await userEvent.type(dialog.getByLabelText(/^Name/), 'Backups');
    await userEvent.click(dialog.getByRole('switch', { name: 'Expert mode' }));
    for (const [n, field, value] of [[1, 'process.name', 'backup.exe'], [2, 'process.name ', 'tar']] as const) {
      await userEvent.click(dialog.getByRole('button', { name: 'Add condition' }));
      await userEvent.type(dialog.getByLabelText(`Condition ${n} field`), field);
      await userEvent.type(dialog.getByLabelText(`Condition ${n} value`), value);
    }
    expect(dialog.getByRole('alert')).toHaveTextContent('“Program (file name)” stands in more than one line');
    expect(dialog.getByRole('button', { name: 'Save' })).toBeDisabled();
    await userEvent.click(dialog.getByRole('button', { name: 'Save' }));
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
    await userEvent.click(dialog.getAllByRole('button', { name: 'Remove condition' })[1]!);
    expect(dialog.getByRole('button', { name: 'Save' })).toBeEnabled();
  });

  it('opens a pattern the simple form cannot show in expert mode', async () => {
    start();
    await userEvent.click(await screen.findByText('fi-b pwsh on test host'));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('switch', { name: 'Expert mode' })).toBeDisabled();
    expect(within(dialog).getByDisplayValue('pwsh*.exe')).toBeInTheDocument();
  });
});
