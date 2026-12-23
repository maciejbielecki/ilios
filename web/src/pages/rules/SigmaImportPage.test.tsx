import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { SigmaItem } from '../../api/intake';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import SigmaImportPage, { byReason, testText } from './SigmaImportPage';

const item = (more: Partial<SigmaItem>): SigmaItem => ({ file: 'a.yml', line: 1, title: 'Whoami', sigma_id: null, status: 'ready', rule_id: 'sigma-whoami', severity: 'high', problems: [], notes: [], yaml: 'id: sigma-whoami', ...more });
const refused = (title: string, message: string, line: number) => item({ title, status: 'refused', rule_id: null, severity: null, yaml: undefined, problems: [{ line, column: 1, message }] });
const TIMEFRAME = 'a timeframe (several events together) cannot be translated';
const PREVIEW = {
  items: [
    item({ notes: ['Only computers with Sysmon installed supply these events.'] }),
    item({ title: 'Certutil', rule_id: 'sigma-certutil', file: 'b.yml' }),
    refused('Many logins', TIMEFRAME, 14),
    refused('Port scan', TIMEFRAME, 22),
    refused('Broken', 'the rule has no logsource', 1),
    item({ title: 'Old one', status: 'exists', rule_id: 'sigma-old' }),
  ],
  counts: { ready: 2, refused: 3, exists: 1 },
};

const open = (routes: MockRoute[], opts: Parameters<typeof mockServer>[1] = {}) => {
  const server = mockServer([...routes, { method: 'POST', path: '/rules/sigma/preview', body: PREVIEW }], opts);
  return { ...server, ...renderPage(<SigmaImportPage />, { url: '/rules/import-sigma' }) };
};
const file = (name: string, content: string) => Object.assign(new File([content], name), { text: () => Promise.resolve(content) });
const paste = async () => {
  fireEvent.change(await screen.findByLabelText('Or paste a rule'), { target: { value: 'title: Whoami' } });
  await userEvent.click(screen.getByRole('button', { name: 'Check the rules' }));
  await screen.findByText('2. Look at the result');
};

describe('Import of Sigma rules', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('reads dropped files and leaves others out', async () => {
    const { calls } = open([]);
    fireEvent.drop(await screen.findByText('Drop Sigma files here (.yml)'), { dataTransfer: { files: [file('a.yml', 'title: A'), file('readme.md', 'x')] } });
    expect(await screen.findByText('1 file chosen')).toBeInTheDocument();
    expect(screen.getByText(/1 other file was left out/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Check the rules' }));
    await screen.findByText('2. Look at the result');
    expect(calls.find((c) => c.path.endsWith('/preview'))?.body).toEqual({ files: [{ name: 'a.yml', content: 'title: A' }] });
  });

  it('lists refused rules under their reason with the line', async () => {
    open([]);
    await paste();
    const section = within(screen.getByRole('region', { name: 'Cannot be imported' }));
    const reason = section.getByText(TIMEFRAME).closest('li')!;
    expect(reason).toHaveTextContent('Many logins a.yml, line 14');
    expect(reason).toHaveTextContent('Port scan a.yml, line 22');
    expect(section.getByText('the rule has no logsource')).toBeInTheDocument();
    expect(screen.getByText(/2 rules can be imported\. 3 rules cannot/)).toBeInTheDocument();
    expect(screen.getByText('Only computers with Sysmon installed supply these events.')).toBeInTheDocument();
  });

  it('imports the chosen rules as drafts, tests one on past events and switches it on', async () => {
    const { calls } = open([
      { method: 'POST', path: '/rules/sigma/import', body: { items: [item({ status: 'imported', yaml: undefined })], counts: { imported: 1 } } },
      { method: 'POST', path: '/rules/test', body: { events_scanned: 5000, truncated: false, detection_count: 3, detections: [] } },
      { method: 'POST', path: '/rules/sigma-whoami/enable', body: {} },
    ]);
    await paste();
    await userEvent.click(screen.getByRole('checkbox', { name: 'Certutil' }));
    await userEvent.click(screen.getByRole('button', { name: 'Import 1 rule as a draft' }));
    await screen.findByText(/1 rule was imported and is switched off/);
    expect(calls.find((c) => c.path.endsWith('/import'))?.body).toEqual({ files: [{ content: 'title: Whoami' }], rule_ids: ['sigma-whoami'] });
    await userEvent.click(screen.getByRole('button', { name: 'Test on past events Whoami' }));
    expect(await screen.findByText(/would have fired 3 times/)).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/rules/test')?.body).toEqual({ rule_id: 'sigma-whoami', range: '24h' });
    expect(calls.some((c) => c.path.endsWith('/enable'))).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'Switch on Whoami' }));
    expect(await screen.findByText('Switched on')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Whoami' })).toHaveAttribute('href', '/rules/sigma-whoami');
  });

  it('says when the files are too large together', async () => {
    open([{ method: 'POST', path: '/rules/sigma/preview', status: 413, body: apiError('payload_too_large', 'length limit exceeded') }]);
    fireEvent.change(await screen.findByLabelText('Or paste a rule'), { target: { value: 'x' } });
    await userEvent.click(screen.getByRole('button', { name: 'Check the rules' }));
    expect(await screen.findByText(/too large together/)).toBeInTheDocument();
  });

  it('a viewer may look at the result but not import it', async () => {
    open([], { role: 'viewer' });
    await paste();
    expect(screen.queryByRole('button', { name: /^Import/ })).not.toBeInTheDocument();
    expect(screen.getByText(/role operator or administrator can import them/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('checkbox')).not.toBeInTheDocument());
  });

  it('sorts reasons by how many rules they concern, and does not call an empty test good', () => {
    expect(byReason(PREVIEW.items).map(([m, w]) => [m, w.length])).toEqual([[TIMEFRAME, 2], ['the rule has no logsource', 1]]);
    expect(testText({ events_scanned: 0, truncated: false, detection_count: 0 }).tone).toBe('neutral');
    expect(testText({ events_scanned: 9, truncated: true, detection_count: 0 }).text).toMatch(/Only the first 9 events/);
  });
});
