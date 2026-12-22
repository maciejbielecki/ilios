import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage } from '../../test/harness';
import { BASE_URL_KEY, BaseUrlNotice, shareableOrigin } from './BaseUrlNotice';

const entry = (value: string) => ({ [BASE_URL_KEY]: { value, default: '', description: '' } });

describe('BaseUrlNotice', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('warns about messages without links and saves the current address', async () => {
    let value = '';
    const { calls } = mockServer([
      { path: '/settings', body: () => entry(value) },
      { method: 'PUT', path: `/settings/${BASE_URL_KEY}`, body: () => ((value = 'https://ilios.lan:8443'), {}) },
    ]);
    renderPage(<BaseUrlNotice origin="https://ilios.lan:8443" />);
    expect(await screen.findByText('Messages are sent without links.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Use https://ilios.lan:8443' }));
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ value: 'https://ilios.lan:8443' }));
    await waitFor(() => expect(screen.queryByText('Messages are sent without links.')).not.toBeInTheDocument());
  });

  it('does not offer an address that works only on this computer', async () => {
    mockServer([{ path: '/settings', body: entry('') }]);
    renderPage(<BaseUrlNotice origin="https://localhost:8443" />);
    expect(await screen.findByText(/works only on this computer/)).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('asks nothing of a user who may not read settings', async () => {
    const { calls } = mockServer([{ path: '/settings', body: entry('') }], { role: 'operator' });
    renderPage(<><BaseUrlNotice origin="https://ilios.lan" /><p>page</p></>);
    await screen.findByText('page');
    expect(calls).toEqual([]);
  });

  it.each([
    ['https://ilios.lan:8443', 'https://ilios.lan:8443'],
    ['https://127.0.0.1:8443', null],
    ['https://[::1]:8443', null],
    ['http://localhost:5173', null],
    ['null', null],
  ])('shareableOrigin(%s)', (o, want) => expect(shareableOrigin(o)).toBe(want));
});
