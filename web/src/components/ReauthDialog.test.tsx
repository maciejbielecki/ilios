import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api, errorMessage } from '../api/client';
import { apiError, mockServer, renderPage } from '../test/harness';
import { useAuth } from '../auth/AuthContext';
import { useState } from 'react';
import { ReauthDialog } from './ReauthDialog';

function Sensitive() {
  const { me } = useAuth();
  const [result, setResult] = useState('');
  const run = () =>
    void Promise.all([api.post('/users', { username: 'a' }), api.del('/users/b')]).then(
      () => setResult('done'),
      (e) => setResult(`refused: ${errorMessage(e)}`),
    );
  return (
    <>
      <button onClick={run}>Change users</button>
      <p>{result}</p>
      <p>{me ? 'signed in' : 'signed out'}</p>
      <ReauthDialog />
    </>
  );
}

/** A server that wants the password first, answering 401 as strictly as it could. */
function server() {
  let confirmed = false;
  const original = mockServer([]);
  const fetchMock = original.fetchMock.getMockImplementation()!;
  const seen: string[] = [];
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const path = input.replace('/api/v1', '');
    if (path === '/auth/confirm') {
      const body = JSON.parse(String(init?.body)) as { password: string };
      seen.push(`confirm ${body.password}`);
      if (body.password !== 'right') return json(401, apiError('invalid_credentials', 'the password is wrong'));
      confirmed = true;
      return new Response(null, { status: 204 });
    }
    if (path.startsWith('/users')) {
      seen.push(`${init?.method} ${path} ${confirmed}`);
      return confirmed ? json(200, {}) : json(401, apiError('reauth_required', 'confirm your password'));
    }
    return fetchMock(input, init);
  });
  return seen;
}

describe('Confirm your password', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('asks once for requests refused together, then sends them again; a wrong password does not sign out', async () => {
    const seen = server();
    renderPage(<Sensitive />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change users' }));
    const pass = await screen.findByLabelText(/^Password/);
    await userEvent.type(pass, 'wrong');
    await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(await screen.findByText('the password is wrong')).toBeInTheDocument();
    await userEvent.clear(pass);
    await userEvent.type(pass, 'right{Enter}');
    expect(await screen.findByText('done')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('signed in')).toBeInTheDocument();
    expect(seen).toEqual(['POST /users false', 'DELETE /users/b false', 'confirm wrong', 'confirm right', 'POST /users true', 'DELETE /users/b true']);
  });

  it('Cancel gives the page the original refusal and repeats nothing', async () => {
    const seen = server();
    renderPage(<Sensitive />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change users' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.getByText('refused: confirm your password')).toBeInTheDocument());
    expect(seen).toHaveLength(2);
    expect(screen.getByText('signed in')).toBeInTheDocument();
  });
});
