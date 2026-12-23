import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { groupLossText, kindOf, LoginProviderTab } from './LoginProviderTab';

const CALLBACK = 'https://ilios.example.org:8443/api/v1/auth/oidc/callback';
const none = { configured: false, linked_users: 0, redirect_uri: CALLBACK, redirect_uri_problem: null };
const stored = {
  ...none, configured: true, enabled: true, name: 'Company login', issuer: 'https://id.example.org/realms/staff', client_id: 'ilios', has_client_secret: true, ca_pem: null,
  scopes: 'openid profile email', groups_claim: 'groups', role_mapping: [{ group: 'soc', role: 'analyst' }], auto_create: 'mapped', trusted_mfa: ['mfa'], password_for_linked: true, linked_users: 3,
};

const open = (provider: object, more: MockRoute[] = []) => {
  const server = mockServer([{ path: '/auth/oidc/provider', body: provider }, ...more]);
  renderPage(<LoginProviderTab />, { url: '/settings?tab=login' });
  return server;
};
const type = async (label: RegExp, text: string) => userEvent.type(screen.getByLabelText(label), text);

describe('Settings, login provider', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('explains, tests and stores a new provider', async () => {
    const { calls } = open(none, [
      { method: 'POST', path: '/auth/oidc/provider/test', body: { ok: true, keys: 2 } },
      { method: 'PUT', path: '/auth/oidc/provider', body: stored },
    ]);
    expect(await screen.findByText(CALLBACK)).toBeInTheDocument();
    expect(screen.getByText(/App registrations/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Your provider'), 'keycloak');
    expect(screen.getByText(/Valid redirect URIs/)).toBeInTheDocument();
    await type(/^Name on the sign-in page/, 'Company login');
    await type(/^Address of the provider/, 'https://id.example.org/realms/staff');
    await userEvent.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByText(/The provider answers and the address is right/)).toBeInTheDocument();
    await type(/^Client ID/, 'ilios');
    await type(/^Client secret/, 's3cret');
    await userEvent.selectOptions(screen.getByLabelText('At the first sign-in through the provider'), 'mapped');
    await userEvent.click(screen.getByRole('button', { name: 'Add a group' }));
    await type(/^Group 1/, 'it-admins');
    await userEvent.selectOptions(screen.getByLabelText('Role of group 1'), 'admin');
    expect(screen.getByText(/Whoever manages this group at the provider decides/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('switch', { name: /^Show the button/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Login provider saved')).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith('/test'))?.body).toEqual({ issuer: 'https://id.example.org/realms/staff' });
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      enabled: true, name: 'Company login', issuer: 'https://id.example.org/realms/staff', client_id: 'ilios', client_secret: 's3cret', ca_pem: null,
      scopes: 'openid profile email', groups_claim: 'groups', role_mapping: [{ group: 'it-admins', role: 'admin' }], auto_create: 'mapped', trusted_mfa: [], password_for_linked: true,
    });
  });

  it('keeps the stored secret, and wants it again for another address', async () => {
    const { calls } = open(stored, [{ method: 'PUT', path: '/auth/oidc/provider', body: stored }]);
    expect(await screen.findByText(/People can sign in through Company login\. 3 accounts are linked with it\./)).toBeInTheDocument();
    await type(/^Name on the sign-in page/, '!');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const body = calls.find((c) => c.method === 'PUT')?.body as Record<string, unknown>;
    expect(body).toMatchObject({ name: 'Company login!', trusted_mfa: ['mfa'], role_mapping: stored.role_mapping });
    expect(body).not.toHaveProperty('client_secret');
    await screen.findByText('Login provider saved');
    await type(/^Address of the provider/, '2');
    expect(screen.getByText(/enter the secret again/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  });

  it('can remove the stored secret', async () => {
    let removed = false;
    const now = () => ({ ...stored, has_client_secret: !removed });
    const { calls } = mockServer([
      { method: 'PUT', path: '/auth/oidc/provider', body: () => ((removed = true), now()) },
      { path: '/auth/oidc/provider', body: now },
    ]);
    renderPage(<LoginProviderTab />, { url: '/settings?tab=login' });
    await userEvent.click(await screen.findByRole('checkbox', { name: /^Remove the stored secret/ }));
    expect(screen.getByLabelText(/^Client secret/)).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await screen.findByText('Login provider saved');
    expect(calls.find((c) => c.method === 'PUT')?.body).toMatchObject({ client_secret: '' });
    await waitFor(() => expect(screen.queryByRole('checkbox', { name: /^Remove the stored secret/ })).not.toBeInTheDocument());
  });

  it('shows what the server refuses at the field, and what the test found', async () => {
    open(stored, [
      { method: 'POST', path: '/auth/oidc/provider/test', body: { ok: false, problem: 'description of the provider: HTTP 404' } },
      { method: 'PUT', path: '/auth/oidc/provider', status: 422, body: apiError('validation_failed', 'x', { fields: { issuer: 'the provider calls itself "https://other"' } }) },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Test' }));
    expect(await screen.findByText(/HTTP 404/)).toBeInTheDocument();
    await type(/^Name on the sign-in page/, '!');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('the provider calls itself "https://other"')).toBeInTheDocument();
    expect(screen.getByText(/Not saved\. The field/)).toBeInTheDocument();
  });

  it('leads to the setting when the web address of the console is missing', async () => {
    open({ ...none, redirect_uri: null, redirect_uri_problem: 'the public address of the web interface is not set (setting notifications.public_base_url)' });
    expect(await screen.findByRole('link', { name: 'Open settings' })).toHaveAttribute('href', '/settings?tab=general&setting=notifications.public_base_url');
    expect(screen.getByRole('switch', { name: /^Show the button/ })).toBeDisabled();
  });

  it('warns before everybody with a Google account can come in', async () => {
    open(none);
    await userEvent.selectOptions(await screen.findByLabelText('Your provider'), 'google');
    expect(screen.getByLabelText(/^Address of the provider/)).toHaveValue('https://accounts.google.com');
    await userEvent.selectOptions(screen.getByLabelText('At the first sign-in through the provider'), 'all');
    expect(screen.getByText(/Everybody in the world can have a Google account/)).toBeInTheDocument();
  });

  it('is removed only after a question', async () => {
    const { calls } = open(stored, [{ method: 'DELETE', path: '/auth/oidc/provider', status: 204 }]);
    await userEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true));
  });

  it('knows the usual providers and says what losing a group means', () => {
    expect(['https://login.microsoftonline.com/x/v2.0', 'https://accounts.google.com', 'https://id.example.org/realms/a', 'https://auth.example.org/'].map(kindOf)).toEqual(['entra', 'google', 'keycloak', 'other']);
    expect(groupLossText('mapped')).toMatch(/refused the next time/);
    expect(groupLossText('off')).toMatch(/becomes a viewer the next time/);
  });
});
