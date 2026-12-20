import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import type { AiStatusResponse, LlmModel, LlmProvider, ProviderKind } from '../../api/types';
import providersJson from '../../test/fixtures/ai/providers.json';
import kindsJson from '../../test/fixtures/ai/provider-kinds.json';
import modelsJson from '../../test/fixtures/ai/models.json';
import statusJson from '../../test/fixtures/ai/status.json';
import ProvidersPage, { providerBody, initialForm } from './ProvidersPage';

const providers = providersJson as unknown as LlmProvider[];
const kinds = kindsJson as unknown as ProviderKind[];
const models = modelsJson as unknown as LlmModel[];
const status = statusJson as unknown as AiStatusResponse;
const mock = providers.find((p) => p.name === 'fi-c-mock')!;
const external = providers.find((p) => p.name === 'fi-c-external')!;
// the live mock provider had its key cleared during testing; show it as configured
const mockWithKey: LlmProvider = { ...mock, has_api_key: true };

function routes(extra: MockRoute[] = [], st: AiStatusResponse = status): MockRoute[] {
  return [
    ...extra,
    { path: '/ai/providers', body: [mockWithKey, external] },
    { path: '/ai/provider-kinds', body: kinds },
    { path: '/ai/models', body: models },
    { path: '/ai/status', body: st },
  ];
}

function card(name: string) {
  return screen.getByText(name, { selector: 'span' }).closest('section')!;
}

describe('AI providers', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('lists providers with the write-only key flag, extra header names and effective endpoint', async () => {
    mockServer(routes(), { role: 'operator' });
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    const c = card('fi-c-mock');
    expect(within(c).getByText('Configured (write-only)')).toBeInTheDocument();
    expect(within(c).getByText('X-Test')).toBeInTheDocument();
    expect(within(c).getByText(mock.effective_base_url)).toBeInTheDocument();
    expect(within(card('fi-c-external')).queryByText('Configured (write-only)')).not.toBeInTheDocument();
  });

  it('PATCH sends only the changed field and never the stored secret', async () => {
    const { calls } = mockServer(routes([{ method: 'PATCH', path: `/ai/providers/${mock.id}`, body: mockWithKey }]), { role: 'operator' });
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    await userEvent.click(within(card('fi-c-mock')).getByRole('button', { name: 'Edit provider' }));
    const timeout = await screen.findByLabelText('Timeout (seconds)');
    await userEvent.clear(timeout);
    await userEvent.type(timeout, '45');
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    const patch = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PATCH');
      if (!p) throw new Error('no PATCH yet');
      return p;
    });
    expect(patch.body).toEqual({ timeout_secs: 45 });
  });

  it('providerBody: "" clears the key, typed key is sent, headers only when replaced', () => {
    const f = initialForm(mockWithKey, kinds);
    expect(providerBody({ ...f, clear_key: true }, mockWithKey)).toEqual({ api_key: '' });
    expect(providerBody({ ...f, api_key: 'k-new' }, mockWithKey)).toEqual({ api_key: 'k-new' });
    expect(providerBody(f, mockWithKey)).toEqual({});
    expect(providerBody({ ...f, settings: '[1]' }, mockWithKey)).toMatch(/JSON object/);
  });

  it('shows the server refusal when a test is refused by local-only mode', async () => {
    mockServer(
      routes([
        {
          method: 'POST',
          path: `/ai/providers/${external.id}/test`,
          status: 409,
          body: apiError('local_only_mode', 'local-only AI mode is on: non-local providers are never contacted (not even for tests)'),
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    await userEvent.click(within(card('fi-c-external')).getByRole('button', { name: 'Test' }));
    const alert = await within(card('fi-c-external')).findByRole('alert');
    expect(alert).toHaveTextContent('Refused by local-only mode');
    expect(alert).toHaveTextContent('non-local providers are never contacted');
  });

  it('disables test/refresh of non-local providers while local-only mode is on', async () => {
    mockServer(routes([], { ...status, local_only: true }), { role: 'operator' });
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    const ext = card('fi-c-external');
    expect(within(ext).getByText('Blocked by local-only mode')).toBeInTheDocument();
    expect(within(ext).getByRole('button', { name: 'Test' })).toBeDisabled();
    expect(within(ext).getByRole('button', { name: 'Refresh models' })).toBeDisabled();
    expect(within(card('fi-c-mock')).getByRole('button', { name: 'Test' })).toBeEnabled();
  });

  it('shows the trusted-endpoint badge and locality on the card', async () => {
    const trusted: LlmProvider = { ...external, is_local: true, trusted_endpoint: true };
    mockServer(
      [
        { path: '/ai/providers', body: [mockWithKey, trusted] },
        { path: '/ai/provider-kinds', body: kinds },
        { path: '/ai/models', body: models },
        { path: '/ai/status', body: status },
      ],
      { role: 'operator' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    const c = card('fi-c-external');
    expect(within(c).getByText('Trusted endpoint')).toBeInTheDocument();
    expect(within(c).getByText(/address check skipped by administrator override/)).toBeInTheDocument();
    expect(within(card('fi-c-mock')).queryByText('Trusted endpoint')).not.toBeInTheDocument();
  });

  it('operators (no ai:egress) get no trust toggle and are warned that a URL change drops the trust', async () => {
    const trusted: LlmProvider = { ...external, is_local: true, trusted_endpoint: true, base_url: 'http://gpu.example.net:8000/v1' };
    const { calls } = mockServer(
      [
        { path: '/ai/providers', body: [trusted] },
        { path: '/ai/provider-kinds', body: kinds },
        { path: '/ai/models', body: models },
        { path: '/ai/status', body: status },
        { method: 'PATCH', path: `/ai/providers/${trusted.id}`, body: { ...trusted, trusted_endpoint: false } },
      ],
      { role: 'operator' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    await userEvent.click(screen.getByRole('button', { name: 'Edit provider' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByRole('switch', { name: /Trusted endpoint/ })).not.toBeInTheDocument();
    expect(within(dialog).getByText(/reserved for administrators \(ai:egress\)/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/Saving a different URL removes that trust/)).not.toBeInTheDocument();
    const url = within(dialog).getByLabelText(/^Endpoint/);
    await userEvent.clear(url);
    await userEvent.type(url, 'http://gpu2.example.net:8000/v1');
    expect(within(dialog).getByRole('note')).toHaveTextContent('Saving a different URL removes that trust');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    const patch = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PATCH');
      if (!p) throw new Error('no PATCH yet');
      return p;
    });
    expect(patch.body).toEqual({ base_url: 'http://gpu2.example.net:8000/v1' });
  });

  it('admins (ai:egress) trust an endpoint only after confirming what it asserts', async () => {
    const { calls } = mockServer(
      routes([{ method: 'PATCH', path: `/ai/providers/${external.id}`, body: { ...external, is_local: true, trusted_endpoint: true } }]),
      { role: 'admin' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    await userEvent.click(within(card('fi-c-external')).getByRole('button', { name: 'Edit provider' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('switch', { name: 'Trusted endpoint (administrator override)' }));
    const confirm = await screen.findByRole('dialog', { name: 'Trust this endpoint as local?' });
    expect(confirm).toHaveTextContent(/skips its local-address checks/);
    expect(confirm).toHaveTextContent(/receives the data the policy allows for local providers/);
    await userEvent.click(within(confirm).getByRole('button', { name: 'Trust endpoint' }));
    expect(within(dialog).getByRole('switch', { name: 'Trusted endpoint (administrator override)' })).toHaveAttribute('aria-checked', 'true');
    await userEvent.click(within(dialog).getByRole('switch', { name: 'Local provider' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    const patch = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PATCH');
      if (!p) throw new Error('no PATCH yet');
      return p;
    });
    expect(patch.body).toEqual({ is_local: true, trusted_endpoint: true });
  });

  it('shows the server reason when is_local is refused for a public address', async () => {
    const reason =
      'is_local is refused: api.example.com resolves to a public address; ask an administrator to mark the endpoint trusted (trusted_endpoint)';
    mockServer(
      routes([
        { method: 'PATCH', path: `/ai/providers/${external.id}`, status: 422, body: apiError('validation_failed', 'invalid input', { fields: { is_local: reason } }) },
      ]),
      { role: 'operator' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    await userEvent.click(within(card('fi-c-external')).getByRole('button', { name: 'Edit provider' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('switch', { name: 'Local provider' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText(reason)).toBeInTheDocument();
  });

  it('shows a 403 ai:egress refusal with the refused fields', async () => {
    mockServer(
      routes([
        {
          method: 'PATCH',
          path: `/ai/providers/${external.id}`,
          status: 403,
          body: apiError('forbidden', 'changing trusted_endpoint requires the ai:egress permission', { required: 'ai:egress', fields: ['trusted_endpoint'] }),
        },
      ]),
      { role: 'admin' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-external', { selector: 'span' });
    await userEvent.click(within(card('fi-c-external')).getByRole('button', { name: 'Edit provider' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('switch', { name: 'Trusted endpoint (administrator override)' }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Trust this endpoint as local?' })).getByRole('button', { name: 'Trust endpoint' }));
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('needs the ai:egress permission');
    expect(alert).toHaveTextContent('trusted_endpoint');
  });

  it('a test blocked by policy shows its reason', async () => {
    mockServer(
      routes([
        {
          method: 'POST',
          path: `/ai/providers/${mock.id}/test`,
          body: {
            ok: false,
            error_kind: 'blocked_by_policy',
            detail: 'endpoint 203.0.113.9 is not a loopback or private address; the provider is marked local',
            latency_ms: null,
            models_found: null,
          },
        },
      ]),
      { role: 'operator' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    await userEvent.click(within(card('fi-c-mock')).getByRole('button', { name: 'Test' }));
    const st = await within(card('fi-c-mock')).findByRole('status');
    expect(st).toHaveTextContent('Blocked by policy — not contacted');
    expect(st).toHaveTextContent('is not a loopback or private address');
  });

  it('viewers (no ai:write) get no write controls', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    expect(screen.queryByRole('button', { name: 'Test' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit provider' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add provider/ })).not.toBeInTheDocument();
  });

  it('has the shared AI header and no cross-link buttons', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ProvidersPage />, { url: '/ai/providers' });
    await screen.findByText('fi-c-mock', { selector: 'span' });
    expect(screen.getByRole('heading', { name: 'AI' })).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'AI sections' });
    expect(within(nav).getByRole('link', { name: 'Providers & models' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).getByRole('link', { name: 'Analysis settings' })).toHaveAttribute('href', '/ai');
    expect(screen.queryByRole('link', { name: 'AI Center' })).not.toBeInTheDocument();
  });

  it('explains a failed last test in plain words with the raw text behind Details', async () => {
    const raw = 'connection error: error sending request: client error (Connect): tcp connect error: (os error 10061)';
    const failing: LlmProvider = { ...mockWithKey, last_test_at: '2026-12-17T19:00:00Z', last_test_ok: false, last_test_detail: raw };
    mockServer(
      [
        { path: '/ai/providers', body: [failing] },
        { path: '/ai/provider-kinds', body: kinds },
        { path: '/ai/models', body: models },
        { path: '/ai/status', body: status },
      ],
      { role: 'viewer' },
    );
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    const c = card('fi-c-mock');
    expect(within(c).getByText('The target refused the connection')).toBeInTheDocument();
    expect(within(c).queryByText(raw)).not.toBeInTheDocument();
    await userEvent.click(within(c).getByRole('button', { name: 'Details' }));
    expect(within(c).getByText(raw)).toBeInTheDocument();
  });
});
