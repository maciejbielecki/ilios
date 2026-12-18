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

  it('viewers (no ai:write) get no write controls', async () => {
    mockServer(routes(), { role: 'viewer' });
    renderPage(<ProvidersPage />);
    await screen.findByText('fi-c-mock', { selector: 'span' });
    expect(screen.queryByRole('button', { name: 'Test' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit provider' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add provider/ })).not.toBeInTheDocument();
  });
});
