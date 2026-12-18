import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import type { AiPolicy, AiStatusResponse, LlmModel, LlmRoute } from '../../api/types';
import policyJson from '../../test/fixtures/ai/policy.json';
import statusJson from '../../test/fixtures/ai/status.json';
import routesJson from '../../test/fixtures/ai/routes.json';
import modelsJson from '../../test/fixtures/ai/models.json';
import analysesJson from '../../test/fixtures/ai/analyses.json';
import AiCenterPage, { policyBody, routeBody } from './AiCenterPage';

const policy = policyJson as unknown as AiPolicy;
const status = statusJson as unknown as AiStatusResponse;
const routes = routesJson as unknown as LlmRoute[];
const models = modelsJson as unknown as LlmModel[];

function server(extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: '/ai/policy', body: policy },
    { path: '/ai/status', body: status },
    { path: '/ai/routes', body: routes },
    { path: '/ai/models', body: models },
    { path: '/ai/analyses', body: analysesJson },
  ];
}

describe('AI Center', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('admins (ai:egress) save the policy with local-only and data-privacy flags', async () => {
    const { calls } = mockServer(server([{ method: 'PUT', path: '/ai/policy', body: { ...policy, local_only: true } }]), { role: 'admin' });
    renderPage(<AiCenterPage />);
    await userEvent.click(await screen.findByLabelText('Local-only mode'));
    await userEvent.click(screen.getByLabelText('Host names to external providers'));
    await userEvent.click(screen.getByRole('button', { name: 'Save policy' }));
    const put = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PUT');
      if (!p) throw new Error('no PUT');
      return p;
    });
    expect(put.body).toEqual(policyBody({ ...policy, local_only: true, external: { ...policy.external, allow_hostnames: true } }));
    const body = put.body as Record<string, unknown>;
    expect(body.local_only).toBe(true);
    expect((body.external as Record<string, boolean>).allow_hostnames).toBe(true);
    expect(Object.keys(body).sort()).toEqual(Object.keys(policyBody(policy)).sort());
  });

  it('operators (ai:write, no ai:egress) see the egress controls read-only and save only the other fields', async () => {
    const { calls } = mockServer(server([{ method: 'PUT', path: '/ai/policy', body: { ...policy, max_events_per_prompt: 80 } }]), { role: 'operator' });
    renderPage(<AiCenterPage />);
    expect(await screen.findByRole('switch', { name: 'Local-only mode' })).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Host names to external providers' })).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'Command lines to local providers' })).toBeDisabled();
    expect(screen.getByRole('switch', { name: 'AI analysis enabled' })).toBeEnabled();
    expect(screen.getByRole('note')).toHaveTextContent('reserved for administrators (ai:egress)');
    const max = screen.getByLabelText(/^Max events per prompt/);
    await userEvent.clear(max);
    await userEvent.type(max, '80');
    await userEvent.click(screen.getByRole('button', { name: 'Save policy' }));
    const put = await vi.waitFor(() => {
      const p = calls.find((c) => c.method === 'PUT');
      if (!p) throw new Error('no PUT');
      return p;
    });
    const body = put.body as Record<string, unknown>;
    expect(body.max_events_per_prompt).toBe(80);
    expect(Object.keys(body)).not.toContain('local_only');
    expect(Object.keys(body)).not.toContain('external');
    expect(Object.keys(body)).not.toContain('local');
    expect(put.body).toEqual(policyBody({ ...policy, max_events_per_prompt: 80 }, false));
  });

  it('shows a 403 ai:egress refusal with the refused fields', async () => {
    mockServer(
      server([
        {
          method: 'PUT',
          path: '/ai/policy',
          status: 403,
          body: apiError('forbidden', 'changing local_only, external.allow_ips requires the ai:egress permission', {
            required: 'ai:egress',
            fields: ['local_only', 'external.allow_ips'],
          }),
        },
      ]),
      { role: 'admin' },
    );
    renderPage(<AiCenterPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Save policy' }));
    const alert = await screen.findByText(/needs the ai:egress permission/);
    expect(alert.closest('[role="alert"]')).toHaveTextContent('local_only, external.allow_ips');
  });

  it('shows a policy field error from the server next to the field', async () => {
    mockServer(
      server([
        { method: 'PUT', path: '/ai/policy', status: 422, body: apiError('validation_failed', 'must be > 0', { fields: { daily_token_budget: 'daily_token_budget must be > 0' } }) },
      ]),
      { role: 'operator' },
    );
    renderPage(<AiCenterPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Save policy' }));
    expect(await screen.findByText('daily_token_budget must be > 0')).toBeInTheDocument();
  });

  it('renders status from the real shape and the routing table', async () => {
    mockServer(server(), { role: 'viewer' });
    renderPage(<AiCenterPage />);
    expect(await screen.findByText('Analyses (24h)')).toBeInTheDocument();
    expect(await screen.findByLabelText('Primary model for classification')).toBeDisabled();
    // viewers cannot save the policy
    expect(screen.queryByRole('button', { name: 'Save policy' })).not.toBeInTheDocument();
  });

  it('routeBody keeps only writable route fields', () => {
    const r = routes.find((x) => x.task === 'classification')!;
    expect(Object.keys(routeBody(r)).sort()).toEqual(['enabled', 'fallback_model_ids', 'max_output_tokens', 'model_id', 'temperature']);
  });

  it('opens an analysis detail from the list', async () => {
    const first = analysesJson.items[0]!;
    const { calls } = mockServer(server([{ path: `/ai/analyses/${first.id}`, body: first }]), { role: 'viewer' });
    renderPage(<AiCenterPage />);
    const panel = (await screen.findByText('Recent analyses')).closest('section')!;
    const rows = await within(panel).findAllByRole('row');
    await userEvent.click(rows[1]!);
    await vi.waitFor(() => expect(calls.some((c) => c.path === `/ai/analyses/${first.id}`)).toBe(true));
    expect(await screen.findByText('Mock analysis summary.', { exact: false })).toBeInTheDocument();
  });
});
