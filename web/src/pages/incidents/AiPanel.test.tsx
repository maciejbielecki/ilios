import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute } from '../../test/harness';
import { incidentDetail, page } from '../../test/fixtures/incidents';
import { AiPanel } from './AiPanel';

const UUID = incidentDetail.id;

function routes(status: { enabled: boolean; routed_tasks: string[] }, extra: MockRoute[] = []): MockRoute[] {
  return [
    ...extra,
    { path: `/incidents/${UUID}/analyses`, body: [] },
    { path: '/ai/status', body: { ...status, local_only: false } },
    { path: '/ai/models', body: page([]) },
  ];
}

describe('AiPanel', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('explains that AI is disabled and disables Analyze (server would answer 409 ai_disabled)', async () => {
    mockServer(routes({ enabled: false, routed_tasks: [] }), { role: 'analyst' });
    renderPage(<AiPanel incident={incidentDetail} />);
    expect(await screen.findByText(/AI analysis is disabled on this server/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Analyze now/ })).toBeDisabled();
  });

  it('shows the server refusal (409 no_route) with its message and a hint', async () => {
    const { calls } = mockServer(
      routes({ enabled: true, routed_tasks: ['investigation'] }, [
        {
          method: 'POST',
          path: `/incidents/${UUID}/analyze`,
          status: 409,
          body: apiError('no_route', 'no usable model is routed for the investigation task (PUT /ai/routes/investigation)'),
        },
      ]),
      { role: 'analyst' },
    );
    renderPage(<AiPanel incident={incidentDetail} />);
    const btn = await screen.findByRole('button', { name: /Analyze now/ });
    await waitFor(() => expect(btn).toBeEnabled());
    await userEvent.click(btn);
    expect(await screen.findByText(/no usable model is routed for the investigation task/)).toBeInTheDocument();
    expect(screen.getByText(/Route a model to this task on the AI page/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')!.body).toEqual({ task: 'investigation' });
  });

  it('disables Analyze for a task without a usable route', async () => {
    mockServer(routes({ enabled: true, routed_tasks: ['classification'] }), { role: 'analyst' });
    renderPage(<AiPanel incident={incidentDetail} />);
    expect(await screen.findByText(/No usable model is routed for the Investigation task/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Analyze now/ })).toBeDisabled();
  });

  it('flags prompt injection from the analysis row', async () => {
    const analysis = {
      id: '01a28580-0000-7000-8000-000000000001', incident_id: UUID, task: 'investigation', provider_id: null,
      provider_name: 'mock-local', model: 'mock-1', status: 'ok', result: { verdict: 'true_positive', summary: 'Encoded command.' },
      verdict: 'true_positive', severity: 'high', confidence: 0.8, injection_suspected: true, request_meta: { injection_suspected: true },
      error: '', prompt_tokens: 100, completion_tokens: 20, duration_ms: 1200, requested_by: null, requested_by_name: null,
      automatic: true, advisory: true, created_at: '2026-12-17T19:30:00Z',
    };
    mockServer([{ path: `/incidents/${UUID}/analyses`, body: [analysis] }], { role: 'viewer' });
    renderPage(<AiPanel incident={incidentDetail} />);
    expect(await screen.findByText(/Prompt injection suspected\./)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Run details/ }));
    expect(screen.getByText('automatically (policy)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Analyze/ })).not.toBeInTheDocument();
  });

  const analysis = (over: Record<string, unknown> = {}) => ({
    id: '01a28580-0000-7000-8000-000000000002', incident_id: UUID, task: 'investigation', provider_id: null, provider_name: 'mock-local',
    model: 'mock-1', status: 'ok', result: { verdict: 'true_positive', summary: 'Encoded command launched.', reasoning: 'Encoded command launched.' },
    verdict: 'true_positive', severity: 'high', confidence: 0.75, injection_suspected: false, request_meta: {}, error: '',
    prompt_tokens: 100, completion_tokens: 20, duration_ms: 1200, requested_by: null, requested_by_name: null, automatic: true, advisory: true,
    created_at: '2026-12-17T19:30:00Z', ...over,
  });

  it('shows identical summary and reasoning once and labels the model confidence', async () => {
    mockServer([{ path: `/incidents/${UUID}/analyses`, body: [analysis()] }], { role: 'viewer' });
    renderPage(<AiPanel incident={{ ...incidentDetail, ai_summary: 'Encoded command launched.' }} />);
    expect(await screen.findByText('Model confidence')).toBeInTheDocument();
    expect(screen.getAllByText('Encoded command launched.')).toHaveLength(1);
    expect(screen.queryByText('Reasoning')).not.toBeInTheDocument();
  });

  it('keeps run metadata and history closed until opened', async () => {
    mockServer([{ path: `/incidents/${UUID}/analyses`, body: [analysis()] }], { role: 'viewer' });
    renderPage(<AiPanel incident={incidentDetail} />);
    const run = await screen.findByRole('button', { name: /Run details/ });
    expect(run).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('mock-1')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /History/ })).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(run);
    expect(screen.getByText('mock-1')).toBeInTheDocument();
  });

  it('renders an analysis error through ErrorDetail (short sentence, raw text behind Details)', async () => {
    const raw = 'provider http 503: {"error":{"message":"overloaded"}} at https://api.example.invalid/v1/messages';
    mockServer([{ path: `/incidents/${UUID}/analyses`, body: [analysis({ status: 'error', error: raw, verdict: null, result: {} })] }], { role: 'viewer' });
    renderPage(<AiPanel incident={incidentDetail} />);
    expect(await screen.findByRole('button', { name: 'Details' })).toBeInTheDocument();
  });
});
