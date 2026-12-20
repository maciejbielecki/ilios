import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { apiError, mockServer, renderPage, type MockRoute, type RecordedRequest } from '../../test/harness';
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

async function openPolicy() {
  await userEvent.click(await screen.findByRole('button', { name: /Change policy|Show all policy settings/ }));
}

describe('AI Center', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('admins (ai:egress) save the policy with local-only and data-privacy flags', async () => {
    const { calls } = mockServer(server([{ method: 'PUT', path: '/ai/policy', body: { ...policy, local_only: true } }]), { role: 'admin' });
    renderPage(<AiCenterPage />);
    await openPolicy();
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
    await openPolicy();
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
    await openPolicy();
    await userEvent.click(await screen.findByLabelText('Local-only mode'));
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
    await openPolicy();
    const max = await screen.findByLabelText(/^Max events per prompt/);
    await userEvent.clear(max);
    await userEvent.type(max, '80');
    await userEvent.click(await screen.findByRole('button', { name: 'Save policy' }));
    expect(await screen.findByText('daily_token_budget must be > 0')).toBeInTheDocument();
  });

  it('Save policy is dirty-aware, with Discard and an unsaved marker', async () => {
    mockServer(server(), { role: 'operator' });
    renderPage(<AiCenterPage />);
    await openPolicy();
    const save = await screen.findByRole('button', { name: 'Save policy' });
    expect(save).toBeDisabled();
    const policyPanel = save.closest('section')!;
    expect(within(policyPanel).getByRole('button', { name: 'Discard' })).toBeDisabled();
    const max = screen.getByLabelText(/^Max events per prompt/);
    await userEvent.clear(max);
    await userEvent.type(max, '80');
    expect(save).toBeEnabled();
    expect(within(policyPanel).getByText('Unsaved changes')).toBeInTheDocument();
    await userEvent.click(within(policyPanel).getByRole('button', { name: 'Discard' }));
    expect(max).toHaveValue(50);
    expect(save).toBeDisabled();
    expect(screen.queryByText('Unsaved changes')).not.toBeInTheDocument();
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

  it('has the shared AI header with the two section tabs', async () => {
    mockServer(server(), { role: 'viewer' });
    renderPage(<AiCenterPage />, { url: '/ai' });
    expect(await screen.findByRole('heading', { name: 'AI' })).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'AI sections' });
    expect(within(nav).getByRole('link', { name: 'Analysis settings' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).getByRole('link', { name: 'Providers & models' })).toHaveAttribute('href', '/ai/providers');
    expect(screen.queryByRole('link', { name: 'LLM providers' })).not.toBeInTheDocument();
  });

  describe('setup guide', () => {
    const empty = (over: Partial<AiStatusResponse> = {}): AiStatusResponse => ({ ...status, providers: { total: 0, enabled: 0, local: 0 }, ...over });

    it('is hidden when everything is in place', async () => {
      mockServer(server(), { role: 'operator' });
      renderPage(<AiCenterPage />);
      await screen.findByText('Analyses (24h)');
      await screen.findByLabelText('Primary model for classification');
      expect(screen.queryByText('Set up AI analysis')).not.toBeInTheDocument();
    });

    it('lists the four steps with their state on a fresh install', async () => {
      mockServer(
        [
          { path: '/ai/policy', body: { ...policy, enabled: false } },
          { path: '/ai/status', body: empty({ enabled: false }) },
          { path: '/ai/routes', body: routes.map((r) => ({ ...r, enabled: false, configured: false, model_id: null, fallback_model_ids: [] })) },
          { path: '/ai/models', body: [] },
          { path: '/ai/analyses', body: analysesJson },
        ],
        { role: 'operator' },
      );
      renderPage(<AiCenterPage />);
      const guide = (await screen.findByText('Set up AI analysis')).closest('section')!;
      const steps = within(guide).getAllByRole('listitem');
      expect(steps).toHaveLength(4);
      expect(steps[0]).toHaveTextContent('Current step');
      for (const step of steps.slice(1)) expect(step).toHaveTextContent('Upcoming');
      expect(within(guide).getByRole('link', { name: 'Add a provider' })).toHaveAttribute('href', '/ai/providers');
      expect(steps[0]).toHaveAttribute('aria-current', 'step');
    });

    it('marks finished steps and turns analysis on from the last step', async () => {
      const { calls } = mockServer(
        [
          { method: 'PUT', path: '/ai/policy', body: { ...policy, enabled: true } },
          { path: '/ai/policy', body: { ...policy, enabled: false } },
          { path: '/ai/status', body: { ...status, enabled: false } },
          { path: '/ai/routes', body: routes },
          { path: '/ai/models', body: models },
          { path: '/ai/analyses', body: analysesJson },
        ],
        { role: 'operator' },
      );
      renderPage(<AiCenterPage />);
      const guide = (await screen.findByText('Set up AI analysis')).closest('section')!;
      const steps = within(guide).getAllByRole('listitem');
      expect(steps[0]).toHaveTextContent('Done');
      expect(steps[1]).toHaveTextContent('Done');
      expect(steps[2]).toHaveTextContent('Done');
      expect(steps[3]).toHaveTextContent('Current step');
      await userEvent.click(within(guide).getByRole('button', { name: 'Turn on AI analysis' }));
      const put = await vi.waitFor(() => {
        const p = calls.find((c) => c.method === 'PUT' && c.path === '/ai/policy');
        if (!p) throw new Error('no PUT');
        return p;
      });
      expect((put.body as { enabled: boolean }).enabled).toBe(true);
    });
  });

  describe('task routing draft', () => {
    const saved = (path: RegExp = /^\/ai\/routes\/[a-z_]+$/): MockRoute => ({ method: 'PUT', path, body: (req: RecordedRequest) => ({ ...routes[0], task: req.path.split('/').pop() }) });
    const putCalls = (calls: { method: string; path: string }[]) => calls.filter((c) => c.method === 'PUT' && c.path.startsWith('/ai/routes/'));
    const small = models.find((m) => m.model === 'mock-small')!;
    const large = models.find((m) => m.model === 'mock-large')!;

    it('tracks unsaved changes and discards them', async () => {
      const { calls } = mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const save = await screen.findByRole('button', { name: 'Save routing' });
      expect(save).toBeDisabled();
      const routing = save.closest('section')!;
      expect(within(routing).getByRole('button', { name: 'Discard' })).toBeDisabled();
      expect(screen.queryByText(/Unsaved changes/)).not.toBeInTheDocument();
      const temp = screen.getByLabelText('Temperature for report');
      await userEvent.clear(temp);
      await userEvent.type(temp, '0.7');
      expect(save).toBeEnabled();
      expect(screen.getByText(/Unsaved changes \(1 task\)/)).toBeInTheDocument();
      await userEvent.click(within(routing).getByRole('button', { name: 'Discard' }));
      expect(screen.getByLabelText('Temperature for report')).toHaveValue('0.10');
      expect(screen.getByRole('button', { name: 'Save routing' })).toBeDisabled();
      expect(putCalls(calls)).toHaveLength(0);
    });

    it('saves only the changed tasks with one button', async () => {
      const { calls } = mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      for (const task of ['report', 'explanation']) {
        const max = await screen.findByLabelText(`Max output tokens for ${task}`);
        await userEvent.clear(max);
        await userEvent.type(max, '900');
      }
      await userEvent.click(screen.getByRole('button', { name: 'Save routing' }));
      await vi.waitFor(() => expect(putCalls(calls)).toHaveLength(2));
      expect(putCalls(calls).map((c) => c.path).sort()).toEqual(['/ai/routes/explanation', '/ai/routes/report']);
      const body = (putCalls(calls)[0] as unknown as { body: Record<string, unknown> }).body;
      expect(Object.keys(body).sort()).toEqual(['enabled', 'fallback_model_ids', 'max_output_tokens', 'model_id', 'temperature']);
      expect(body.max_output_tokens).toBe(900);
    });

    it('shows a failed row\'s server error on that row and keeps the others saved', async () => {
      const { calls } = mockServer(
        server([
          { method: 'PUT', path: '/ai/routes/verification', status: 422, body: apiError('validation_failed', 'verification needs a different model than the other tasks') },
          saved(),
        ]),
        { role: 'operator' },
      );
      renderPage(<AiCenterPage />);
      for (const task of ['verification', 'report']) {
        const max = await screen.findByLabelText(`Max output tokens for ${task}`);
        await userEvent.clear(max);
        await userEvent.type(max, '800');
      }
      await userEvent.click(screen.getByRole('button', { name: 'Save routing' }));
      const row = (await screen.findByText(/verification needs a different model/)).closest('tr')!;
      expect(row).toHaveTextContent('Verification');
      expect(row).toHaveTextContent('Not saved');
      await vi.waitFor(() => expect(putCalls(calls)).toHaveLength(2));
      // the report row saved: only the failed task is still a draft
      expect(await screen.findByText(/Unsaved changes \(1 task\)/)).toBeInTheDocument();
      expect(screen.getByRole('status')).toHaveTextContent('Not saved: Verification');
    });

    it('"Use one model for all tasks" fills the draft; saving sends every task but verification', async () => {
      const { calls } = mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const pick = await screen.findByLabelText('Model for all tasks');
      await userEvent.selectOptions(pick, large.id);
      await userEvent.click(screen.getByRole('button', { name: 'Apply to all tasks' }));
      // the policy "Verify with a different model" is on: verification keeps its own model
      expect(screen.getByText(/Verification keeps its own model because the policy requires a different one/)).toBeInTheDocument();
      for (const r of routes) expect(screen.getByLabelText(`Primary model for ${r.task}`)).toHaveValue(large.id);
      expect(screen.getByText(/Unsaved changes \(8 tasks\)/)).toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: 'Save routing' }));
      await vi.waitFor(() => expect(putCalls(calls)).toHaveLength(8));
      expect(putCalls(calls).some((c) => c.path === '/ai/routes/verification')).toBe(false);
      const withModel = putCalls(calls).map((c) => (c as unknown as { path: string; body: { model_id: string; enabled: boolean } }));
      expect(withModel.every((c) => c.body.model_id === large.id)).toBe(true);
      // on/off is kept per task
      for (const c of withModel) expect(c.body.enabled).toBe(routes.find((r) => c.path.endsWith(`/${r.task}`))!.enabled);
      expect(small.id).not.toBe(large.id);
    });

    it('switches on tasks that are off only when asked to', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const off = routes.find((r) => !r.enabled)!;
      await userEvent.selectOptions(await screen.findByLabelText('Model for all tasks'), large.id);
      const row = () => screen.getByLabelText(`Primary model for ${off.task}`).closest('tr')!;
      expect(screen.getByRole('checkbox', { name: 'Also turn on tasks that are currently off' })).not.toBeChecked();
      await userEvent.click(screen.getByRole('button', { name: 'Apply to all tasks' }));
      expect(within(row()).getByRole('switch')).not.toBeChecked();
      await userEvent.click(screen.getByRole('checkbox', { name: 'Also turn on tasks that are currently off' }));
      await userEvent.click(screen.getByRole('button', { name: 'Apply to all tasks' }));
      expect(within(row()).getByRole('switch')).toBeChecked();
    });

    it('applies the model to verification too when the policy does not require a different one', async () => {
      const { calls } = mockServer(server([saved(), { path: '/ai/policy', body: { ...policy, verify_with_different_model: false } }]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      await userEvent.selectOptions(await screen.findByLabelText('Model for all tasks'), large.id);
      await userEvent.click(screen.getByRole('button', { name: 'Apply to all tasks' }));
      expect(screen.queryByText(/Verification keeps its own model/)).not.toBeInTheDocument();
      expect(screen.queryByText(/requires a different one/)).not.toBeInTheDocument();
      await userEvent.click(screen.getByRole('button', { name: 'Save routing' }));
      await vi.waitFor(() => expect(putCalls(calls).length).toBeGreaterThan(0));
    });

    it('warns on a verification draft that shares its model with another task', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const row = (await screen.findByLabelText('Primary model for verification')).closest('tr')!;
      expect(within(row).queryByRole('alert')).not.toBeInTheDocument();
      await userEvent.selectOptions(within(row).getByLabelText('Primary model for verification'), small.id);
      expect(within(row).getByRole('alert')).toHaveTextContent(/requires a different one/);
      await userEvent.selectOptions(within(row).getByLabelText('Primary model for verification'), large.id);
      expect(within(row).queryByRole('alert')).not.toBeInTheDocument();
    });

    it('marks the status badge as the saved state while the row has unsaved edits', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const row = (await screen.findByLabelText('Temperature for correlation')).closest('tr')!;
      expect(within(row).getByText('Not configured')).toBeInTheDocument();
      await userEvent.click(within(row).getByRole('switch'));
      expect(within(row).getByText('Saved: not configured')).toBeInTheDocument();
      expect(within(row).queryByText('Not configured')).not.toBeInTheDocument();
    });

    it('shows the temperature without float noise and does not mark the row dirty', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const temp = await screen.findByLabelText('Temperature for report');
      expect(temp).toHaveValue('0.10');
      expect(temp).toHaveAttribute('inputmode', 'decimal');
      await userEvent.clear(temp);
      await userEvent.type(temp, '0.1');
      expect(screen.getByRole('button', { name: 'Save routing' })).toBeDisabled();
    });

    it('shows every temperature with two decimals and a dot, also after editing and blur', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const temp = await screen.findByLabelText('Temperature for report');
      await userEvent.clear(temp);
      await userEvent.type(temp, '0,7');
      expect(screen.getByText(/Unsaved changes \(1 task\)/)).toBeInTheDocument();
      await userEvent.tab();
      expect(temp).toHaveValue('0.70');
      for (const r of routes) expect(screen.getByLabelText(`Temperature for ${r.task}`).getAttribute('value')).toMatch(/^\d\.\d\d$/);
    });

    it('flags an out-of-range temperature in English and does not apply it', async () => {
      mockServer(server([saved()]), { role: 'operator' });
      renderPage(<AiCenterPage />);
      const temp = await screen.findByLabelText('Temperature for report');
      await userEvent.clear(temp);
      await userEvent.type(temp, '3');
      expect(screen.getByRole('alert')).toHaveTextContent('Enter a value between 0 and 2');
      expect(temp).toHaveAttribute('aria-invalid', 'true');
      expect(screen.getByRole('button', { name: 'Save routing' })).toBeDisabled();
      await userEvent.tab();
      expect(temp).toHaveValue('0.10');
    });
  });
});
