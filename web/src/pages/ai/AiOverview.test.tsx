import { beforeEach, describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockServer, renderPage, type MockRoute } from '../../test/harness';
import analysesJson from '../../test/fixtures/ai/analyses.json';
import modelsJson from '../../test/fixtures/ai/models.json';
import policyJson from '../../test/fixtures/ai/policy.json';
import providersJson from '../../test/fixtures/ai/providers.json';
import routesJson from '../../test/fixtures/ai/routes.json';
import statusJson from '../../test/fixtures/ai/status.json';
import AiCenterPage from './AiCenterPage';
import ProvidersPage from './ProvidersPage';

function server(over: Record<string, unknown> = {}): MockRoute[] {
  const b = (k: string, d: unknown) => (k in over ? over[k] : d);
  return [
    { path: '/ai/policy', body: b('policy', policyJson) },
    { path: '/ai/status', body: b('status', statusJson) },
    { path: '/ai/routes', body: b('routes', routesJson) },
    { path: '/ai/models', body: b('models', modelsJson) },
    { path: '/ai/providers', body: b('providers', providersJson) },
    { path: '/ai/analyses', body: analysesJson },
  ];
}
beforeEach(() => localStorage.clear());

describe('AI page: what is sent where', () => {
  it('opens with a sentence, the picture and the guide', async () => {
    mockServer(server({ policy: { ...policyJson, enabled: true } }), { role: 'viewer' });
    renderPage(<AiCenterPage />);
    expect(await screen.findByText(/AI analysis is on\. Incident analysis uses/)).toBeInTheDocument();
    expect(screen.getByRole('group', { name: /AI tasks and the models/ })).toBeInTheDocument();
    const guide = screen.getByRole('region', { name: 'How AI analysis works' });
    expect(guide).toHaveTextContent('it never changes an incident’s status');
    expect(guide).toHaveTextContent('What is sent');
    // the setup is not shown when everything is in place
    expect(screen.queryByText('Set up AI analysis')).not.toBeInTheDocument();
  });

  it('says AI is off and keeps the guide behind its button once dismissed', async () => {
    mockServer(server({ policy: { ...policyJson, enabled: false } }), { role: 'viewer' });
    renderPage(<AiCenterPage />);
    expect(await screen.findByText(/AI is off: incidents are not explained automatically/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Got it' }));
    expect(screen.queryByRole('region', { name: 'How AI analysis works' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'How this works' }));
    expect(screen.getByRole('region', { name: 'How AI analysis works' })).toBeInTheDocument();
  });

  it('with no routes every task is listed as having no model', async () => {
    mockServer(server({ routes: [], policy: { ...policyJson, enabled: true } }), { role: 'viewer' });
    renderPage(<AiCenterPage />);
    const pic = await screen.findByRole('group', { name: /AI tasks and the models/ });
    expect(within(pic).getAllByText(/no model chosen/).length).toBe(9);
    expect(screen.getByText(/no model is chosen for incident analysis/)).toBeInTheDocument();
  });

  it('setup is a lifecycle with the current step\'s action', async () => {
    mockServer(server({ policy: { ...policyJson, enabled: false }, routes: [], models: [], providers: [], status: { ...statusJson, providers: { total: 0, enabled: 0, local: 0 } } }), { role: 'operator' });
    renderPage(<AiCenterPage />);
    const setup = (await screen.findByText('Set up AI analysis')).closest('section')!;
    expect(within(setup).getByRole('list', { name: 'Steps to set up AI analysis' })).toBeInTheDocument();
    expect(within(setup).getByRole('link', { name: 'Add a provider' })).toBeInTheDocument();
  });
});

describe('AI page: layout and trouble', () => {
  it('the data-policy table is inside a scrolling wrapper (no page-level sideways scroll at 375 px)', async () => {
    mockServer(server({ policy: { ...policyJson, enabled: true } }), { role: 'viewer' });
    const { container } = renderPage(<AiCenterPage />);
    await screen.findByText(/AI analysis is on/);
    await userEvent.click(await screen.findByRole('button', { name: 'Show all policy settings' }));
    await screen.findByText('Command lines');
    for (const t of container.querySelectorAll('table')) expect(t.closest('.table-wrap')).not.toBeNull();
  });

  it('failed analyses and a failing provider are in the sentence and lead to the fix', async () => {
    const st = { ...statusJson, analyses_24h: { ...statusJson.analyses_24h, error: 2 } };
    mockServer(server({ policy: { ...policyJson, enabled: true }, status: st }), { role: 'operator' });
    renderPage(<AiCenterPage />);
    const s = (await screen.findByText(/2 analyses failed in the last 24 hours/)).closest('.summary') as HTMLElement;
    expect(s).toHaveTextContent('provider fi-c-external is not responding');
    expect(s).toHaveTextContent('Problem');
    expect(within(s).getByRole('link', { name: 'Fix the provider' })).toHaveAttribute('href', '/ai/providers');
  });

  it('the providers page opens with a sentence, then the guide', async () => {
    mockServer([...server(), { path: '/ai/provider-kinds', body: [] }], { role: 'viewer' });
    renderPage(<ProvidersPage />);
    const lead = await screen.findByText(/2 providers: 1 on your own network, 1 external/);
    const guide = screen.getByRole('region', { name: 'How providers and models work' });
    expect(lead.compareDocumentPosition(guide) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});
