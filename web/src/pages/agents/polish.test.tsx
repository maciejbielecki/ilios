import { expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import type { Agent } from '../../api/types';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import { inPolish } from '../../test/polish';

await inPolish();
const { mockServer, renderPage } = await import('../../test/harness');
const { default: AgentDetailPage } = await import('./AgentDetailPage');

it('keeps the hint of a module problem: the cause is looked up in the text of the agent, not in its translation', async () => {
  const agent = structuredClone(agentJson) as unknown as Agent;
  const failed = agent.modules!.find((m) => m.enabled && m.health?.state === 'degraded')!;
  failed.health = { ...failed.health!, detail: 'systemctl timed out' };
  mockServer([{ path: `/agents/${agent.id}`, body: agent }]);
  renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}?tab=modules`, routePath: '/agents/:id' });
  const table = await screen.findByRole('table');
  expect(within(table).getByText('Przekroczono czas oczekiwania')).toBeInTheDocument();
  expect(within(table).getByText(/Cel może być niepołączony|zapora|Spróbuj ponownie/)).toBeInTheDocument();
  expect(within(table).queryByText(/systemctl timed out/)).not.toBeInTheDocument();
});
