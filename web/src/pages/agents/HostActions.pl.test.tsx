import { afterEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Agent } from '../../api/types';
import agentJson from '../../test/fixtures/agents/agent-detail.json';
import { inPolish } from '../../test/polish';

await inPolish();
const { default: AgentDetailPage } = await import('./AgentDetailPage');
const { hostOrder, hostResponse, isolation, switchedOff } = await import('../../test/fixtures/hostActions');
const { mockServer, renderPage } = await import('../../test/harness');
const { tServer } = await import('../../i18n');
const { auditSentence } = await import('../audit/auditText');
const { actionLabel } = await import('../events/eventReadable');

const agent = agentJson as unknown as Agent;

afterEach(() => vi.unstubAllGlobals());

it('the section of a computer speaks Polish, with the reasons of the agent', async () => {
  mockServer([
    { path: `/agents/${agent.id}`, body: agent },
    { path: `/agents/${agent.id}/response`, body: hostResponse({ isolation: isolation(), orders: [hostOrder('failed', { detail: 'the isolation could not be set up and was undone: cannot start nft' })] }) },
  ]);
  renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
  const banner = (await screen.findByText(/Ten komputer jest odcięty od sieci/)).closest('.banner') as HTMLElement;
  expect(within(banner).getByRole('button', { name: 'Zakończ odcięcie od sieci' })).toBeInTheDocument();
  expect(screen.getByText('Odcięcie komputera od sieci na 4 godziny')).toBeInTheDocument();
  expect(screen.getByText('Nie udało się: odcięcia od sieci nie udało się ustawić i zostało cofnięte: nie można uruchomić programu nft.')).toBeInTheDocument();
});

it.each([
  ['no section yet', switchedOff(), /^Poszukaj wiersza/, 'Jeśli go nie ma, dopisz te wiersze na końcu pliku. Jeśli jest, zmień tylko wiersze pod nim', /jest już w pliku/],
  ['a section that is on', hostResponse({ reported: { enabled: true, actions: [], unavailable: {} } }, { code: 'host_action_not_allowed', reason: 'x' }), /jest już w pliku/, 'Zmień w niej wiersz actions na poniższy', /na końcu pliku/],
])('the steps for agent.toml in Polish: %s', async (_, body, step, text, not) => {
  mockServer([
    { path: `/agents/${agent.id}`, body: agent },
    { path: `/agents/${agent.id}/response`, body },
  ]);
  renderPage(<AgentDetailPage />, { url: `/agents/${agent.id}`, routePath: '/agents/:id' });
  await userEvent.click(await screen.findByRole('button', { name: /Czego brakuje/ }));
  expect(screen.getByText(step)).toHaveTextContent(text);
  expect(screen.queryByText(not)).not.toBeInTheDocument();
  expect(screen.getByText(/popraw go przed ponownym uruchomieniem/)).toBeInTheDocument();
});

it('sentences that carry another sentence are translated in both parts', () => {
  expect(tServer('the agent cannot do this now: nft is missing; install the package nftables')).toBe('agent nie może tego teraz zrobić: brakuje programu nft, zainstaluj pakiet nftables');
  expect(tServer('the agent cannot do this now: host actions need the privileged helper (privilege_mode = "separated")')).toBe('agent nie może tego teraz zrobić: działania agenta wymagają usługi pomocniczej (privilege_mode = "separated")');
  expect(tServer('process 4242 (C:\\x.exe) was ended')).toBe('proces 4242 (C:\\x.exe) został zakończony');
});

it('names the new events and audit entries', () => {
  for (const a of ['response_isolated', 'response_process_stopped', 'response_executed', 'response_refused', 'response_failed', 'response_released', 'update_delayed'])
    expect(actionLabel(a)).toMatch(/od sieci|polecen|aktualizacja/i);
  expect(auditSentence({ id: 1, ts: '', actor_type: 'user', actor_id: 'u', actor_name: 'anna', action: 'response.order', target_type: 'agent', target_id: 'x', outcome: 'success', ip: null, details: { action: 'isolate_host' } })).toBe('anna: zatwierdzenie polecenia dla komputera (odcięcie komputera od sieci)');
});
