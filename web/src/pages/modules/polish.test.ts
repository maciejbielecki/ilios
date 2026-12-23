import { expect, it, vi } from 'vitest';
import type { Agent } from '../../api/types';
import { inPolish } from '../../test/polish';

// the sentences of the modules alone: what they say must not depend on the rest of the dictionary
vi.mock('../../i18n/pl/sentences', async () => ({ sentences: (await import('../../i18n/pl/moduleTexts')).moduleTexts }));

await inPolish();
const { tid } = await import('../../i18n');
const { agentText, explainReason } = await import('./reasons');
const { cellState, HEALTH_TEXT } = await import('./coverage');
const { moduleName } = await import('./dataSources');
const { agentSentence } = await import('../agents/collects');
const { agentsOverview } = await import('../agents/agentGroups');

const NOW = Date.parse('2026-07-14T12:00:00Z');
const ago = (h: number) => new Date(NOW - h * 3600_000).toISOString();

it('explains a reason of an agent in Polish and keeps the command', () => {
  const r = explainReason(
    "policy not enabled (no 4103 events); enable 'Turn on Module Logging' with module name '*' or, as Administrator: New-Item 'HKLM:\\X' -Force",
    'Rejestrowanie modułów',
  );
  expect(r.sentence).toBe('Rejestrowanie modułów: zasada nie jest włączona (brak zdarzeń 4103).');
  expect(r.action).toBe('Włącz zasadę „Turn on Module Logging” z nazwą modułu „*”. Możesz też uruchomić to polecenie jako administrator.');
  expect(r.command).toBe("New-Item 'HKLM:\\X' -Force");
});

it('puts the names of a list and an error of Windows into the Polish sentence', () => {
  const r = explainReason('Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND): Nie można znaleźć kanału)');
  expect(r.sentence).toBe('Sysmon nie jest zainstalowany (nie ma takiego kanału dziennika).');
  expect(explainReason('channel is disabled; enable it from an elevated shell: wevtutil sl "X" /e:true')).toMatchObject({
    sentence: 'Kanał jest wyłączony.',
    action: 'Uruchom to polecenie w konsoli uruchomionej jako administrator.',
  });
});

it('shows a reason it does not know as the agent sent it', () => {
  expect(explainReason('something entirely new happened').sentence).toBe('Something entirely new happened.');
  expect(agentText('something entirely new happened')).toBe('something entirely new happened');
  expect(agentText('polling every 60 s; members of 3 groups not readable')).toBe('sprawdzanie co 60 s; grupy, których członków nie można odczytać: 3');
});

it('tells the states of the coverage map apart by their Polish texts', () => {
  expect(cellState({ tone: 'muted', text: HEALTH_TEXT.off })).toBe('off');
  expect(cellState({ tone: 'muted', text: HEALTH_TEXT.limited })).toBe('limited');
  expect(cellState({ tone: 'muted', text: HEALTH_TEXT.na })).toBe('na');
});

it('names built-in modules in Polish and leaves the name of a plugin', () => {
  expect(moduleName('windows.services', 'Windows services')).toBe('Usługi Windows');
  expect(moduleName('acme.scanner', 'Acme scanner')).toBe('Acme scanner');
});

it('describes agents in whole sentences', () => {
  const a = { id: 'a1', name: 'WIN-1', hostname: 'WIN-1', status: 'active', online: false, often_off: false, last_seen_at: ago(3) } as unknown as Agent;
  expect(agentSentence(a, [], {}, NOW).text).toBe(
    'Komputer WIN-1 milczy od 3 godzin. Sprawdź, czy komputer jest włączony i czy usługa agenta działa. Nie zgłosił jeszcze swoich modułów.',
  );
  expect(agentsOverview([a], NOW).sentence).toBe('Komputer WIN-1 milczy od 3 godzin.');
});

it('names the collection profile as the place a setting comes from', () => {
  expect(tid('scope.profile', 'profile')).toBe('profil zbierania danych');
});
