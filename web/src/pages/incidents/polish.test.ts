import { expect, it } from 'vitest';
import type { RemediationAction, TimelineEntry } from '../../api/types';
import { inPolish } from '../../test/polish';

const NOW = Date.parse('2026-07-14T12:00:00Z');
const ago = (h: number) => new Date(NOW - h * 3600_000).toISOString();

await inPolish();
const { incidentSentence, listSummary } = await import('./listModel');
const { humanSummary } = await import('./IncidentTimelineGroups');
const { sentenceDate } = await import('./dates');
const { actionSentence } = await import('../approvals/approvalModel');
const { storyIntro, STORY_COLUMNS } = await import('./storyModel');

const entry = (kind: string, summary: string, data: Record<string, unknown> = {}) =>
  ({ id: 1, ts: ago(1), kind, actor_type: 'system', actor_id: null, actor_name: '', summary, data }) as unknown as TimelineEntry;

it('puts the figures of the list in front, so that nothing has to be declined', () => {
  const row = { status: 'open' as const, assignee_id: null, created_at: ago(72) };
  const s = listSummary({ rows: [{ ...row, severity: 'high' }, { ...row, severity: 'medium' }], total: 2, live: true, now: NOW } as Parameters<typeof listSummary>[0]);
  expect(s.text).toBe('Otwarte incydenty: 2 (ważność wysoka: 1 bez osoby prowadzącej, średnia: 1). Najdłuższy czas oczekiwania: 3 dni.');
});

it('describes an incident in whole sentences', () => {
  const inc = {
    severity: 'high', status: 'investigating', host: 'WIN-1', source: 'rule', rule: { name: 'Encoded PowerShell' }, rule_id: 'r1',
    created_at: ago(3), detection_count: 2, event_count: 5, assignee_id: 'u1', assignee_name: 'admin', resolution: '',
  } as unknown as Parameters<typeof incidentSentence>[0];
  expect(incidentSentence(inc, NOW)).toBe(
    'Wysoka ważność, komputer WIN-1. Incydent zgłosiła reguła „Encoded PowerShell” 3 godz. temu. Wykrycia: 2, zdarzenia: 5. Analizę prowadzi admin.',
  );
});

it('says what the server wrote into the timeline in Polish and leaves the rest alone', () => {
  expect(humanSummary(entry('status_change', 'Status changed from open to investigating'))).toBe('Zmiana stanu: Otwarty → W trakcie analizy');
  expect(humanSummary(entry('ai_analysis', 'AI investigation: true positive (confidence 0.75) by llama3'))).toBe('AI, analiza incydentu: prawdziwe zagrożenie (pewność 75%), model llama3');
  expect(humanSummary(entry('comment', 'Unassigned'))).toBe('Unassigned');
  expect(humanSummary(entry('detection', 'Something the console has never seen'))).toBe('Something the console has never seen');
});

it('names the month in dates and joins lists', () => {
  expect(sentenceDate('2026-06-20T12:00:00Z', NOW)).toBe('20 czerwca');
  expect(storyIntro([...STORY_COLUMNS])).toContain('gdzie to się stało, co działało, czego to dotyczyło i która reguła to zauważyła.');
});

it('names an action, the computer and who proposed it', () => {
  const a = { action_type: 'kill_process', label: 'Terminate process', params: { process_name: 'powershell.exe', pid: 4242 }, agent_name: 'DESKTOP-1', incident_ref: 'INC-000012', proposed_by_type: 'rule', proposed_by_name: null } as unknown as RemediationAction;
  expect(actionSentence(a)).toBe('Zakończenie procesu powershell.exe (PID 4242), komputer DESKTOP-1. Proponuje: reguła, incydent INC-000012');
});
