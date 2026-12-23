import { describe, expect, it } from 'vitest';
import type { Detection, IncidentEventRow } from '../../api/types';
import { incidentDetail, incidentDetections, incidentEvents } from '../../test/fixtures/incidents';
import { narrowest, quietBody, quietOptions, quietPreview, quietUntil, type QuietSelection } from './quietModel';

const EXE = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
const options = quietOptions(incidentDetail, incidentDetections.items, incidentEvents.items);
const all = narrowest(options);

describe('quietOptions', () => {
  it('takes program, computer and rule from the evidence', () => {
    expect(options.programs).toEqual([{ field: 'process.exe', value: EXE }]);
    expect(options.computers).toEqual([{ id: incidentDetail.agent_id, name: 'win-e2e' }]);
    expect(options.rules).toEqual([{ id: 'windows-powershell-encoded', name: 'PowerShell with encoded command', listed: true }]);
  });

  it('puts the most frequent program first and joins spellings that differ only in case', () => {
    const ev = (exe: string) => ({ ...incidentEvents.items[0]!, data: { ...incidentEvents.items[0]!.data, process: { exe } } }) as IncidentEventRow;
    const o = quietOptions(incidentDetail, [], [ev('/bin/a'), ev('/bin/B'), ev('/bin/b')]);
    expect(o.programs.map((p) => p.value)).toEqual(['/bin/B', '/bin/a']);
  });

  it('falls back to the incident itself when there are no detections, and to nothing at all', () => {
    expect(quietOptions(incidentDetail, [], []).rules[0]?.id).toBe('windows-powershell-encoded');
    const manual = { ...incidentDetail, agent_id: null, rule_id: null, rule: null, source: 'manual' };
    const o = quietOptions(manual as never, [], []);
    expect(narrowest(o)).toEqual({ program: null, computer: null, rule: null });
    expect(quietPreview(narrowest(o))).toBeNull();
  });
});

describe('quietPreview', () => {
  const pick = (k: string): QuietSelection => ({ rule: k.includes('r') ? all.rule : null, program: k.includes('p') ? all.program : null, computer: k.includes('c') ? all.computer : null });
  it.each([
    ['rpc', /finds the program .+powershell\.exe on the computer win-e2e/, false],
    ['rp', /on any computer/, false],
    ['rc', /finds anything on the computer win-e2e/, false],
    ['pc', /whatever rule finds it/, true],
    ['r', /anything the rule .+ finds, on any computer/, true],
    ['p', /on any computer, whatever rule/, true],
    ['c', /anything that happens on the computer win-e2e/, true],
  ])('%s names what is hidden and warns when it is broad', (k, text, warns) => {
    const p = quietPreview(pick(k))!;
    expect(p.text).toMatch(text);
    expect(p.warning !== null).toBe(warns);
  });
});

describe('quietBody', () => {
  const now = Date.parse('2026-12-20T00:00:00Z');
  it('sends every chosen part', () => {
    expect(quietBody(incidentDetail, all, '7', ' our admin tool ', now)).toEqual({
      name: 'PowerShell with encoded command · powershell.exe · win-e2e',
      reason: 'Created from INC-000001. our admin tool',
      rule_id: 'windows-powershell-encoded',
      agent_id: incidentDetail.agent_id,
      conditions: { 'process.exe': EXE },
      expires_at: '2026-12-27T00:00:00.000Z',
    });
  });
  it('matches a detection that is not in the rule list by its own field: the server refuses an unknown rule_id', () => {
    const d = { ...incidentDetections.items[0]!, source: 'behavior', rule_id: 'behavior.new_process', rule_name: 'New process' } as Detection;
    const o = quietOptions(incidentDetail, [d], []);
    const b = quietBody(incidentDetail, { program: null, computer: null, rule: o.rules[0]! }, '', '', now);
    expect(b).toMatchObject({ rule_id: null, agent_id: null, conditions: { 'detection.rule_id': 'behavior.new_process' }, expires_at: null });
  });
  it('forever has no expiry', () => expect(quietUntil('')).toBeNull());
});
