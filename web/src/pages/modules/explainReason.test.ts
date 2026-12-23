import { describe, expect, it } from 'vitest';
import { explainReason } from './reasons';

describe('explainReason: an OS error inside the sentence’s own brackets', () => {
  it.each([
    ['Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND): Nie znaleziono kanału)', 'Sysmon is not installed (log channel not found)'],
    ['Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND): The specified channel could not be found (see log))', 'Sysmon is not installed (log channel not found)'],
    ['Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND))', 'Sysmon is not installed (log channel not found)'],
  ])('%s', (detail, short) => {
    const r = explainReason(detail);
    expect(r.short).toBe(short);
    expect(r.short).not.toMatch(/\(:|\(\s*$|Win32/);
    expect(r.sentence).not.toMatch(/\(:/);
  });
  it('keeps the old shape without brackets', () => {
    expect(explainReason('Security log: Win32 error 5 (ERROR_ACCESS_DENIED): Access is denied.').short).toBe('Security log: access denied');
  });
  it('leaves a detail without a Win32 part alone', () => {
    const r = explainReason('Sysmon is not installed (service missing)');
    expect(r.osError).toBe(false);
    expect(r.short).toContain('Sysmon is not installed (service missing)');
  });
});

import { groupFindings, normalizeReason } from './ModuleConfigEditor';
describe('normalizeReason and merged findings', () => {
  it.each([
    ['Sysmon is not installed (channel not found)', 'sysmon is not installed'],
    ['Sysmon 1/3/5/…: Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND): x).', 'sysmon is not installed'],
    ['Channel is disabled', 'channel is disabled'],
    ['Microsoft-Windows-TaskScheduler/Operational: Channel is disabled.', 'channel is disabled'],
  ])('%s', (a, b) => expect(normalizeReason(explainReasonShort(a))).toBe(b));

  it('four findings of two causes are two lines, capabilities summed', () => {
    const cap = (id: string, detail: string) => ({ id, status: 'unavailable', detail, mechanism: '', requires_privilege: false });
    const agent = { id: 'a1', name: 'h1', hostname: 'h1', modules: [{ manifest: { id: 'windows.eventlog' }, enabled: true, capabilities: [
      cap('eventlog.channel:Sysmon', 'Sysmon is not installed (channel not found)'),
      cap('eventlog.sysmon', 'Sysmon 1/3/5/…: Sysmon is not installed (Win32 error 15007 (ERROR_EVT_CHANNEL_NOT_FOUND): x)'),
      cap('eventlog.channel:A', 'Channel is disabled'),
      cap('eventlog.channel:B', 'Microsoft-Windows-DNS-Client/Operational: Channel is disabled'),
    ] }] } as never;
    const g = groupFindings('windows.eventlog', [agent]);
    expect(g).toHaveLength(2);
    expect(g.map((x) => x.capabilities.length).sort()).toEqual([2, 2]);
  });
});
function explainReasonShort(s: string): string {
  return explainReason(s).short;
}
