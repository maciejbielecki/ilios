import { describe, expect, it } from 'vitest';
import { remProposedManual } from '../../test/fixtures/incidents';
import type { RemediationAction } from '../../api/types';
import { actionPhrase, actionSentence, approvalsSummary } from './approvalModel';

const NOW = Date.parse('2026-12-20T12:00:00Z');
const act = (o: Partial<RemediationAction>): RemediationAction => ({ ...remProposedManual, ...o });

describe('actionSentence', () => {
  it.each([
    [{ action_type: 'kill_process', label: 'Terminate process', params: { pid: 4242, process_name: 'powershell.exe' }, agent_name: 'DESKTOP-1', proposed_by_type: 'rule', incident_ref: 'INC-000012' }, 'Terminate process powershell.exe (pid 4242) on DESKTOP-1, proposed by a rule for INC-000012'],
    [{ action_type: 'block_ip', params: { ip: '198.51.100.77', direction: 'inbound' }, agent_name: 'win-e2e', proposed_by_type: 'user', proposed_by_name: 'Ola', incident_ref: 'INC-000001' }, 'Block 198.51.100.77 (inbound) on win-e2e, proposed by Ola for INC-000001'],
    [{ action_type: 'isolate_host', params: {}, agent_name: null, proposed_by_type: 'ai', incident_ref: null }, 'Isolate the host from the network, proposed by the AI'],
    [{ action_type: 'something_new', label: 'Do the thing', params: { a: 1 }, agent_name: null, proposed_by_type: 'user', proposed_by_name: null, incident_ref: null }, 'Do the thing, proposed by a user'],
  ] as [Partial<RemediationAction>, string][])('%#', (o, text) => {
    expect(actionSentence(act(o))).toBe(text);
  });
  it('falls back to a readable phrase without parameters', () => {
    expect(actionPhrase({ action_type: 'kill_process', label: null, params: {} })).toBe('Terminate process');
    expect(actionPhrase({ action_type: 'agent_isolate_host', label: null, params: { hours: 1 } })).toBe('Isolate the computer from the network for 1 hour');
    expect(actionPhrase({ action_type: 'agent_release_host', label: null, params: {} })).toBe('End the isolation of the computer');
    expect(actionPhrase({ action_type: 'agent_stop_process', label: null, params: { pid: 7, exe: '/usr/bin/x' } })).toBe('Stop process /usr/bin/x (pid 7)');
    expect(actionPhrase({ action_type: 'weird_thing', label: null, params: {} })).toBe('Weird thing');
  });
});

describe('approvalsSummary', () => {
  const w = (created_at: string, by = 'someone') => ({ created_at, proposed_by_type: 'user', proposed_by: by });
  const base = { userId: 'me', canApprove: true, distinctApprover: true, now: NOW };
  it.each([
    ['three for me', { waiting: [w('2026-12-20T10:00:00Z'), w('2026-12-20T11:30:00Z'), w('2026-12-20T11:59:00Z')], tasks: [] }, 'warn', '3 actions wait for your decision; the oldest for 2 hours.'],
    ['one for me', { waiting: [w('2026-12-20T11:30:00Z')], tasks: [] }, 'warn', '1 action waits for your decision; the oldest for 30 minutes.'],
    ['only my own proposal (four-eyes)', { waiting: [w('2026-12-20T11:30:00Z', 'me')], tasks: [] }, 'neutral', '1 action you proposed waits for another administrator.'],
    ['mine and others', { waiting: [w('2026-12-20T11:30:00Z', 'me'), w('2026-12-20T11:00:00Z')], tasks: [] }, 'warn', '1 action waits for your decision; the oldest for 1 hour. 1 action you proposed waits for another administrator.'],
    ['my own proposal with the rule switched off', { waiting: [w('2026-12-20T11:30:00Z', 'me')], tasks: [], distinctApprover: false }, 'warn', '1 action waits for your decision; the oldest for 30 minutes.'],
    ['a role that cannot approve', { waiting: [w('2026-12-20T11:30:00Z')], tasks: [], canApprove: false }, 'neutral', '1 action waits for an approver; your role cannot approve them.'],
    ['one manual task', { waiting: [], tasks: [{}] }, 'warn', '1 approved manual task needs its outcome recorded once it is done.'],
    ['two manual tasks', { waiting: [], tasks: [{}, {}] }, 'warn', '2 approved manual tasks need their outcome recorded once they are done.'],
    ['nothing', { waiting: [], tasks: [] }, 'ok', 'Nothing needs your attention right now.'],
    ['my own proposal and a manual task', { waiting: [w('2026-12-20T11:30:00Z', 'me')], tasks: [{}] }, 'warn', '1 action you proposed waits for another administrator. 1 approved manual task needs its outcome recorded once it is done.'],
  ] as const)('%s', (_n, o, tone, text) => {
    expect(approvalsSummary({ ...base, ...o } as never)).toEqual({ tone, text, decide: /for your decision/.test(text) });
  });
});

describe('plainPolicy', () => {
  it.each([
    ['allowed; approval by a user with remediation:approve is required', 'allowed; approval by an administrator is required'],
    ['needs remediation:approve', 'needs the approval permission'],
    ['nothing special', 'nothing special'],
  ])('%s', async (a, b) => {
    const { plainPolicy } = await import('./ApprovalsPage');
    expect(plainPolicy(a)).toBe(b);
  });
});
