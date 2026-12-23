import { describe, expect, it } from 'vitest';
import type { AuditEntry } from '../../api/types';
import { auditHeadline, auditSentence, auditStats } from './auditText';

function entry(o: Partial<AuditEntry>): AuditEntry {
  return { id: 1, ts: '2026-12-17T10:00:00Z', actor_type: 'user', actor_id: 'u1', actor_name: 'admin', action: 'settings.update', target_type: null, target_id: null, outcome: 'success', ip: null, details: {}, ...o };
}

describe('auditSentence', () => {
  it.each([
    [{ action: 'notification.channel.update', details: { name: 'ops-mail' } }, "admin changed the notification channel 'ops-mail'"],
    [{ action: 'rule.disable', target_id: 'r-1' }, "admin disabled the rule 'r-1'"],
    [{ action: 'user.reset_password', details: { username: 'bob' } }, "admin reset the password of the user 'bob'"],
    [{ action: 'auth.login', outcome: 'success' as const }, 'admin signed in'],
    [{ action: 'auth.login_password', outcome: 'failure' as const, actor_name: 'eve' }, 'eve could not sign in'],
    [{ action: 'auth.token_create' }, 'admin created an API token'],
    [{ action: 'system.delete', outcome: 'denied' as const, details: { name: 'Payroll' } }, "admin deleted the system 'Payroll' (denied: not allowed)"],
    [{ action: 'ai.provider.create', actor_type: 'system' as const, actor_name: '', actor_id: null, details: { name: 'local' } }, "ILIOS created the AI provider 'local'"],
    [{ action: 'weird.thing.frobnicate' }, 'admin did “frobnicate” on a weird thing'],
    [{ action: 'incident.status_change', target_type: 'incident', target_id: '01a28571-68b1-7c3e-9a1d-0f6c1b2a3d4e', details: { from: 'open', to: 'investigating' } }, 'admin changed the status of an incident from open to investigating'],
    [{ action: 'enrollment_token.revoke', target_type: 'enrollment_token', target_id: '01a29435-0000-7000-8000-000000000001' }, 'admin revoked an enrollment token'],
    [{ action: 'settings.update', target_type: 'setting', target_id: 'retention.events_days', details: { old: 30, new: 60 } }, "admin changed the setting 'retention.events_days' to 60"],
    [{ action: 'http.post /rules/test' }, 'admin called POST /rules/test'],
    [{ action: 'http.post /rules/test', outcome: 'denied' as const }, 'admin called POST /rules/test (denied: not allowed)'],
    [{ action: 'http.post /auth/ws-ticket', actor_name: 'anonymous', actor_id: null, outcome: 'denied' as const }, 'An unauthenticated request to POST /auth/ws-ticket was refused'],
    [{ action: 'vulnerability.import' }, 'admin imported vulnerability data'],
    [{ action: 'remediation.approve', details: { title: 'Disable account' } }, "admin approved the remediation 'Disable account'"],
    [{ action: 'auth.sso_login', outcome: 'failure' as const, actor_id: null, actor_name: '' }, 'A sign-in through the login provider was refused'],
    [{ action: 'sso.provider_update', target_id: '1' }, 'admin saved the login provider'],
    [{ action: 'device.create', details: { name: 'Router' } }, "admin added the device 'Router'"],
    [{ action: 'threat_list.sync', actor_type: 'system' as const, actor_name: '', actor_id: null, details: { name: 'URLhaus' } }, "ILIOS updated the entries of the threat list 'URLhaus'"],
    [{ action: 'signer.revoke' }, 'admin revoked an update signer'],
    [{ action: 'response.order', details: { action: 'isolate_host' } }, 'admin approved an order for a computer: isolate the computer'],
    [{ action: 'response.result', actor_type: 'agent' as const, actor_name: 'db-01', details: { action: 'stop_process', state: 'executed' } }, 'db-01 carried out an order: stop a process'],
    [{ action: 'response.result', actor_type: 'agent' as const, actor_name: 'db-01', outcome: 'failure' as const, details: { action: 'stop_process', state: 'refused' } }, 'db-01 refused an order: stop a process'],
    [{ action: 'response.result', actor_type: 'system' as const, actor_name: 'host-actions', outcome: 'failure' as const, details: { action: 'isolate_host', state: 'expired' } }, 'An order expired because the computer did not answer: isolate the computer'],
    [{ action: 'response.released', actor_type: 'agent' as const, actor_name: 'db-01', details: { reason: 'the time is over' } }, 'db-01 reported that its isolation has ended'],
  ])('%j', (o, text) => {
    expect(auditSentence(entry(o))).toBe(text);
  });
});

it.each([
  'auth.passkey_add', 'auth.passkey_remove', 'auth.passkey_rename', 'auth.sso_link', 'auth.sso_unlink', 'sso.provider_update', 'sso.provider_delete',
  'sso.provider_test', 'device.create', 'device.update', 'device.delete', 'threat_list.create', 'threat_list.update', 'threat_list.delete',
  'threat_list.run', 'threat_list.preview', 'rule.import', 'vulnerability.sync_run', 'vulnerability.sync_settings',
])('has a sentence of its own for %s', (action) => {
  expect(auditSentence(entry({ action }))).toMatch(/^admin (?!did “)/);
});

describe('audit summary', () => {
  const es = [
    entry({ id: 1, action: 'rule.update' }),
    entry({ id: 2, action: 'rule.create', actor_name: 'ana' }),
    entry({ id: 3, action: 'system.create', actor_type: 'agent', actor_name: 'agent-1' }),
    entry({ id: 4, action: 'auth.login', outcome: 'failure' }),
    entry({ id: 5, action: 'auth.login_password', outcome: 'denied' }),
    entry({ id: 6, action: 'auth.login', outcome: 'success' }),
    entry({ id: 7, action: 'rule.delete', outcome: 'denied' }),
    entry({ id: 8, action: 'auth.sso_login', outcome: 'failure', actor_id: null, actor_name: '' }),
    entry({ id: 9, action: 'auth.confirm', actor_name: 'eva' }),
  ];
  it('counts successful changes, the people behind them and failed sign-ins', () => {
    expect(auditStats(es)).toEqual({ changes: 3, people: 2, failedSignIns: 3 });
  });
  it('reads like the example', () => {
    const h = auditHeadline({ changes: 38, people: 2, failedSignIns: 3 });
    expect(h.lead + h.rest).toBe('38 changes in the last 7 days by 2 people; 3 failed sign-ins.');
    const q = auditHeadline({ changes: 1, people: 1, failedSignIns: 0 }, true);
    expect(q.lead + q.rest).toBe('At least 1 change in the last 7 days by 1 person; no failed sign-ins.');
    expect(auditHeadline({ changes: 0, people: 0, failedSignIns: 1 }).rest).toBe(' in the last 7 days; 1 failed sign-in.');
  });
});
