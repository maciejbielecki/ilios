import { describe, expect, it } from 'vitest';
import type { TimelineEntry } from '../../api/types';
import type { RemediationAction } from '../../api/types';
import { verificationSummary, actorLabel, actorTitle, aiHeadline, entryTitle, groupTimeline, humanSummary, kindLabel, sortTimeline, splitAiError } from './IncidentTimelineGroups';

let n = 0;
function entry(kind: string, summary: string, ts: string, data: Record<string, unknown> = {}): TimelineEntry {
  n += 1;
  return { id: n, kind, summary, ts, actor_type: 'system', actor_name: '', data } as unknown as TimelineEntry;
}

describe('groupTimeline', () => {
  it('collapses consecutive entries with the same kind and text, keeping the time range', () => {
    const g = groupTimeline([
      entry('detection', 'Detection', '2026-12-17T10:00:00Z'),
      entry('detection', 'Detection', '2026-12-17T10:05:00Z'),
      entry('detection', 'Detection', '2026-12-17T10:09:00Z'),
    ]);
    expect(g).toHaveLength(1);
    expect(g[0]!.entries).toHaveLength(3);
    expect(g[0]!.first).toBe('2026-12-17T10:00:00Z');
    expect(g[0]!.last).toBe('2026-12-17T10:09:00Z');
  });

  it('does not group across different text, different kind or an interruption', () => {
    const g = groupTimeline([
      entry('detection', 'Detection', '2026-12-17T10:00:00Z'),
      entry('detection', 'Other detection', '2026-12-17T10:01:00Z'),
      entry('note', 'Detection', '2026-12-17T10:02:00Z'),
      entry('detection', 'Detection', '2026-12-17T10:03:00Z'),
    ]);
    expect(g.map((x) => x.entries.length)).toEqual([1, 1, 1, 1]);
  });

  it('never groups comments, decisions, status changes (even when identical)', () => {
    const g = groupTimeline([
      entry('comment', 'ok', '2026-12-17T10:00:00Z', { text: 'ok' }),
      entry('comment', 'ok', '2026-12-17T10:01:00Z', { text: 'ok' }),
      entry('decision', 'Decision: benign', '2026-12-17T10:02:00Z'),
      entry('decision', 'Decision: benign', '2026-12-17T10:03:00Z'),
      entry('status_change', 'Status changed from open to resolved', '2026-12-17T10:04:00Z'),
      entry('status_change', 'Status changed from open to resolved', '2026-12-17T10:05:00Z'),
    ]);
    expect(g).toHaveLength(6);
  });

  it('returns nothing for no entries and sorts oldest first', () => {
    expect(groupTimeline([])).toEqual([]);
    const a = entry('x', 'a', '2026-12-17T10:05:00Z');
    const b = entry('x', 'b', '2026-12-17T10:00:00Z');
    expect(sortTimeline([a, b]).map((e) => e.summary)).toEqual(['b', 'a']);
  });
});

describe('humanSummary', () => {
  it('uses the labels of the Resolve dialog and the status badges', () => {
    expect(humanSummary(entry('decision', 'Decision: benign', '2026-12-17T10:00:00Z', { decision: 'benign' }))).toBe('Decision: Benign (expected activity)');
    expect(humanSummary(entry('decision', 'Decision: true_positive', '2026-12-17T10:00:00Z', { decision: 'true_positive' }))).toBe('Decision: True positive');
    expect(humanSummary(entry('status_change', 'Status changed from open to closed', '2026-12-17T10:00:00Z', { from: 'open', to: 'closed' }))).toBe(
      'Status changed: Open → Closed',
    );
    expect(humanSummary(entry('status_change', 'Status changed from open to false_positive', '2026-12-17T10:00:00Z'))).toBe(
      'Status changed: Open → False positive',
    );
    expect(humanSummary(entry('field_change', 'resolution changed', '2026-12-17T10:00:00Z', { field: 'resolution' }))).toBe('Resolution text updated');
    expect(humanSummary(entry('severity_change', 'Severity changed from low to high', '2026-12-17T10:00:00Z', { from: 'low', to: 'high' }))).toBe(
      'Severity changed: Low → High',
    );
  });
});

describe('splitAiError', () => {
  it('separates the raw error of a failed AI run', () => {
    const e = entry('ai_analysis', 'AI investigation error: provider returned `HTTP 500`', '2026-12-17T10:00:00Z');
    expect(splitAiError(e)).toEqual({ head: 'AI investigation error', error: 'provider returned `HTTP 500`' });
    expect(splitAiError(entry('comment', 'AI investigation error: x', '2026-12-17T10:00:00Z'))).toBeNull();
  });
});


describe('remediation and notification entries', () => {
  const T = '2026-12-17T10:00:00Z';
  const ID = '11111111-1111-1111-1111-111111111111';
  const withdrawn = { id: ID, action_type: 'rotate_credentials', label: 'Rotate credentials', status: 'rejected', proposed_by_type: 'user', proposed_by: 'u1', decided_by: 'u1' } as unknown as RemediationAction;
  const rejectedByOther = { ...withdrawn, decided_by: 'u2' } as RemediationAction;
  const ctx = (r: RemediationAction) => ({ remediations: new Map([[r.id, r]]) });
  const rejected = () =>
    entry('remediation_rejected', 'Remediation rejected: rotate_credentials', T, { remediation_id: ID, action_type: 'rotate_credentials', note: 'changed my mind' });

  it('calls a proposal its author took back "withdrawn", like the Approvals page', () => {
    const e = rejected();
    expect(kindLabel(e, ctx(withdrawn))).toBe('Remediation withdrawn');
    expect(humanSummary(e, ctx(withdrawn))).toBe('Remediation withdrawn: Rotate credentials');
    expect(kindLabel(e, ctx(rejectedByOther))).toBe('Remediation rejected');
    expect(humanSummary(e, ctx(rejectedByOther))).toBe('Remediation rejected: Rotate credentials');
    // without the remediation (still loading) the action name is humanised
    expect(humanSummary(e)).toBe('Remediation rejected: Rotate credentials');
  });

  it('humanises proposed, approved and result entries', () => {
    expect(humanSummary(entry('remediation_proposed', 'Remediation rotate_credentials validated: awaiting approval', T, { action_type: 'rotate_credentials', status: 'proposed' }))).toBe(
      'Remediation proposed: Rotate credentials (awaiting approval)',
    );
    expect(humanSummary(entry('remediation_proposed', 'x', T, { action_type: 'block_ip', status: 'blocked_by_policy' }))).toBe('Remediation blocked by policy: Block ip');
    expect(humanSummary(entry('remediation_approved', 'x', T, { action_type: 'block_ip', executor: 'manual' }))).toBe('Remediation approved: Block ip (manual task for an operator)');
    const done = entry('remediation_result', 'Manual remediation block_ip reported succeeded by ann', T, { action_type: 'block_ip', status: 'succeeded', executed_by_system: false });
    expect(humanSummary(done)).toBe('Remediation completed: Block ip');
    expect(kindLabel(done)).toBe('Remediation completed');
    const failed = entry('remediation_result', 'x', T, { action_type: 'block_ip', status: 'failed', result: { error: 'agent offline', executed_by_system: true } });
    expect(humanSummary(failed)).toBe('Remediation failed: Block ip (executed by the server) — agent offline');
    const expired = entry('remediation_result', 'x', T, { action_type: 'block_ip', status: 'expired' });
    expect(humanSummary(expired)).toBe('Remediation expired without a decision: Block ip');
    expect(kindLabel(expired)).toBe('Remediation expired');
  });

  it('says what a computer made of an order, and when an isolation ended', () => {
    const result = (order_state: string, detail: string, status = 'failed') => entry('remediation_result', 'x', T, { action_type: 'agent_isolate_host', status, order_state, detail });
    expect(humanSummary(entry('remediation_approved', 'x', T, { action_type: 'agent_isolate_host', executor: 'agent' }))).toBe('Remediation approved: Agent isolate host (the order waits for the computer)');
    expect(humanSummary(result('executed', 'isolated until 2026-12-23 14:00 UTC', 'succeeded'))).toBe('Carried out by the computer: Agent isolate host (isolated until 2026-12-23 14:00 UTC)');
    expect(humanSummary(result('refused', 'host actions are not enabled in agent.toml'))).toBe('Refused by the computer: Agent isolate host (host actions are not enabled in agent.toml)');
    expect(humanSummary(result('failed', ''))).toBe('The computer could not carry it out: Agent isolate host');
    // not "expired without a decision": it was approved
    expect(humanSummary(result('expired', '', 'expired'))).toBe('No answer from the computer in time: Agent isolate host');
    const released = entry('remediation_result', 'db-01 is not isolated any more: the time is over', T, { released: true, detail: 'the time is over' });
    expect(kindLabel(released)).toBe('Isolation ended');
    expect(humanSummary(released)).toBe('The isolation of the computer ended: the time is over');
  });

  it('writes notifications with the trigger name and the delivery as words', () => {
    const e = entry('notification', 'Notification remediation_pending: e2e webhook (failed)', T, {
      trigger: 'remediation_pending',
      deliveries: [{ channel: 'e2e webhook', status: 'failed' }, { channel: 'ops mail', status: 'sent' }],
    });
    expect(humanSummary(e)).toBe('Notification: Remediation awaiting approval — e2e webhook (could not be delivered), ops mail (delivered)');
  });

  it('falls back to readable text for kinds it does not know and for AI task ids', () => {
    expect(humanSummary(entry('some_new_kind', '', T))).toBe('Some new kind');
    expect(kindLabel(entry('some_new_kind', '', T))).toBe('Some new kind');
    expect(humanSummary(entry('ai_analysis', 'AI incident_analysis failed: boom_x', T))).toBe('AI incident analysis failed: boom_x');
  });
});

describe('system actors', () => {
  const as = (actor_type: string, actor_name: string) => ({ actor_type, actor_name });

  it('names every system actor the server writes in words', () => {
    expect(actorLabel(as('system', 'pipeline'))).toBe('Detection pipeline');
    expect(actorLabel(as('system', 'notifications'))).toBe('Notification service');
    expect(actorLabel(as('system', 'remediation'))).toBe('Remediation service');
    expect(actorLabel(as('system', 'system'))).toBe('ILIOS server');
    expect(actorLabel(as('system', ''))).toBe('ILIOS server');
  });

  it('humanises an unknown system actor and leaves users, AI and tokens as recorded', () => {
    expect(actorLabel(as('system', 'report_scheduler'))).toBe('Report scheduler');
    expect(actorLabel(as('user', 'ann'))).toBe('ann');
    expect(actorLabel(as('ai', 'ollama/llama3'))).toBe('AI model llama3');
    expect(actorTitle(as('ai', 'ollama/llama3'))).toBe('ollama/llama3');
    expect(actorTitle(as('user', 'ann'))).toBeUndefined();
    expect(actorLabel(as('ai', ''))).toBe('Ai');
    expect(actorLabel(as('api_token', 'ci'))).toBe('ci');
  });
});

describe('verdict codes', () => {
  const T = '2026-12-17T10:00:00Z';
  it('reads verdicts in words in AI entries, as the AI panel does', () => {
    expect(humanSummary(entry('ai_verification', 'AI verification: Verifier agrees with verdict needs_review. (confidence 0.75)', T))).toBe(
      'AI verification: Verifier agrees with verdict needs review. (75% confidence)',
    );
    expect(humanSummary(entry('ai_analysis', 'AI investigation: primary verdict true_positive, verifier verdict false_positive.', T))).toBe(
      'AI investigation: primary verdict true positive, verifier verdict false positive.',
    );
  });

  it('shows an AI model actor as "AI model <name>" with the id in the title', () => {
    expect(actorLabel({ actor_type: 'ai', actor_name: 'fi-c-mock/mock-verifier' })).toBe('AI model mock-verifier');
    expect(actorTitle({ actor_type: 'ai', actor_name: 'fi-c-mock/mock-verifier' })).toBe('fi-c-mock/mock-verifier');
  });
});

describe('opening entry', () => {
  const e = entry('created', 'Incident opened by rule windows-powershell-encoded', '2026-12-17T10:00:00Z', { rule_id: 'windows-powershell-encoded' });

  it('shows the rule name when the page knows it, with the id in the title', () => {
    const ctx = { ruleNames: new Map([['windows-powershell-encoded', 'PowerShell with encoded command']]) };
    expect(humanSummary(e, ctx)).toBe('Incident opened by rule PowerShell with encoded command');
    expect(entryTitle(e, ctx)).toBe('Rule id: windows-powershell-encoded');
  });

  it('keeps the id when no name is known', () => {
    expect(humanSummary(e)).toBe('Incident opened by rule windows-powershell-encoded');
    expect(entryTitle(e)).toBeUndefined();
    expect(humanSummary(e, { ruleNames: new Map() })).toBe('Incident opened by rule windows-powershell-encoded');
  });
});

describe('AI entries in words', () => {
  const T = '2026-12-17T10:00:00Z';

  it('turns "invalid output" into a sentence, in the headline and in the text', () => {
    expect(aiHeadline('AI investigation invalid output')).toBe('AI investigation returned an unusable answer');
    const e = entry('ai_analysis', 'AI investigation invalid output: expected value at line 1', T);
    expect(splitAiError(e)).toEqual({ head: 'AI investigation invalid output', error: 'expected value at line 1' });
    expect(humanSummary(e)).toBe('AI investigation returned an unusable answer: expected value at line 1');
  });

  it('writes the confidence as a percentage like everywhere else', () => {
    const e = entry('ai_analysis', 'AI investigation: true positive (confidence 0.75) by ollama/llama3:8b', T);
    expect(humanSummary(e)).toBe('AI investigation: true positive (75% confidence) by ollama/llama3:8b');
  });
});


describe('AI verification line', () => {
  const T = '2026-12-17T10:00:00Z';
  // the strings ilios-server writes (ai_service/worker.rs) around the notes of ilios-ai `combine`
  const cases: [string, string, string][] = [
    ['agreement', 'AI verification by ollama/llama3: verified (Verifier agrees with verdict needs_review. — verifier verdict needs review)', 'Verifier agrees: needs review.'],
    ['agreement, true positive', 'AI verification by m: verified (Verifier agrees with verdict true_positive. — verifier verdict true positive)', 'Verifier agrees: true positive.'],
    ['disagreement', 'AI verification by m: disputed (Verifier disagrees: primary verdict true_positive, verifier verdict false_positive. — verifier verdict false positive)', 'Verifier disagrees: analysis said true positive, verifier says false positive.'],
    ['stated agreement, other verdict', 'AI verification by m: disputed (Verifier stated agreement but returned verdict false_positive (primary: true_positive); treated as disputed. — verifier verdict false positive)', 'Verifier disagrees: analysis said true positive, verifier says false positive.'],
  ];
  it.each(cases)('says it once: %s', (_n, text, expected) => {
    expect(humanSummary(entry('ai_verification', text, T))).toBe(expected);
    expect(humanSummary(entry('ai_verification', text, T))).not.toMatch(/verifier verdict|AI verification/);
  });

  it('prefers the structured fields of the payload', () => {
    expect(verificationSummary({ summary: 'x', data: { agrees_with_primary: true, verifier_verdict: 'needs_review' } })).toBe('Verifier agrees: needs review.');
    expect(verificationSummary({ summary: 'x', data: { agrees_with_primary: false, primary_verdict: 'true_positive', verifier_verdict: 'benign' } })).toBe(
      'Verifier disagrees: analysis said true positive, verifier says benign.',
    );
  });

  it('leaves failures and unknown texts as they were', () => {
    expect(verificationSummary({ summary: 'AI verification not possible: no successful analysis to verify', data: {} })).toBeNull();
    expect(humanSummary(entry('ai_verification', 'AI verification not possible: no successful analysis to verify', T))).toBe('AI verification not possible: no successful analysis to verify');
    expect(humanSummary(entry('ai_verification', 'AI verification by m: disputed (Something new. — verifier verdict benign)', T))).toBe('Something new.');
  });
});
