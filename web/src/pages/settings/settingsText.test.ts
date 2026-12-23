import { describe, expect, it } from 'vitest';
import { ApiError } from '../../api/client';
import type { RemediationCatalogEntry, RemediationPolicy } from '../../api/types';
import { settingsPayload } from '../../test/fixtures/settings';
import { catalogHint, remediationFlow, sectionAside, sectionState, settingError, tabAside } from './settingsText';

const get = (over: Record<string, unknown> = {}) => (k: string) => (k in over ? over[k] : settingsPayload[k]?.value);

describe('sectionState', () => {
  it.each([
    ['agents', {}, 'An agent is shown as offline after missing three of its own check-ins. Agent certificates are valid for 90 days.'],
    ['agents', { 'agents.offline_after_secs': 300 }, 'An agent is shown as offline after 5 min of silence. Agent certificates are valid for 90 days.'],
    ['enrollment', {}, 'A new install code works for 24 hours unless you choose another lifetime.'],
    ['retention', {}, 'Events are kept for 30 days and metrics for 14 days; older data is deleted automatically. Closed incidents are kept for good.'],
    ['retention', { 'retention.events_days': 1 }, 'Events are kept for 1 day and metrics for 14 days; older data is deleted automatically. Closed incidents are kept for good.'],
    ['signin', {}, 'Two-step sign-in (MFA) is optional, also for administrators.'],
    ['signin', { 'security.require_mfa_for_admins': true }, 'Administrators must set up two-step sign-in (MFA).'],
    ['retention', { 'retention.closed_incidents_days': 365 }, 'Events are kept for 30 days and metrics for 14 days; older data is deleted automatically. Closed incidents are deleted after 365 days.'],
    ['notifications', {}, 'Notifications carry no links, because no web address is set. A message that a channel does not accept is tried again for 24 hours.'],
    ['notifications', { 'notifications.public_base_url': 'https://ilios.example.org' }, 'Notifications link to incidents at https://ilios.example.org. A message that a channel does not accept is tried again for 24 hours.'],
    ['remediation', {}, 'A remediation proposal that nobody decides expires after 24 hours.'],
    ['ingest', { 'ingest.max_event_bytes': 262144 }, 'Events larger than 256 KiB are rejected. One delivery from an agent may hold up to 1000 events. The event list looks back 24 hours by default.'],
    ['interface', {}, 'This installation is called “ILIOS”.'],
  ])('%s', (id, over, text) => expect(sectionState(id, get(over))).toBe(text));

  it('describes behaviour analytics in one sentence from the docs', () => {
    expect(sectionState('detection', () => true)).toBe('Behaviour analytics is on: after learning a system for 7 days, ILIOS flags what differs from it, such as a new process, login source, open port, outgoing destination or an unusual login hour.');
  });

  it('is null when the server reports none of the section’s keys', () => {
    expect(sectionState('detection', () => undefined)).toBeNull();
    expect(sectionState('other', get())).toBeNull();
  });
});

describe('asides', () => {
  it('every known section has the three parts; an unknown one falls back to Other', () => {
    for (const id of ['agents', 'retention', 'signin', 'ingest', 'ai']) {
      const a = sectionAside(id);
      expect(a.what && a.change && a.safe).toBeTruthy();
    }
    expect(sectionAside('nope').title).toBe('Other');
    expect(tabAside('remediation')!.safe).toContain('four-eyes');
    expect(tabAside('general')).toBeNull();
  });
});

describe('remediationFlow', () => {
  const kill = { action_type: 'kill_process', label: 'Kill process', description: 'Stop a process', os: ['linux'], risk: 'medium', executor: 'manual', params_schema: {}, requires_agent: true, requires_incident: false } as unknown as RemediationCatalogEntry;
  const pol = (o: Partial<RemediationPolicy> = {}) => ({ action_type: 'kill_process', enabled: true, allow_ai_proposal: true, require_approval: true, ...o }) as RemediationPolicy;

  it('an enabled manual action: ask for approval, an operator carries it out', () => {
    const f = remediationFlow(kill, pol(), { require_distinct_approver: true, proposal_expiry_hours: 72 });
    expect(f.nodes.map((n) => n.id)).toEqual(['propose', 'risk', 'policy', 'approve', 'execute', 'result']);
    expect(f.nodes[1]).toMatchObject({ value: 'Medium risk' });
    expect(f.nodes[1]!.tone).toBeUndefined();
    expect(f.nodes[2]!.value).toBe('Ask for approval');
    expect(f.nodes[3]!.title).toContain('Not the person who proposed it');
    expect(f.nodes[3]!.title).toContain('72 hours');
    expect(f.nodes[4]).toMatchObject({ value: 'An operator' });
    expect(f.nodes[4]!.title).toContain('Nothing is sent to the agent');
    expect(f.edges.every((e) => !e.dashed)).toBe(true);
    expect(f.sentence).toContain('other than the proposer');
    expect(f.nodes[0]!.sublabel).toContain('or the AI');
  });

  it('a server action is run by the server', () => {
    const f = remediationFlow({ ...kill, action_type: 'disable_agent', label: 'Disable agent', executor: 'server', risk: 'high' }, pol(), undefined);
    expect(f.nodes[4]!.value).toBe('The ILIOS server');
    expect(f.nodes[1]!.value).toBe('High risk');
    expect(f.nodes[1]!.tone).toBeUndefined();
  });

  it('an action of an agent: a person proposes it, the computer has to allow it', () => {
    const f = remediationFlow({ ...kill, action_type: 'agent_isolate_host', label: 'Isolate host (by the agent)', executor: 'agent', risk: 'high' }, pol(), undefined);
    expect(f.nodes[0]!.title).toBe('Proposed by a signed-in user, never by a rule or the AI.');
    expect(f.nodes[4]).toMatchObject({ value: 'The agent', sublabel: 'if the computer allows it' });
    expect(f.sentence).toContain('the agent on the computer carries it out');
  });

  it('a disabled action is never run: the stages after the policy are off and dashed', () => {
    const f = remediationFlow(kill, pol({ enabled: false }), undefined);
    expect(f.nodes[2]).toMatchObject({ value: 'Never', tone: 'off' });
    expect(f.nodes.slice(3).every((n) => n.tone === 'off')).toBe(true);
    expect(f.edges.filter((e) => e.dashed)).toHaveLength(3);
    expect(f.sentence).toContain('blocked by policy');
  });

  it('no stored policy is treated as not allowed; AI proposals can be switched off', () => {
    expect(remediationFlow(kill, undefined, undefined).nodes[2]).toMatchObject({ value: 'No policy', tone: 'off' });
    expect(remediationFlow(kill, pol({ allow_ai_proposal: false }), undefined).nodes[0]!.title).toContain('the AI may not propose');
  });
});

describe('catalogHint', () => {
  it('drops the repeated manual-task wording and protocol names', () => {
    expect(catalogHint('Terminate a process on the host (manual task).')).toBe('Terminate a process on the host.');
    expect(catalogHint('Block the agent: its next gRPC call is refused.')).toBe('Block the agent: its next request is refused.');
    expect(catalogHint(undefined)).toBe('');
  });
});

describe('settingError', () => {
  const refused = (message: string, status = 422, code = 'validation_failed') => settingError(new ApiError(status, code, message, undefined, true));
  it.each([
    ['must be between 0 and 168', 'Enter a number from 0 to 168.'],
    ['must be at most 2048 characters', 'Use at most 2048 characters.'],
    ['expected an integer', 'Enter a whole number.'],
    ['value: only http and https URLs are allowed', 'Enter a complete web address that starts with https:// or http://.'],
    ['value: credentials in the URL are not allowed; use the dedicated fields', 'The address must not contain a user name or a password.'],
    ['value: URL must not contain a fragment', 'Remove the # and everything after it from the address.'],
    ['something new', 'something new'],
  ])('%s', (raw, words) => expect(refused(raw)).toBe(words));
  it('says who is not allowed, instead of naming a permission', () => {
    expect(refused('missing permission: ai:egress', 403, 'forbidden')).toBe('Your account may not change this setting.');
  });
});
