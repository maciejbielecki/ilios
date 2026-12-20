// Words for the audit log: each entry as a sentence ("admin changed the notification channel 'ops-mail'") and the
// one-line summary of a period. Pure; works from the fields of GET /audit only (`action` ids are
// `area.object.verb`, e.g. `notification.channel.update`, `auth.login`).

import type { AuditEntry } from '../../api/types';

const VERB: Record<string, string> = {
  create: 'created',
  update: 'changed',
  delete: 'deleted',
  enable: 'enabled',
  disable: 'disabled',
  test: 'tested',
  revoke: 'revoked',
  publish: 'published',
  upsert: 'saved',
  install: 'installed',
  assign: 'assigned',
  merge: 'merged',
  comment: 'commented on',
  decision: 'recorded a decision on',
  analyze: 'started an analysis of',
  reset: 'reset',
  reset_password: 'reset the password of',
  reset_mfa: 'reset the two-step sign-in of',
  enroll: 'enrolled',
  replace: 'replaced',
  status_change: 'changed the status of',
  severity_change: 'changed the severity of',
  certificate_renew: 'renewed the certificate of',
  auto_disable: 'automatically disabled',
  refresh_models: 'refreshed the models of',
  approve: 'approved',
  reject: 'rejected',
  execute: 'ran',
  propose: 'proposed',
  result: 'recorded the result of',
  add: 'added',
  import: 'imported',
  disconnect: 'disconnected',
  password_change: 'changed their password',
  mfa_enable: 'turned on two-step sign-in',
  mfa_disable: 'turned off two-step sign-in',
  mfa_setup: 'started setting up two-step sign-in',
  mfa_verify: 'verified a two-step code',
  token_create: 'created an API token',
  token_revoke: 'revoked an API token',
  session_revoke: 'ended a session',
};

/** Singular noun per audit area (the part of the action before the verb). */
const NOUN: Record<string, string> = {
  'notification.channel': 'notification channel',
  'notification.policy': 'notification policy',
  'ai.provider': 'AI provider',
  'ai.model': 'AI model',
  'ai.route': 'AI route',
  'ai.policy': 'AI policy',
  agent_update: 'agent update',
  agent_policy: 'agent policy',
  module_config: 'module setting',
  enrollment_token: 'enrollment token',
  settings: 'setting',
  setting: 'setting',
  remediation_policy: 'remediation policy',
  threat_indicator: 'threat indicator',
  vulnerability: 'vulnerability data',
  vulnerability_finding: 'vulnerability finding',
  signer: 'update signer',
};
/** Nouns that read without an article ("imported vulnerability data"). */
const MASS = new Set(['vulnerability data']);

const FAILED_SIGNIN = new Set(['auth.login', 'auth.login_password', 'auth.mfa_verify']);

export function isSignIn(e: Pick<AuditEntry, 'action'>): boolean {
  return FAILED_SIGNIN.has(e.action);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const looksLikeId = (v: string) => UUID.test(v) || /^[0-9a-f]{24,}$/i.test(v);

/** The thing an entry is about by name: `details.name` / `title` / `username`, or a readable target id (never a UUID). */
export function auditSubject(e: AuditEntry): string | null {
  const d = e.details ?? {};
  for (const k of ['name', 'title', 'username', 'rule_name', 'display_name', 'ref']) {
    const v = d[k];
    if (typeof v === 'string' && v && !looksLikeId(v)) return v;
  }
  return e.target_id && !looksLikeId(e.target_id) ? e.target_id : null;
}

function split(action: string): { head: string; verb: string } {
  const i = action.lastIndexOf('.');
  return i < 0 ? { head: '', verb: action } : { head: action.slice(0, i), verb: action.slice(i + 1) };
}

const article = (noun: string) => (/^[aeiou]/i.test(noun) ? 'an' : 'a');

/** `http.post /rules/test` → { method: 'POST', route: '/rules/test' } (the server audits requests that no handler audited). */
export function httpAction(action: string): { method: string; route: string } | null {
  const m = /^http\.([a-z]+)\s+(.+)$/i.exec(action);
  return m ? { method: (m[1] as string).toUpperCase(), route: m[2] as string } : null;
}

const isAnon = (e: AuditEntry) => e.actor_name === 'anonymous' || (!e.actor_id && !e.actor_name);

/** "admin changed the notification channel 'ops-mail'" */
export function auditSentence(e: AuditEntry): string {
  const actor = e.actor_name || e.actor_id || (e.actor_type === 'system' ? 'ILIOS' : e.actor_type);
  const tail = e.outcome === 'failure' ? ' (it failed)' : e.outcome === 'denied' ? ' (denied: not allowed)' : '';
  const http = httpAction(e.action);
  if (http) {
    const call = `${http.method} ${http.route}`;
    if (isAnon(e)) return e.outcome === 'success' ? `An unauthenticated request to ${call} was answered` : `An unauthenticated request to ${call} was refused`;
    return `${actor} called ${call}${tail}`;
  }
  if (e.action === 'auth.login' || e.action === 'auth.login_password') {
    return e.outcome === 'success' ? `${actor} signed in` : `${actor} could not sign in${e.outcome === 'denied' ? ' (denied)' : ''}`;
  }
  if (e.action === 'auth.logout') return `${actor} signed out`;
  const { head, verb } = split(e.action);
  // actions whose verb stands alone ("auth.password_change", "auth.token_create")
  if (head === 'auth' && VERB[verb]) return `${actor} ${VERB[verb]}${tail}`;
  const noun = NOUN[head] ?? head.replace(/[._]/g, ' ');
  const subject = auditSubject(e);
  const d = e.details ?? {};
  let what = '';
  if (noun) what = subject ? `the ${noun} '${subject}'` : MASS.has(noun) ? noun : `${article(noun)} ${noun}`;
  else if (subject) what = `'${subject}'`;
  let extra = '';
  if (e.action === 'incident.status_change' && typeof d.from === 'string' && typeof d.to === 'string') extra = ` from ${d.from} to ${d.to}`;
  if (e.action === 'incident.severity_change' && typeof d.from === 'string' && typeof d.to === 'string') extra = ` from ${d.from} to ${d.to}`;
  if (e.action === 'settings.update' && d.new !== undefined && typeof d.new !== 'object') extra = ` to ${String(d.new)}`;
  const v = VERB[verb] ?? `did “${verb.replace(/_/g, ' ')}” on`;
  return `${actor} ${v}${what ? ` ${what}` : ''}${extra}${tail}`;
}

export interface AuditStats {
  changes: number;
  people: number;
  failedSignIns: number;
}

/** Changes = everything that is not a sign-in / sign-out; people = distinct signed-in users who made them. */
export function auditStats(entries: readonly AuditEntry[]): AuditStats {
  const people = new Set<string>();
  let changes = 0;
  let failedSignIns = 0;
  for (const e of entries) {
    if (isSignIn(e)) {
      if (e.outcome !== 'success') failedSignIns++;
      continue;
    }
    if (e.action === 'auth.logout' || e.action === 'auth.session_revoke') continue;
    if (e.outcome === 'success') {
      changes++;
      if (e.actor_type === 'user') people.add(e.actor_name || e.actor_id || '?');
    }
  }
  return { changes, people: people.size, failedSignIns };
}

/** "38 changes in the last 7 days by 2 people; 3 failed sign-ins." */
export function auditHeadline(s: AuditStats, period: string, atLeast = false): { lead: string; rest: string } {
  const plus = atLeast ? 'at least ' : '';
  const lead = `${plus}${s.changes} ${s.changes === 1 ? 'change' : 'changes'}`;
  const who = s.changes > 0 ? ` by ${s.people} ${s.people === 1 ? 'person' : 'people'}` : '';
  const fails = s.failedSignIns === 0 ? '; no failed sign-ins' : `; ${s.failedSignIns} failed ${s.failedSignIns === 1 ? 'sign-in' : 'sign-ins'}`;
  return { lead: lead.charAt(0).toUpperCase() + lead.slice(1), rest: ` in ${period}${who}${fails}.` };
}

const enSeconds = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
/** "20 Dec 2026, 18:01:13": English whatever the browser's language is. */
export const formatEnSeconds = (v: string): string => {
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : enSeconds.format(d).replace(/^(\d+ \w+ \d{4}) /, '$1, ');
};
