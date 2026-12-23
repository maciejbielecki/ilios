// Words for the audit log: each entry as a sentence ("admin changed the notification channel 'ops-mail'") and the
// one-line summary of a period. Pure; works from the fields of GET /audit only (`action` ids are
// `area.object.verb`, e.g. `notification.channel.update`, `auth.login`).

import type { AuditEntry } from '../../api/types';
import { orderKind } from '../../lib/hostOrders';
import { language, t, tid, tn, type Values } from '../../i18n';

/** Actions about an object: the sentence with its name, and the one for an object whose name is not known. */
const ABOUT: Record<string, (v: Values) => readonly [named: string, unnamed: string]> = {
  'agent_policy.delete': (v) => [t("{actor} deleted the agent policy '{name}'", v), t('{actor} deleted an agent policy', v)],
  'agent_policy.upsert': (v) => [t("{actor} saved the agent policy '{name}'", v), t('{actor} saved an agent policy', v)],
  'agent_update.delete': (v) => [t("{actor} deleted the agent update '{name}'", v), t('{actor} deleted an agent update', v)],
  'agent_update.publish': (v) => [t("{actor} published the agent update '{name}'", v), t('{actor} published an agent update', v)],
  'agent.certificate_renew': (v) => [t("{actor} renewed the certificate of the agent '{name}'", v), t('{actor} renewed the certificate of an agent', v)],
  'agent.delete': (v) => [t("{actor} deleted the agent '{name}'", v), t('{actor} deleted an agent', v)],
  'agent.disable': (v) => [t("{actor} disabled the agent '{name}'", v), t('{actor} disabled an agent', v)],
  'agent.enable': (v) => [t("{actor} enabled the agent '{name}'", v), t('{actor} enabled an agent', v)],
  'agent.enroll': (v) => [t("{actor} enrolled the agent '{name}'", v), t('{actor} enrolled an agent', v)],
  'agent.replace': (v) => [t("{actor} replaced the agent '{name}'", v), t('{actor} replaced an agent', v)],
  'agent.revoke': (v) => [t("{actor} revoked the agent '{name}'", v), t('{actor} revoked an agent', v)],
  'agent.update': (v) => [t("{actor} changed the agent '{name}'", v), t('{actor} changed an agent', v)],
  'ai.analyze': (v) => [t("{actor} started an AI analysis of the incident '{name}'", v), t('{actor} started an AI analysis of an incident', v)],
  'ai.model.create': (v) => [t("{actor} created the AI model '{name}'", v), t('{actor} created an AI model', v)],
  'ai.model.delete': (v) => [t("{actor} deleted the AI model '{name}'", v), t('{actor} deleted an AI model', v)],
  'ai.model.update': (v) => [t("{actor} changed the AI model '{name}'", v), t('{actor} changed an AI model', v)],
  'ai.policy.update': (v) => [t("{actor} changed the AI policy '{name}'", v), t('{actor} changed an AI policy', v)],
  'ai.provider.create': (v) => [t("{actor} created the AI provider '{name}'", v), t('{actor} created an AI provider', v)],
  'ai.provider.delete': (v) => [t("{actor} deleted the AI provider '{name}'", v), t('{actor} deleted an AI provider', v)],
  'ai.provider.refresh_models': (v) => [t("{actor} refreshed the models of the AI provider '{name}'", v), t('{actor} refreshed the models of an AI provider', v)],
  'ai.provider.test': (v) => [t("{actor} tested the AI provider '{name}'", v), t('{actor} tested an AI provider', v)],
  'ai.provider.update': (v) => [t("{actor} changed the AI provider '{name}'", v), t('{actor} changed an AI provider', v)],
  'ai.route.update': (v) => [t("{actor} changed the AI route '{name}'", v), t('{actor} changed an AI route', v)],
  'auth.passkey_add': (v) => [t("{actor} added the passkey '{name}' to their account", v), t('{actor} added a passkey to their account', v)],
  'auth.passkey_remove': (v) => [t("{actor} removed the passkey '{name}' from their account", v), t('{actor} removed a passkey from their account', v)],
  'auth.passkey_rename': (v) => [t("{actor} gave a passkey the name '{name}'", v), t('{actor} renamed a passkey', v)],
  'device.create': (v) => [t("{actor} added the device '{name}'", v), t('{actor} added a device', v)],
  'device.delete': (v) => [t("{actor} deleted the device '{name}'", v), t('{actor} deleted a device', v)],
  'device.update': (v) => [t("{actor} changed the device '{name}'", v), t('{actor} changed a device', v)],
  'enrollment_token.create': (v) => [t("{actor} created the enrollment token '{name}'", v), t('{actor} created an enrollment token', v)],
  'enrollment_token.revoke': (v) => [t("{actor} revoked the enrollment token '{name}'", v), t('{actor} revoked an enrollment token', v)],
  'incident.assign': (v) => [t("{actor} assigned the incident '{name}'", v), t('{actor} assigned an incident', v)],
  'incident.comment': (v) => [t("{actor} commented on the incident '{name}'", v), t('{actor} commented on an incident', v)],
  'incident.create': (v) => [t("{actor} created the incident '{name}'", v), t('{actor} created an incident', v)],
  'incident.decision': (v) => [t("{actor} recorded a decision on the incident '{name}'", v), t('{actor} recorded a decision on an incident', v)],
  'incident.merge': (v) => [t("{actor} merged the incident '{name}'", v), t('{actor} merged an incident', v)],
  'incident.severity_change': (v) => [t("{actor} changed the severity of the incident '{name}'", v), t('{actor} changed the severity of an incident', v)],
  'incident.status_change': (v) => [t("{actor} changed the status of the incident '{name}'", v), t('{actor} changed the status of an incident', v)],
  'incident.update': (v) => [t("{actor} changed the incident '{name}'", v), t('{actor} changed an incident', v)],
  'maintenance_window.create': (v) => [t("{actor} created the maintenance window '{name}'", v), t('{actor} created a maintenance window', v)],
  'maintenance_window.delete': (v) => [t("{actor} deleted the maintenance window '{name}'", v), t('{actor} deleted a maintenance window', v)],
  'maintenance_window.update': (v) => [t("{actor} changed the maintenance window '{name}'", v), t('{actor} changed a maintenance window', v)],
  'module_config.delete': (v) => [t("{actor} deleted the module setting '{name}'", v), t('{actor} deleted a module setting', v)],
  'module_config.upsert': (v) => [t("{actor} saved the module setting '{name}'", v), t('{actor} saved a module setting', v)],
  'module.auto_disable': (v) => [t("{actor} automatically disabled the module '{name}'", v), t('{actor} automatically disabled a module', v)],
  'module.delete': (v) => [t("{actor} deleted the module '{name}'", v), t('{actor} deleted a module', v)],
  'module.disable': (v) => [t("{actor} disabled the module '{name}'", v), t('{actor} disabled a module', v)],
  'module.enable': (v) => [t("{actor} enabled the module '{name}'", v), t('{actor} enabled a module', v)],
  'module.install': (v) => [t("{actor} installed the module '{name}'", v), t('{actor} installed a module', v)],
  'module.update': (v) => [t("{actor} changed the module '{name}'", v), t('{actor} changed a module', v)],
  'notification.channel.create': (v) => [t("{actor} created the notification channel '{name}'", v), t('{actor} created a notification channel', v)],
  'notification.channel.delete': (v) => [t("{actor} deleted the notification channel '{name}'", v), t('{actor} deleted a notification channel', v)],
  'notification.channel.test': (v) => [t("{actor} tested the notification channel '{name}'", v), t('{actor} tested a notification channel', v)],
  'notification.channel.update': (v) => [t("{actor} changed the notification channel '{name}'", v), t('{actor} changed a notification channel', v)],
  'notification.policy.create': (v) => [t("{actor} created the notification policy '{name}'", v), t('{actor} created a notification policy', v)],
  'notification.policy.delete': (v) => [t("{actor} deleted the notification policy '{name}'", v), t('{actor} deleted a notification policy', v)],
  'notification.policy.update': (v) => [t("{actor} changed the notification policy '{name}'", v), t('{actor} changed a notification policy', v)],
  'remediation_policy.update': (v) => [t("{actor} changed the remediation policy '{name}'", v), t('{actor} changed a remediation policy', v)],
  'remediation.approve': (v) => [t("{actor} approved the remediation '{name}'", v), t('{actor} approved a remediation', v)],
  'remediation.execute': (v) => [t("{actor} ran the remediation '{name}'", v), t('{actor} ran a remediation', v)],
  'remediation.propose': (v) => [t("{actor} proposed the remediation '{name}'", v), t('{actor} proposed a remediation', v)],
  'remediation.reject': (v) => [t("{actor} rejected the remediation '{name}'", v), t('{actor} rejected a remediation', v)],
  'remediation.result': (v) => [t("{actor} recorded the result of the remediation '{name}'", v), t('{actor} recorded the result of a remediation', v)],
  'report.create': (v) => [t("{actor} created the report '{name}'", v), t('{actor} created a report', v)],
  'report.delete': (v) => [t("{actor} deleted the report '{name}'", v), t('{actor} deleted a report', v)],
  'rule.create': (v) => [t("{actor} created the rule '{name}'", v), t('{actor} created a rule', v)],
  'rule.delete': (v) => [t("{actor} deleted the rule '{name}'", v), t('{actor} deleted a rule', v)],
  'rule.disable': (v) => [t("{actor} disabled the rule '{name}'", v), t('{actor} disabled a rule', v)],
  'rule.enable': (v) => [t("{actor} enabled the rule '{name}'", v), t('{actor} enabled a rule', v)],
  'rule.reset': (v) => [t("{actor} reset the rule '{name}'", v), t('{actor} reset a rule', v)],
  'rule.update': (v) => [t("{actor} changed the rule '{name}'", v), t('{actor} changed a rule', v)],
  'settings.update': (v) => [t("{actor} changed the setting '{name}'", v), t('{actor} changed a setting', v)],
  'signer.add': (v) => [t("{actor} added the update signer '{name}'", v), t('{actor} added an update signer', v)],
  'signer.revoke': (v) => [t("{actor} revoked the update signer '{name}'", v), t('{actor} revoked an update signer', v)],
  'suppression.create': (v) => [t("{actor} created the suppression '{name}'", v), t('{actor} created a suppression', v)],
  'suppression.delete': (v) => [t("{actor} deleted the suppression '{name}'", v), t('{actor} deleted a suppression', v)],
  'suppression.update': (v) => [t("{actor} changed the suppression '{name}'", v), t('{actor} changed a suppression', v)],
  'system.create': (v) => [t("{actor} created the system '{name}'", v), t('{actor} created a system', v)],
  'system.delete': (v) => [t("{actor} deleted the system '{name}'", v), t('{actor} deleted a system', v)],
  'system.update': (v) => [t("{actor} changed the system '{name}'", v), t('{actor} changed a system', v)],
  'threat_indicator.create': (v) => [t("{actor} created the threat indicator '{name}'", v), t('{actor} created a threat indicator', v)],
  'threat_indicator.delete': (v) => [t("{actor} deleted the threat indicator '{name}'", v), t('{actor} deleted a threat indicator', v)],
  'threat_indicator.update': (v) => [t("{actor} changed the threat indicator '{name}'", v), t('{actor} changed a threat indicator', v)],
  'threat_list.create': (v) => [t("{actor} added the threat list '{name}'", v), t('{actor} added a threat list', v)],
  'threat_list.delete': (v) => [t("{actor} deleted the threat list '{name}'", v), t('{actor} deleted a threat list', v)],
  'threat_list.run': (v) => [t("{actor} started the download of the threat list '{name}'", v), t('{actor} started the download of a threat list', v)],
  'threat_list.sync': (v) => [t("{actor} updated the entries of the threat list '{name}'", v), t('{actor} updated the entries of a threat list', v)],
  'threat_list.update': (v) => [t("{actor} changed the threat list '{name}'", v), t('{actor} changed a threat list', v)],
  'user.create': (v) => [t("{actor} created the user '{name}'", v), t('{actor} created a user', v)],
  'user.delete': (v) => [t("{actor} deleted the user '{name}'", v), t('{actor} deleted a user', v)],
  'user.reset_mfa': (v) => [t("{actor} reset the two-step sign-in of the user '{name}'", v), t('{actor} reset the two-step sign-in of a user', v)],
  'user.reset_password': (v) => [t("{actor} reset the password of the user '{name}'", v), t('{actor} reset the password of a user', v)],
  'user.update': (v) => [t("{actor} changed the user '{name}'", v), t('{actor} changed a user', v)],
  'vulnerability_finding.update': (v) => [t("{actor} changed the vulnerability finding '{name}'", v), t('{actor} changed a vulnerability finding', v)],
};

/** Actions that say everything without an object. */
const SIMPLE: Record<string, (v: Values) => string> = {
  'audit.chain_rekeyed': (v) => t('{actor} rebuilt the hash chain of the audit log', v),
  'audit.tail_created': (v) => t('{actor} created the mark of the newest audit entry', v),
  'audit.tail_accepted': (v) => t('{actor} accepted the current end of the audit log', v),
  'agent_rollout.start': (v) => t('{actor} started to roll out an agent update in stages', v),
  'agent_rollout.pause': (v) => t('{actor} paused the rollout of an agent update', v),
  'agent_rollout.continue': (v) => t('{actor} continued the rollout of an agent update', v),
  'agent_rollout.abort': (v) => t('{actor} gave up the rollout of an agent update', v),
  'agent_rollout.stop': (v) => t('{actor} stopped the rollout of an agent update because of problems', v),
  'agent_rollout.stage': (v) => t('{actor} began the next stage of an agent update', v),
  'agent_rollout.finish': (v) => t('{actor} finished the rollout of an agent update', v),
  'collection_profile.apply': (v) => t('{actor} applied a collection profile', v),
  'summary.send': (v) => t('{actor} sent the summary', v),
  'summary.update': (v) => t('{actor} changed the regular summary', v),
  'auth.confirm': (v) => t('{actor} confirmed that it is them', v),
  'auth.logout': (v) => t('{actor} signed out', v),
  'auth.mfa_disable': (v) => t('{actor} turned off two-step sign-in', v),
  'auth.mfa_enable': (v) => t('{actor} turned on two-step sign-in', v),
  'auth.mfa_setup': (v) => t('{actor} started setting up two-step sign-in', v),
  'auth.mfa_verify': (v) => t('{actor} verified a two-step code', v),
  'auth.password_change': (v) => t('{actor} changed their password', v),
  'auth.session_revoke': (v) => t('{actor} ended a session', v),
  'auth.sso_link': (v) => t('{actor} linked their account with the login provider', v),
  'auth.sso_unlink': (v) => t('{actor} unlinked their account from the login provider', v),
  'auth.token_create': (v) => t('{actor} created an API token', v),
  'auth.token_revoke': (v) => t('{actor} revoked an API token', v),
  'rule.import': (v) => t('{actor} imported detection rules', v),
  'setup.complete': (v) => t('{actor} completed the first-run setup', v),
  'sso.provider_delete': (v) => t('{actor} removed the login provider', v),
  'sso.provider_test': (v) => t('{actor} tested the login provider', v),
  'sso.provider_update': (v) => t('{actor} saved the login provider', v),
  'threat_indicator.import': (v) => t('{actor} imported threat indicators', v),
  'threat_list.preview': (v) => t('{actor} checked the address of a threat list', v),
  'vulnerability.import': (v) => t('{actor} imported vulnerability data', v),
  'vulnerability.sync': (v) => t('{actor} updated the downloaded vulnerability data', v),
  'vulnerability.sync_run': (v) => t('{actor} started the download of vulnerability data', v),
  'vulnerability.sync_settings': (v) => t('{actor} changed the download of vulnerability data', v),
};

const FAILED_SIGNIN = new Set(['auth.login', 'auth.login_password', 'auth.mfa_verify', 'auth.sso_login']);

/** Successful entries that changed nothing: leaving, confirming a password or passkey, and trying something out. */
const NO_CHANGE = new Set(['auth.logout', 'auth.session_revoke', 'auth.confirm', 'sso.provider_test', 'threat_list.preview']);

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

/** `http.post /rules/test` → { method: 'POST', route: '/rules/test' } (the server audits requests that no handler audited). */
export function httpAction(action: string): { method: string; route: string } | null {
  const m = /^http\.([a-z]+)\s+(.+)$/i.exec(action);
  return m ? { method: (m[1] as string).toUpperCase(), route: m[2] as string } : null;
}

const isAnon = (e: AuditEntry) => e.actor_name === 'anonymous' || (!e.actor_id && !e.actor_name);

/** Orders to agents (`response.*`): what was ordered, and what the computer made of it. */
function hostActionSentence(e: AuditEntry, actor: string): string {
  const d = e.details ?? {};
  const v: Values = { actor, what: typeof d.action === 'string' ? orderKind(d.action) : '' };
  switch (e.action) {
    case 'response.order':
      return t('{actor} approved an order for a computer: {what}', v);
    case 'response.released':
      return t('{actor} reported that its isolation has ended', v);
    default:
      switch (d.state) {
        case 'executed':
          return t('{actor} carried out an order: {what}', v);
        case 'refused':
          return t('{actor} refused an order: {what}', v);
        case 'expired':
          return t('An order expired because the computer did not answer: {what}', v);
        default:
          return t('{actor} could not carry out an order: {what}', v);
      }
  }
}

/** Known actions as a sentence; anything else names the action as it is written in the log. */
function whatHappened(e: AuditEntry, actor: string): string {
  if (e.action === 'auth.login' || e.action === 'auth.login_password') return t('{actor} signed in', { actor });
  if (e.action.startsWith('response.')) return hostActionSentence(e, actor);
  const simple = SIMPLE[e.action];
  if (simple) return simple({ actor });
  const name = auditSubject(e);
  const d = e.details ?? {};
  if (typeof d.from === 'string' && typeof d.to === 'string') {
    const v: Values = { actor, name: name ?? '', from: tid(`word.${d.from}`, d.from), to: tid(`word.${d.to}`, d.to) };
    if (e.action === 'incident.status_change') return name ? t("{actor} changed the status of the incident '{name}' from {from} to {to}", v) : t('{actor} changed the status of an incident from {from} to {to}', v);
    if (e.action === 'incident.severity_change') return name ? t("{actor} changed the severity of the incident '{name}' from {from} to {to}", v) : t('{actor} changed the severity of an incident from {from} to {to}', v);
  }
  if (e.action === 'settings.update' && name && d.new !== undefined && typeof d.new !== 'object') return t("{actor} changed the setting '{name}' to {value}", { actor, name, value: String(d.new) });
  const about = ABOUT[e.action]?.({ actor, name: name ?? '' });
  if (about) return name ? about[0] : about[1];
  const { head, verb } = split(e.action);
  const v: Values = { actor, name: name ?? '', action: verb.replace(/_/g, ' '), object: head.replace(/[._]/g, ' ') };
  if (!head) return name ? t("{actor} did “{action}” on '{name}'", v) : t('{actor} did “{action}”', v);
  if (name) return t("{actor} did “{action}” on the {object} '{name}'", v);
  return /^[aeiou]/i.test(head) ? t('{actor} did “{action}” on an {object}', v) : t('{actor} did “{action}” on a {object}', v);
}

/** "admin changed the notification channel 'ops-mail'" */
export function auditSentence(e: AuditEntry): string {
  const actor = e.actor_name || e.actor_id || (e.actor_type === 'system' ? 'ILIOS' : tid(`word.${e.actor_type}`, e.actor_type));
  const http = httpAction(e.action);
  const call = http ? `${http.method} ${http.route}` : '';
  if (http && isAnon(e)) return e.outcome === 'success' ? t('An unauthenticated request to {call} was answered', { call }) : t('An unauthenticated request to {call} was refused', { call });
  if ((e.action === 'auth.login' || e.action === 'auth.login_password') && e.outcome !== 'success') {
    return e.outcome === 'denied' ? t('{actor} could not sign in (denied)', { actor }) : t('{actor} could not sign in', { actor });
  }
  // the server writes this entry only for a refused sign-in, and then without a name
  if (e.action === 'auth.sso_login') return e.outcome === 'success' ? t('{actor} signed in', { actor }) : t('A sign-in through the login provider was refused');
  const sentence = http ? t('{actor} called {call}', { actor, call }) : whatHappened(e, actor);
  if (e.action === 'response.result') return sentence;
  if (e.outcome === 'failure') return t('{sentence} (it failed)', { sentence });
  return e.outcome === 'denied' ? t('{sentence} (denied: not allowed)', { sentence }) : sentence;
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
    if (NO_CHANGE.has(e.action)) continue;
    if (e.outcome === 'success') {
      changes++;
      if (e.actor_type === 'user') people.add(e.actor_name || e.actor_id || '?');
    }
  }
  return { changes, people: people.size, failedSignIns };
}

/** "38 changes in the last 7 days by 2 people; 3 failed sign-ins.": `lead` is the part to emphasise, `before` and `rest` stand around it. */
export function auditHeadline(s: AuditStats, atLeast = false): { before: string; lead: string; rest: string } {
  const changes = atLeast ? tn(s.changes, 'At least {n} change', 'At least {n} changes') : tn(s.changes, '{n} change', '{n} changes');
  const signIns = s.failedSignIns === 0 ? t('no failed sign-ins') : tn(s.failedSignIns, '{n} failed sign-in', '{n} failed sign-ins');
  const people = tn(s.people, '{n} person', '{n} people');
  const text = s.changes > 0 ? t('<b>{changes}</b> in the last 7 days by {people}; {signIns}.', { changes, people, signIns }) : t('<b>{changes}</b> in the last 7 days; {signIns}.', { changes, signIns });
  const [before = '', lead = '', rest = ''] = text.split(/<\/?b>/);
  return { before, lead, rest };
}

const seconds = new Intl.DateTimeFormat(language() === 'pl' ? 'pl-PL' : 'en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
/** "20 Dec 2026, 18:01:13" / "20 gru 2026, 18:01:13", whatever the region of the browser is. */
export const formatSeconds = (v: string): string => {
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : seconds.format(d).replace(/^(\d+ \S+ \d{4}) /, '$1, ');
};
