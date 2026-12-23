// Words for events: the readable sentence of a row, friendly names for the normalized actions of
// EVENT_VOCABULARY.md, and the "key facts" of an event in the order a person reads them
// (when · where · who · what). Pure; nothing here fetches.

import type { EventRow, IliosEvent } from '../../api/types';
import { humanize } from '../../lib/format';
import { language, t, tc, tid } from '../../i18n';

/** Friendly singular label per action (the raw `action` id stays available as a tooltip / small text). */
export const ACTION_LABEL: Record<string, string> = {
  response_isolated: t('Computer isolated from the network'),
  response_released: t('Isolation of the computer ended'),
  response_process_stopped: t('Process stopped by order'),
  response_executed: t('Order of the server carried out'),
  response_refused: t('Order of the server refused'),
  response_failed: t('Order of the server failed'),
  update_delayed: t('Agent update delayed'),
  process_start: t('Process started'),
  process_stop: t('Process ended'),
  privilege_change: t('Privileges changed'),
  script_execution: t('Script ran'),
  shell_execution: t('Shell started'),
  shell_stop: t('Shell ended'),
  shell_provider_start: t('Shell provider started'),
  process_crash: t('Process crashed'),
  file_create: t('File created'),
  file_modify: t('File changed'),
  file_delete: t('File deleted'),
  file_rename: t('File renamed'),
  file_permission_change: t('File permissions changed'),
  integrity_violation: t('File differs from its baseline'),
  connection_open: t('Connection opened'),
  connection_close: t('Connection closed'),
  listen_start: t('Started listening'),
  listen_stop: t('Stopped listening'),
  dns_query: t('DNS lookup'),
  firewall_allow: t('Firewall allowed'),
  firewall_block: t('Firewall blocked'),
  firewall_rule_change: t('Firewall rule changed'),
  login_success: t('Signed in'),
  login_failed: t('Sign-in failed'),
  logout: t('Signed out'),
  sudo: t('Ran a command as another user'),
  privilege_escalation: t('Escalated privileges'),
  session_open: t('Session opened'),
  session_close: t('Session closed'),
  account_locked: t('Account locked'),
  user_create: t('User created'),
  user_delete: t('User deleted'),
  user_modify: t('User changed'),
  group_create: t('Group created'),
  group_delete: t('Group deleted'),
  group_member_add: t('Added to a group'),
  group_member_remove: t('Removed from a group'),
  password_change: t('Password changed'),
  service_start: t('Service started'),
  service_stop: t('Service stopped'),
  service_failed: t('Service failed'),
  service_install: t('Service installed'),
  service_delete: t('Service removed'),
  service_config_change: t('Service reconfigured'),
  task_create: t('Scheduled task created'),
  task_modify: t('Scheduled task changed'),
  task_delete: t('Scheduled task deleted'),
  task_run: t('Scheduled task ran'),
  registry_set: t('Registry value set'),
  registry_delete: t('Registry value deleted'),
  registry_key_create: t('Registry key created'),
  db_login_failed: t('Database sign-in failed'),
  db_user_create: t('Database user created'),
  db_user_delete: t('Database user deleted'),
  db_permission_change: t('Database permissions changed'),
  db_schema_change: t('Database schema changed'),
  db_admin_operation: t('Database admin operation'),
  db_bulk_read: t('Bulk read from a database'),
  db_query: t('Database query'),
  health_ok: t('Health check passed'),
  health_failed: t('Health check failed'),
  api_unavailable: t('API unavailable'),
  app_restart: t('Application restarted'),
  app_error: t('Application error'),
  performance_anomaly: t('Performance anomaly'),
};

/** Plural noun phrase per action, for sentences such as "mostly process starts". */
export const ACTION_PLURAL: Record<string, string> = {
  process_start: t('process starts'),
  process_stop: t('process exits'),
  privilege_change: t('privilege changes'),
  script_execution: t('script runs'),
  shell_execution: t('shell starts'),
  shell_stop: t('shell exits'),
  file_create: t('file creations'),
  file_modify: t('file changes'),
  file_delete: t('file deletions'),
  file_rename: t('file renames'),
  file_permission_change: t('permission changes'),
  integrity_violation: t('integrity violations'),
  connection_open: t('new connections'),
  connection_close: t('closed connections'),
  listen_start: t('new listeners'),
  listen_stop: t('closed listeners'),
  dns_query: t('DNS lookups'),
  firewall_allow: t('firewall allows'),
  firewall_block: t('firewall blocks'),
  login_success: t('successful sign-ins'),
  login_failed: t('failed sign-ins'),
  logout: t('sign-outs'),
  account_locked: t('locked accounts'),
  log_record: t('log records'),
  app_error: t('application errors'),
  auth_failure: t('authentication failures'),
  app_restart: t('application restarts'),
  user_create: t('new users'),
  user_modify: t('user changes'),
  password_change: t('password changes'),
  sudo: t('sudo commands'),
  session_open: t('opened sessions'),
  session_close: t('closed sessions'),
  service_start: t('service starts'),
  service_stop: t('service stops'),
  service_failed: t('service failures'),
  service_install: t('new services'),
  task_create: t('new scheduled tasks'),
  task_run: t('scheduled task runs'),
  registry_set: t('registry changes'),
  db_query: t('database queries'),
  db_login_failed: t('failed database sign-ins'),
  health_ok: t('passed health checks'),
  health_failed: t('failed health checks'),
};

export function actionLabel(action: string): string {
  return ACTION_LABEL[action] ?? humanize(action);
}

export function actionPlural(action: string): string {
  // the Polish name of an action is a sentence ("Usunięto użytkownika"), so it is quoted
  return ACTION_PLURAL[action] ?? t('{action} events', { action: language() === 'pl' ? `„${actionLabel(action)}”` : humanize(action).toLowerCase() });
}

/** The action as a title: the words of its id in English, the friendly name in Polish. */
export function actionTitle(action: string): string {
  return language() === 'pl' ? actionLabel(action) : humanize(action);
}

/** The readable sentence of an event: its message, or the friendly action name when there is none. */
export function eventText(e: { message?: string | null; action: string }): string {
  const m = e.message?.trim();
  return m ? m : actionLabel(e.action);
}

export type FactKind = 'text' | 'mono' | 'time' | 'block';
export interface Fact {
  label: string;
  value: string;
  kind: FactKind;
}

const processText = (name?: string | null, pid?: number | null) =>
  name && pid != null ? t('{name} (pid {pid})', { name, pid }) : name ? name : pid != null ? t('pid {pid}', { pid }) : null;
const endpoint = (ip?: string | null, port?: number | null) => (ip ? `${ip}${port != null ? `:${port}` : ''}` : null);

/** "stopped → running" */
export function serviceState(s: { state?: string | null; previous_state?: string | null }): string {
  const word = (state: string) => tid(`service.${state}`, state);
  return s.state ? (s.previous_state ? `${word(s.previous_state)} → ${word(s.state)}` : word(s.state)) : '';
}

/**
 * The few facts that matter, in reading order: when, where, who, then what the event is about
 * (process / connection / file / sign-in / service / registry key). Everything else is in the full field list.
 */
export function keyFacts(ev: IliosEvent, row?: Pick<EventRow, 'agent_name' | 'system_name'>): Fact[] {
  const out: Fact[] = [];
  const add = (label: string, value: string | null | undefined, kind: FactKind = 'text') => {
    if (value !== null && value !== undefined && value !== '') out.push({ label, value, kind });
  };
  add(t('When'), ev.ts, 'time');
  const where = [ev.host, row?.system_name ? t('system {name}', { name: row.system_name }) : null].filter(Boolean).join(' · ');
  add(t('Where'), where, 'text');
  add(t('Who'), ev.actor?.user ?? ev.process?.user ?? ev.auth?.user ?? null, 'mono');
  const p = ev.process;
  if (p) {
    add(t('Process'), processText(p.name, p.pid), 'mono');
    add(t('Started by'), processText(p.parent_name, p.ppid), 'mono');
    add(t('Command line'), p.cmdline, 'block');
  }
  const n = ev.network;
  if (n) {
    const src = endpoint(n.src_ip, n.src_port);
    const dst = endpoint(n.dst_ip, n.dst_port);
    add(t('Connection'), src || dst ? `${src ?? '—'} → ${dst ?? '—'}${n.protocol ? ` (${n.protocol})` : ''}` : null, 'mono');
    add(t('DNS name'), n.dns_query ?? n.dst_host, 'mono');
  }
  const f = ev.file;
  if (f) {
    add(t('File'), f.old_path ? `${f.old_path} → ${f.path}` : f.path, 'mono');
  }
  const a = ev.auth;
  if (a) {
    add(t('Signed in as'), a.user ? `${a.domain ? `${a.domain}\\` : ''}${a.user}` : null, 'mono');
    add(tc('address', 'From'), a.src_ip ? endpoint(a.src_ip, a.src_port) : a.src_host, 'mono');
    add(t('Reason'), a.reason);
    add(t('Command'), a.command, 'block');
  }
  const s = ev.service;
  if (s) add(t('Service'), [s.name, serviceState(s)].filter(Boolean).join(' · '), 'mono');
  const r = ev.registry;
  if (r) add(t('Registry key'), r.value_name ? `${r.key} \\ ${r.value_name}` : r.key, 'mono');
  if (ev.outcome && ev.outcome !== 'unknown') add(t('Outcome'), ev.outcome === 'failure' ? t('Failed') : ev.outcome === 'success' ? t('Succeeded') : humanize(ev.outcome));
  add(t('Reported by'), ev.module, 'mono');
  return out;
}

const MODULE_LABEL: Record<string, string> = {
  'windows.eventlog': t('Windows event log'),
  'windows.scheduled_tasks': t('Windows scheduled tasks'),
  'windows.accounts': t('Windows accounts'),
  'linux.journald': t('systemd journal'),
  'linux.syslog': t('Syslog'),
  'linux.auth': t('Linux sign-in log'),
  'linux.auditd': t('Linux audit'),
  'linux.cron': t('Cron jobs'),
  'linux.kernel': t('Kernel log'),
  'agent.logfile': t('Log file'),
};

/** A collector id as words: "windows.eventlog" becomes "Windows event log". Unknown ids read as capitalised words. */
export function moduleLabel(id: string): string {
  const known = MODULE_LABEL[id];
  if (known) return known;
  const txt = id.replace(/[_.-]+/g, ' ').trim();
  return txt ? txt.charAt(0).toUpperCase() + txt.slice(1) : id;
}
