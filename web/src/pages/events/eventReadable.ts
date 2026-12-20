// Words for events: the readable sentence of a row, friendly names for the normalized actions of
// EVENT_VOCABULARY.md, and the "key facts" of an event in the order a person reads them
// (when · where · who · what). Pure; nothing here fetches.

import type { EventRow, IliosEvent } from '../../api/types';
import { humanize } from '../../lib/format';

/** Friendly singular label per action (the raw `action` id stays available as a tooltip / small text). */
export const ACTION_LABEL: Record<string, string> = {
  process_start: 'Process started',
  process_stop: 'Process ended',
  privilege_change: 'Privileges changed',
  script_execution: 'Script ran',
  shell_execution: 'Shell started',
  shell_stop: 'Shell ended',
  shell_provider_start: 'Shell provider started',
  process_crash: 'Process crashed',
  file_create: 'File created',
  file_modify: 'File changed',
  file_delete: 'File deleted',
  file_rename: 'File renamed',
  file_permission_change: 'File permissions changed',
  integrity_violation: 'File differs from its baseline',
  connection_open: 'Connection opened',
  connection_close: 'Connection closed',
  listen_start: 'Started listening',
  listen_stop: 'Stopped listening',
  dns_query: 'DNS lookup',
  firewall_allow: 'Firewall allowed',
  firewall_block: 'Firewall blocked',
  firewall_rule_change: 'Firewall rule changed',
  login_success: 'Signed in',
  login_failed: 'Sign-in failed',
  logout: 'Signed out',
  sudo: 'Ran a command as another user',
  privilege_escalation: 'Escalated privileges',
  session_open: 'Session opened',
  session_close: 'Session closed',
  account_locked: 'Account locked',
  user_create: 'User created',
  user_delete: 'User deleted',
  user_modify: 'User changed',
  group_create: 'Group created',
  group_delete: 'Group deleted',
  group_member_add: 'Added to a group',
  group_member_remove: 'Removed from a group',
  password_change: 'Password changed',
  service_start: 'Service started',
  service_stop: 'Service stopped',
  service_failed: 'Service failed',
  service_install: 'Service installed',
  service_delete: 'Service removed',
  service_config_change: 'Service reconfigured',
  task_create: 'Scheduled task created',
  task_modify: 'Scheduled task changed',
  task_delete: 'Scheduled task deleted',
  task_run: 'Scheduled task ran',
  registry_set: 'Registry value set',
  registry_delete: 'Registry value deleted',
  registry_key_create: 'Registry key created',
  db_login_failed: 'Database sign-in failed',
  db_user_create: 'Database user created',
  db_user_delete: 'Database user deleted',
  db_permission_change: 'Database permissions changed',
  db_schema_change: 'Database schema changed',
  db_admin_operation: 'Database admin operation',
  db_bulk_read: 'Bulk read from a database',
  db_query: 'Database query',
  health_ok: 'Health check passed',
  health_failed: 'Health check failed',
  api_unavailable: 'API unavailable',
  app_restart: 'Application restarted',
  app_error: 'Application error',
  performance_anomaly: 'Performance anomaly',
};

/** Plural noun phrase per action, for sentences such as "mostly process starts". */
export const ACTION_PLURAL: Record<string, string> = {
  process_start: 'process starts',
  process_stop: 'process exits',
  privilege_change: 'privilege changes',
  script_execution: 'script runs',
  shell_execution: 'shell starts',
  shell_stop: 'shell exits',
  file_create: 'file creations',
  file_modify: 'file changes',
  file_delete: 'file deletions',
  file_rename: 'file renames',
  file_permission_change: 'permission changes',
  integrity_violation: 'integrity violations',
  connection_open: 'new connections',
  connection_close: 'closed connections',
  listen_start: 'new listeners',
  listen_stop: 'closed listeners',
  dns_query: 'DNS lookups',
  firewall_allow: 'firewall allows',
  firewall_block: 'firewall blocks',
  login_success: 'successful sign-ins',
  login_failed: 'failed sign-ins',
  logout: 'sign-outs',
  account_locked: 'locked accounts',
  log_record: 'log records',
  app_error: 'application errors',
  auth_failure: 'authentication failures',
  app_restart: 'application restarts',
  user_create: 'new users',
  user_modify: 'user changes',
  password_change: 'password changes',
  sudo: 'sudo commands',
  session_open: 'opened sessions',
  session_close: 'closed sessions',
  service_start: 'service starts',
  service_stop: 'service stops',
  service_failed: 'service failures',
  service_install: 'new services',
  task_create: 'new scheduled tasks',
  task_run: 'scheduled task runs',
  registry_set: 'registry changes',
  db_query: 'database queries',
  db_login_failed: 'failed database sign-ins',
  health_ok: 'passed health checks',
  health_failed: 'failed health checks',
};

export function actionLabel(action: string): string {
  return ACTION_LABEL[action] ?? humanize(action);
}

export function actionPlural(action: string): string {
  return ACTION_PLURAL[action] ?? `${humanize(action).toLowerCase()} events`;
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

const endpoint = (ip?: string | null, port?: number | null) => (ip ? `${ip}${port != null ? `:${port}` : ''}` : null);

/**
 * The few facts that matter, in reading order: when, where, who, then what the event is about
 * (process / connection / file / sign-in / service / registry key). Everything else is in the full field list.
 */
export function keyFacts(ev: IliosEvent, row?: Pick<EventRow, 'agent_name' | 'system_name'>): Fact[] {
  const out: Fact[] = [];
  const add = (label: string, value: string | null | undefined, kind: FactKind = 'text') => {
    if (value !== null && value !== undefined && value !== '') out.push({ label, value, kind });
  };
  add('When', ev.ts, 'time');
  const where = [ev.host, row?.system_name ? `system ${row.system_name}` : null].filter(Boolean).join(' · ');
  add('Where', where, 'text');
  add('Who', ev.actor?.user ?? ev.process?.user ?? ev.auth?.user ?? null, 'mono');
  const p = ev.process;
  if (p) {
    add('Process', p.name ? `${p.name}${p.pid != null ? ` (pid ${p.pid})` : ''}` : p.pid != null ? `pid ${p.pid}` : null, 'mono');
    add('Started by', p.parent_name ? `${p.parent_name}${p.ppid != null ? ` (pid ${p.ppid})` : ''}` : p.ppid != null ? `pid ${p.ppid}` : null, 'mono');
    add('Command line', p.cmdline, 'block');
  }
  const n = ev.network;
  if (n) {
    const src = endpoint(n.src_ip, n.src_port);
    const dst = endpoint(n.dst_ip, n.dst_port);
    add('Connection', src || dst ? `${src ?? '—'} → ${dst ?? '—'}${n.protocol ? ` (${n.protocol})` : ''}` : null, 'mono');
    add('DNS name', n.dns_query ?? n.dst_host, 'mono');
  }
  const f = ev.file;
  if (f) {
    add('File', f.old_path ? `${f.old_path} → ${f.path}` : f.path, 'mono');
  }
  const a = ev.auth;
  if (a) {
    add('Signed in as', a.user ? `${a.domain ? `${a.domain}\\` : ''}${a.user}` : null, 'mono');
    add('From', a.src_ip ? endpoint(a.src_ip, a.src_port) : a.src_host, 'mono');
    add('Reason', a.reason);
    add('Command', a.command, 'block');
  }
  const s = ev.service;
  if (s) add('Service', `${s.name}${s.state ? ` · ${s.previous_state ? `${s.previous_state} → ` : ''}${s.state}` : ''}`, 'mono');
  const r = ev.registry;
  if (r) add('Registry key', r.value_name ? `${r.key} \\ ${r.value_name}` : r.key, 'mono');
  if (ev.outcome && ev.outcome !== 'unknown') add('Outcome', ev.outcome === 'failure' ? 'Failed' : ev.outcome === 'success' ? 'Succeeded' : humanize(ev.outcome));
  add('Reported by', ev.module, 'mono');
  return out;
}

const MODULE_LABEL: Record<string, string> = {
  'windows.eventlog': 'Windows event log',
  'windows.scheduled_tasks': 'Windows scheduled tasks',
  'windows.accounts': 'Windows accounts',
  'linux.journald': 'systemd journal',
  'linux.syslog': 'Syslog',
  'linux.auth': 'Linux sign-in log',
  'linux.auditd': 'Linux audit',
  'linux.cron': 'Cron jobs',
  'linux.kernel': 'Kernel log',
  'agent.logfile': 'Log file',
};

/** A collector id as words: "windows.eventlog" becomes "Windows event log". Unknown ids read as capitalised words. */
export function moduleLabel(id: string): string {
  const known = MODULE_LABEL[id];
  if (known) return known;
  const t = id.replace(/[_.-]+/g, ' ').trim();
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : id;
}
