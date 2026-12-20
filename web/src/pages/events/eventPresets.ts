// Quick questions: named starting points for people who do not know the event vocabulary. Each one is a view
// plus filters the API really supports (`action`, `process`, `q`, `severity_min`, `module`: REST.md "Events",
// action ids from docs/architecture/EVENT_VOCABULARY.md sections 5.x). Nothing here needs a new endpoint.
//
// Not expressible with today's filters (so not offered): "outbound connections to rare ports" (there is no
// port or direction filter and no "rare" aggregate), and "encoded PowerShell" can only be approximated by a
// substring of the command line.

import { VIEW_PATH, type ExplorerView } from './eventFields';

export interface Preset {
  id: string;
  label: string;
  /** One sentence for the tooltip: what is being asked. */
  help: string;
  /** What the events are, in plural, for sentences: "No account or group changes in the last 24 hours." */
  subject: string;
  view: ExplorerView;
  /** URL filters of the explorer this question sets (every other view-specific filter is cleared). */
  filters: Partial<Record<'action' | 'process' | 'q' | 'severity_min' | 'module' | 'user', string>>;
}

export const PRESETS: readonly Preset[] = [
  {
    id: 'failed-signins',
    subject: 'failed sign-ins',
    label: 'Failed sign-ins',
    help: 'Logons that were refused, locked accounts and PAM failures (login_failed, auth_failure, account_locked).',
    view: 'logs',
    filters: { action: 'login_failed,auth_failure,account_locked' },
  },
  {
    id: 'admin-actions',
    subject: 'sudo or privilege-escalation events',
    label: 'Privilege use',
    help: 'sudo, su to root, pkexec and other privilege escalations.',
    view: 'logs',
    filters: { action: 'sudo,privilege_escalation' },
  },
  {
    id: 'accounts',
    subject: 'account or group changes',
    label: 'Account and group changes',
    help: 'Users or groups created, deleted or modified, members added to groups, password changes.',
    view: 'logs',
    filters: { action: 'user_create,user_delete,user_modify,group_create,group_delete,group_member_add,group_member_remove,password_change' },
  },
  {
    id: 'persistence',
    subject: 'new services or scheduled tasks',
    label: 'New services and scheduled tasks',
    help: 'Services installed and scheduled tasks created: a common way to stay on a machine after a reboot.',
    view: 'logs',
    filters: { action: 'service_install,task_create' },
  },
  {
    id: 'encoded-powershell',
    subject: 'PowerShell starts with encoded commands',
    label: 'PowerShell with encoded commands',
    help: 'powershell.exe started with “-enc” (-EncodedCommand) in its command line.',
    view: 'processes',
    filters: { process: 'powershell.exe', q: '-enc' },
  },
  {
    id: 'privilege-change',
    subject: 'privilege changes',
    label: 'Processes that changed privileges',
    help: 'A process switched its effective user (setuid, sudo, su).',
    view: 'processes',
    filters: { action: 'privilege_change' },
  },
  {
    id: 'blocked',
    subject: 'blocked connections',
    label: 'Connections the firewall blocked',
    help: 'Traffic dropped or rejected by a firewall rule.',
    view: 'network',
    filters: { action: 'firewall_block' },
  },
  {
    id: 'listeners',
    subject: 'new listening ports',
    label: 'New listening ports',
    help: 'A program started waiting for incoming connections.',
    view: 'network',
    filters: { action: 'listen_start' },
  },
  {
    id: 'watched-files',
    subject: 'changes to watched files',
    label: 'Changes to watched files',
    help: 'Files whose content or permissions changed, were deleted, or no longer match their baseline.',
    view: 'files',
    filters: { action: 'integrity_violation,file_modify,file_delete,file_permission_change' },
  },
  {
    id: 'db-failed-logins',
    subject: 'failed database sign-ins',
    label: 'Failed database sign-ins',
    help: 'Someone failed to log in to a monitored database.',
    view: 'databases',
    filters: { action: 'db_login_failed' },
  },
  {
    id: 'db-schema',
    subject: 'database permission or schema changes',
    label: 'Database permission and schema changes',
    help: 'Grants, new or removed database users and schema (DDL) changes.',
    view: 'databases',
    filters: { action: 'db_permission_change,db_schema_change,db_user_create,db_user_delete' },
  },
  {
    id: 'app-failing',
    subject: 'failed application health checks',
    label: 'Applications that stopped answering',
    help: 'Health checks that failed or an API that became unavailable.',
    view: 'applications',
    filters: { action: 'health_failed,api_unavailable' },
  },
];

const VIEW_KEYS = ['action', 'process', 'q', 'severity_min', 'module', 'user', 'host', 'ip', 'path'] as const;

/** Questions for one view (shown first) followed by the other views' questions. */
export function presetsFor(view: ExplorerView): { here: Preset[]; elsewhere: Preset[] } {
  return { here: PRESETS.filter((p) => p.view === view), elsewhere: PRESETS.filter((p) => p.view !== view) };
}

/**
 * The link of a question: the view's path, the filters the user keeps when switching views (range, system, …)
 * and the filters of the question. `common` is the query string already reduced by `carryCommonFilters`.
 */
export function presetHref(p: Preset, common: string): string {
  const sp = new URLSearchParams(common.startsWith('?') ? common.slice(1) : common);
  for (const [k, v] of Object.entries(p.filters)) if (v) sp.set(k, v);
  const s = sp.toString();
  return `${VIEW_PATH[p.view]}${s ? `?${s}` : ''}`;
}

/** Whether the current URL state is exactly this question (same view, same values for the question's keys, nothing else narrowing). */
export function presetActive(p: Preset, view: ExplorerView, f: Record<string, string>): boolean {
  if (p.view !== view) return false;
  for (const k of VIEW_KEYS) {
    const want = p.filters[k as keyof Preset['filters']] ?? '';
    if ((f[k] ?? '') !== want) return false;
  }
  return true;
}

/** The question whose action list is exactly this one (any order), if any: the sentence then names the question. */
export function presetForActions(actions: readonly string[]): Preset | null {
  if (actions.length === 0) return null;
  const key = [...actions].sort().join(',');
  return PRESETS.find((p) => p.filters.action && [...p.filters.action.split(',')].sort().join(',') === key) ?? null;
}
