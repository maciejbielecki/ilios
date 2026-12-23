// Pure helpers that read normalized values from a row of GET /events.
// Rows carry projected columns and (usually) the full event in `data`;
// the full event wins, the projected columns are the fallback.

import type { EventRow, IliosEvent, Severity } from '../../api/types';
import { humanize } from '../../lib/format';
import { normalizeSeverity } from '../../lib/severity';
import { t, tc, tid, tn } from '../../i18n';

export type ExplorerView = 'network' | 'processes' | 'files' | 'databases' | 'applications' | 'logs';

/** `category` query parameter per explorer view (REST.md "Events and telemetry"). */
export const VIEW_CATEGORIES: Record<ExplorerView, string> = {
  network: 'network',
  processes: 'process',
  files: 'file',
  databases: 'database',
  applications: 'application',
  logs: 'log,kernel,service,scheduled_task,registry,authentication,account,configuration,malware,container,agent',
};

/** Fields offered in the top-N side panels, per view (values of `/events/top?field=`). */
export const VIEW_TOP_FIELDS: Record<ExplorerView, string[]> = {
  network: ['dst_ip', 'src_ip', 'process_name', 'host'],
  processes: ['process_name', 'actor_user', 'host', 'action'],
  files: ['file_path', 'process_name', 'action', 'host'],
  databases: ['action', 'actor_user', 'host', 'module'],
  applications: ['action', 'module', 'host'],
  logs: ['action', 'module', 'host', 'actor_user'],
};

/** Which URL filter a top-N field maps to when a value is clicked. */
export const TOP_FIELD_FILTER: Record<string, string> = {
  process_name: 'process',
  dst_ip: 'ip',
  src_ip: 'ip',
  file_path: 'path',
  actor_user: 'user',
  action: 'action',
  module: 'module',
  host: 'host',
};

/** Tab order of the explorer: how often an administrator needs each view ("Logs" is the general one). */
export const VIEW_ORDER: ExplorerView[] = ['logs', 'processes', 'network', 'files', 'databases', 'applications'];

export const VIEW_PATH: Record<ExplorerView, string> = {
  logs: '/logs',
  processes: '/processes',
  network: '/network',
  files: '/files',
  databases: '/databases',
  applications: '/applications',
};

export const VIEW_LABEL: Record<ExplorerView, string> = {
  logs: t('Logs'),
  processes: t('Processes'),
  network: t('Network'),
  files: t('Files'),
  databases: t('Databases'),
  applications: t('Applications'),
};

/** The events of a view in the sentences about them. */
export interface ViewWords {
  /** "process events" */
  events: string;
  /** "12 process events" */
  count: (n: number) => string;
  /** "No process events" */
  none: string;
  /** "No process events in the last 24 hours." */
  noneWhen: (when: string) => string;
  noneMatching: (when: string) => string;
  /** Actions whose name only repeats what the view is about: "mostly process starts" says nothing about process events. */
  saidBy: readonly string[];
}

export const VIEW_WORDS: Record<ExplorerView, ViewWords> = {
  logs: {
    events: t('log events'),
    count: (n) => tn(n, '{n} log event', '{n} log events'),
    none: t('No log events'),
    noneWhen: (when) => t('No log events {when}.', { when }),
    noneMatching: (when) => t('No log events match these filters {when}.', { when }),
    saidBy: ['log_record'],
  },
  processes: {
    events: t('process events'),
    count: (n) => tn(n, '{n} process event', '{n} process events'),
    none: t('No process events'),
    noneWhen: (when) => t('No process events {when}.', { when }),
    noneMatching: (when) => t('No process events match these filters {when}.', { when }),
    saidBy: ['process_start', 'process_stop', 'process_crash'],
  },
  network: {
    events: t('network events'),
    count: (n) => tn(n, '{n} network event', '{n} network events'),
    none: t('No network events'),
    noneWhen: (when) => t('No network events {when}.', { when }),
    noneMatching: (when) => t('No network events match these filters {when}.', { when }),
    saidBy: [],
  },
  files: {
    events: t('file events'),
    count: (n) => tn(n, '{n} file event', '{n} file events'),
    none: t('No file events'),
    noneWhen: (when) => t('No file events {when}.', { when }),
    noneMatching: (when) => t('No file events match these filters {when}.', { when }),
    saidBy: ['file_create', 'file_modify', 'file_delete', 'file_rename'],
  },
  databases: {
    events: t('database events'),
    count: (n) => tn(n, '{n} database event', '{n} database events'),
    none: t('No database events'),
    noneWhen: (when) => t('No database events {when}.', { when }),
    noneMatching: (when) => t('No database events match these filters {when}.', { when }),
    saidBy: ['db_query', 'db_login_failed'],
  },
  applications: {
    events: t('application events'),
    count: (n) => tn(n, '{n} application event', '{n} application events'),
    none: t('No application events'),
    noneWhen: (when) => t('No application events {when}.', { when }),
    noneMatching: (when) => t('No application events match these filters {when}.', { when }),
    saidBy: ['app_error', 'app_restart'],
  },
};

/** URL parameters that apply to every view; switching tabs carries them over. */
export const COMMON_FILTER_KEYS = ['range', 'from', 'to', 'system', 'agent', 'os', 'severity_min', 'q'] as const;

/** `?range=7d&system=…` with only the filters that make sense in every view ('' when none are set). */
export function carryCommonFilters(search: string | URLSearchParams): string {
  const from = typeof search === 'string' ? new URLSearchParams(search) : search;
  const out = new URLSearchParams();
  for (const k of COMMON_FILTER_KEYS) {
    const v = from.get(k);
    if (v) out.set(k, v);
  }
  const s = out.toString();
  return s ? `?${s}` : '';
}

/** Human label of a facet filter chip: `process` + `powershell` → "Process: powershell". */
export const FILTER_CHIP_LABEL: Record<string, string> = {
  action: tc('event', 'Action'),
  user: t('User'),
  host: t('Host'),
  process: t('Process'),
  ip: t('IP address'),
  path: t('Path'),
  module: t('Module'),
};

export function filterChipText(key: string, value: string): string {
  return `${FILTER_CHIP_LABEL[key] ?? humanize(key)}: ${value}`;
}

/**
 * Collector modules that feed each view (EVENT_VOCABULARY.md section 6.1, module ids from
 * the collector crates). A view is empty-by-configuration when all of its known modules are off.
 */
export const VIEW_MODULES: Record<ExplorerView, string[]> = {
  processes: ['linux.process', 'windows.process'],
  network: ['linux.network', 'windows.network', 'windows.firewall'],
  files: ['agent.fim', 'linux.filesystem', 'windows.filesystem'],
  databases: ['agent.database'],
  applications: ['agent.healthcheck', 'agent.logfile'],
  logs: ['windows.eventlog', 'linux.journald', 'linux.syslog', 'linux.auth', 'agent.logfile'],
};

/** "in the last 24 hours" / "in the selected time range" for sentences. */
export function rangePhrase(range: string, customFrom?: string): string {
  const m = customFrom ? null : /^(\d+)([mhd])$/.exec(range);
  if (!m) return t('in the selected time range');
  const n = Number(m[1]);
  if (m[2] === 'm') return n === 1 ? t('in the last minute') : tn(n, 'in the last {n} minute', 'in the last {n} minutes');
  if (m[2] === 'h') return n === 1 ? t('in the last hour') : tn(n, 'in the last {n} hour', 'in the last {n} hours');
  return n === 1 ? t('in the last day') : tn(n, 'in the last {n} day', 'in the last {n} days');
}

/** The full event of a row, or a minimal one synthesized from projected columns. */
export function fullEvent(row: EventRow): IliosEvent {
  if (row.data && typeof row.data === 'object') return row.data;
  return {
    id: row.id,
    ts: row.ts,
    observed_at: row.ts,
    agent_id: row.agent_id,
    system_id: row.system_id,
    os: row.os,
    host: row.host,
    module: row.module,
    category: row.category,
    action: row.action,
    outcome: row.outcome,
    severity: normalizeSeverity(row.severity),
    message: row.message,
    actor: row.actor_user ? { user: row.actor_user } : undefined,
    process: row.process_name || row.process_pid != null ? { name: row.process_name ?? undefined, pid: row.process_pid ?? undefined } : undefined,
    file: row.file_path ? { path: row.file_path } : undefined,
    network:
      row.src_ip || row.dst_ip || row.dst_port != null
        ? { src_ip: row.src_ip ?? undefined, dst_ip: row.dst_ip ?? undefined, dst_port: row.dst_port ?? undefined }
        : undefined,
  };
}

export function rowSeverity(row: EventRow): Severity {
  return normalizeSeverity(row.data?.severity ?? row.severity);
}

export function rowUser(row: EventRow): string | null {
  const d = row.data;
  return d?.actor?.user ?? d?.process?.user ?? d?.auth?.user ?? row.actor_user ?? null;
}

export function rowProcess(row: EventRow): {
  name: string | null;
  pid: number | null;
  parent: string | null;
  ppid: number | null;
  cmdline: string | null;
  user: string | null;
} {
  const p = row.data?.process;
  return {
    name: p?.name ?? (p?.exe ? basename(p.exe) : null) ?? row.process_name ?? null,
    pid: p?.pid ?? row.process_pid ?? null,
    parent: p?.parent_name ?? (p?.parent_exe ? basename(p.parent_exe) : null),
    ppid: p?.ppid ?? null,
    cmdline: p?.cmdline ?? null,
    user: p?.user ?? row.data?.actor?.user ?? row.actor_user ?? null,
  };
}

export function rowNetwork(row: EventRow): {
  src: string | null;
  srcPort: number | null;
  dst: string | null;
  dstPort: number | null;
  dstHost: string | null;
  protocol: string | null;
  direction: string | null;
  dns: string | null;
} {
  const n = row.data?.network;
  return {
    src: n?.src_ip ?? row.src_ip ?? null,
    srcPort: n?.src_port ?? null,
    dst: n?.dst_ip ?? row.dst_ip ?? null,
    dstPort: n?.dst_port ?? row.dst_port ?? null,
    dstHost: n?.dst_host ?? null,
    protocol: n?.protocol ?? null,
    direction: n?.direction ?? null,
    dns: n?.dns_query ?? null,
  };
}

export function rowFile(row: EventRow): {
  path: string | null;
  oldPath: string | null;
  sha256: string | null;
  size: number | null;
  owner: string | null;
  mode: string | null;
  oldMode: string | null;
} {
  const f = row.data?.file;
  return {
    path: f?.path ?? row.file_path ?? null,
    oldPath: f?.old_path ?? null,
    sha256: f?.sha256 ?? null,
    size: f?.size ?? null,
    owner: f?.owner ?? null,
    mode: f?.mode ?? null,
    oldMode: f?.old_mode ?? null,
  };
}

/** Change type of a file event, e.g. `file_modify` → `modify`. */
export function fileChange(action: string): string {
  return tid(`change.${action}`, action.replace(/^file_/, '').replace(/_/g, ' '));
}

/** First present string-ish value among `fields` keys (case-insensitive). */
export function fieldValue(row: EventRow, ...keys: string[]): string | null {
  const f = row.data?.fields;
  if (!f) return null;
  const lower = new Map(Object.entries(f).map(([k, v]) => [k.toLowerCase(), v]));
  for (const k of keys) {
    const v = lower.get(k.toLowerCase());
    if (v === undefined || v === null || v === '') continue;
    return typeof v === 'object' ? JSON.stringify(v) : String(v);
  }
  return null;
}

/** Statement class of a database event: from fields, else derived from the action. */
export function dbStatementClass(row: EventRow): string {
  const explicit = fieldValue(row, 'statement_class', 'statement_type', 'command', 'operation');
  if (explicit) return explicit;
  const a = row.data?.action ?? row.action;
  return tid(`change.${a}`, a.replace(/^db_/, '').replace(/_/g, ' '));
}

/** Health/check state of an application event. */
export function appCheckState(row: EventRow): 'ok' | 'failed' | 'restart' | 'error' | 'degraded' | 'unknown' {
  const a = row.data?.action ?? row.action;
  if (a === 'health_ok') return 'ok';
  if (a === 'health_failed' || a === 'api_unavailable') return 'failed';
  if (a === 'app_restart') return 'restart';
  if (a === 'app_error') return 'error';
  if (a === 'performance_anomaly') return 'degraded';
  const o = row.data?.outcome ?? row.outcome;
  if (o === 'success') return 'ok';
  if (o === 'failure') return 'failed';
  return 'unknown';
}

/** "kind/name#code" label of the native source, e.g. `eventlog/Security#4625`. */
export function sourceLabel(row: EventRow): string | null {
  const s = row.data?.source;
  if (!s) return null;
  let out = s.kind;
  if (s.name) out += `/${s.name}`;
  if (s.code) out += `#${s.code}`;
  return out;
}

export function basename(p: string): string {
  const parts = p.split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

/** Milliseconds for a range token such as `15m`, `24h`, `7d`. */
export function rangeMs(range: string): number | null {
  const m = /^(\d+)([mhd])$/.exec(range);
  if (!m) return null;
  const n = Number(m[1]);
  return n * (m[2] === 'm' ? 60_000 : m[2] === 'h' ? 3_600_000 : 86_400_000);
}

/** Merge newly fetched rows in front of existing ones, dropping duplicates by id. */
export function mergeNewRows(incoming: readonly EventRow[], existing: readonly EventRow[], cap = 2000): { rows: EventRow[]; added: string[] } {
  const seen = new Set(existing.map((r) => r.id));
  const fresh = incoming.filter((r) => !seen.has(r.id));
  const dedup: EventRow[] = [];
  const ids = new Set<string>();
  for (const r of fresh) {
    if (ids.has(r.id)) continue;
    ids.add(r.id);
    dedup.push(r);
  }
  return { rows: [...dedup, ...existing].slice(0, cap), added: dedup.map((r) => r.id) };
}

/** Newest timestamp among rows (ISO), or null. */
export function newestTs(rows: readonly EventRow[]): string | null {
  let best: string | null = null;
  let bestMs = -Infinity;
  for (const r of rows) {
    const ms = Date.parse(r.ts);
    if (Number.isFinite(ms) && ms > bestMs) {
      bestMs = ms;
      best = r.ts;
    }
  }
  return best;
}
