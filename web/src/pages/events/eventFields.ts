// Pure helpers that read normalized values from a row of GET /events.
// Rows carry projected columns and (usually) the full event in `data`;
// the full event wins, the projected columns are the fallback.

import type { EventRow, IliosEvent, Severity } from '../../api/types';
import { humanize } from '../../lib/format';
import { normalizeSeverity } from '../../lib/severity';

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
  logs: 'Logs',
  processes: 'Processes',
  network: 'Network',
  files: 'Files',
  databases: 'Databases',
  applications: 'Applications',
};

/** Lower-case noun used in sentences: "No database events in the last 24 hours". */
export const VIEW_NOUN: Record<ExplorerView, string> = {
  logs: 'log',
  processes: 'process',
  network: 'network',
  files: 'file',
  databases: 'database',
  applications: 'application',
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
  action: 'Action',
  user: 'User',
  host: 'Host',
  process: 'Process',
  ip: 'IP address',
  path: 'Path',
  module: 'Module',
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

/** "the last 24 hours" / "the selected time range" for sentences. */
export function rangePhrase(range: string, customFrom?: string): string {
  if (customFrom) return 'the selected time range';
  const m = /^(\d+)([mhd])$/.exec(range);
  if (!m) return 'the selected time range';
  const n = Number(m[1]);
  const unit = m[2] === 'm' ? 'minute' : m[2] === 'h' ? 'hour' : 'day';
  return n === 1 ? `the last ${unit}` : `the last ${n} ${unit}s`;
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
  return action.startsWith('file_') ? action.slice(5).replace(/_/g, ' ') : action.replace(/_/g, ' ');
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
  return a.startsWith('db_') ? a.slice(3).replace(/_/g, ' ') : a.replace(/_/g, ' ');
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
    const t = Date.parse(r.ts);
    if (Number.isFinite(t) && t > bestMs) {
      bestMs = t;
      best = r.ts;
    }
  }
  return best;
}
