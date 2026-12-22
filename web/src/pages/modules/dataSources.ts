// Which data sources (agent modules) feed which kinds of events, and how well a kind of event is covered.
//
// The mapping is the "Per-module summary" table of docs/architecture/EVENT_VOCABULARY.md (section 6.1), not
// something the API returns: module ids that the connected server does not know are simply ignored, and a
// category without a collector (malware, vulnerability) is reported as "unknown", never guessed.
// Coverage is computed from what the module catalog already carries (`health_summary`, the server's verdict
// counts per agent and OS) and the agents list; it needs no request of its own.

import type { Agent, ModuleCatalogEntry, ModuleHealthCounts, OsFamily } from '../../api/types';
import { hostAgents } from '../agents/agentGroups';
import { t, tid, tn } from '../../i18n';

/** The name of a built-in module in the language of the console; a plugin keeps the name it brings along. */
export const moduleName = (id: string, name: string | null | undefined): string => tid(`module.${id}`, name || id);

/** Event category → the modules whose events can carry it (an event of that kind needs any one of them). */
export const CATEGORY_MODULES: Readonly<Record<string, readonly string[]>> = {
  process: ['linux.process', 'windows.process', 'linux.auditd'],
  file: ['agent.fim', 'linux.filesystem', 'windows.filesystem', 'linux.auditd'],
  network: ['linux.network', 'windows.network', 'windows.firewall', 'linux.auditd'],
  authentication: ['linux.auth', 'linux.journald', 'linux.auditd', 'windows.eventlog'],
  account: ['windows.accounts', 'windows.eventlog', 'linux.auth', 'linux.journald', 'linux.security_config'],
  service: ['linux.systemd', 'linux.journald', 'windows.services'],
  scheduled_task: ['linux.cron', 'windows.scheduled_tasks'],
  registry: ['windows.registry'],
  database: ['agent.database'],
  // agent.metrics only emits `performance_anomaly` here (EVENT_VOCABULARY §6.1); rules on application events read health checks and log files
  application: ['agent.healthcheck', 'agent.logfile'],
  log: ['agent.logfile', 'linux.journald', 'linux.syslog', 'windows.eventlog', 'linux.kernel'],
  metric: ['agent.metrics', 'agent.healthcheck'],
  container: ['linux.containers'],
  kernel: ['linux.kernel', 'linux.auditd'],
  configuration: ['windows.defender', 'windows.firewall', 'windows.powershell', 'agent.config_drift', 'agent.secrets', 'linux.security_config'],
  inventory: ['linux.packages', 'windows.software'],
};

/** Plain words for a kind of event: "process events". */
export const CATEGORY_LABEL: Readonly<Record<string, string>> = {
  process: t('process events'),
  file: t('file events'),
  network: t('network events'),
  authentication: t('sign-in events'),
  account: t('account events'),
  service: t('service events'),
  scheduled_task: t('scheduled-task events'),
  registry: t('registry events'),
  database: t('database events'),
  application: t('application events'),
  log: t('log events'),
  metric: t('metric events'),
  container: t('container events'),
  kernel: t('kernel events'),
  configuration: t('configuration events'),
  inventory: t('software inventory events'),
  malware: t('malware events'),
  vulnerability: t('vulnerability findings'),
  agent: t('agent events'),
};

/** The page of the event explorer that shows events of a kind, when it has one. */
export const CATEGORY_PAGE: Readonly<Record<string, string>> = {
  process: '/processes',
  network: '/network',
  file: '/files',
  database: '/databases',
  application: '/applications',
  log: '/logs',
};

export const categoryLabel = (c: string): string => CATEGORY_LABEL[c] ?? t('{kind} events', { kind: c.replace(/_/g, ' ') });

/** Kinds of events a module produces (the inverse of `CATEGORY_MODULES`), in the order of the table above. */
export function categoriesOfModule(moduleId: string): string[] {
  return Object.entries(CATEGORY_MODULES)
    .filter(([, ids]) => ids.includes(moduleId))
    .map(([c]) => c);
}

/** Module ids that can feed `category` on a host of `os` (platform modules of the other OS are left out). */
export function modulesForCategory(category: string, os: OsFamily | null = null): string[] {
  const ids = CATEGORY_MODULES[category] ?? [];
  if (!os) return [...ids];
  const other = os === 'windows' ? 'linux.' : 'windows.';
  return ids.filter((id) => !id.startsWith(other));
}

function entryId(e: ModuleCatalogEntry): string {
  return e.manifest?.id ?? e.id ?? '';
}

function entryName(e: ModuleCatalogEntry): string {
  return moduleName(entryId(e), e.manifest?.name ?? e.name);
}

/** One agent per host that counts: a computer enrolled twice is one host (see `computersOf`). */
export const liveAgents = (agents: readonly Agent[]): Agent[] => hostAgents(agents);

export type CoverageVerdict =
  /** Every host of the relevant OS has a working source. */
  | 'all'
  /** Some hosts have one, some do not. */
  | 'some'
  /** No host has one. */
  | 'none'
  /** The rule is limited to an OS of which no host is enrolled. */
  | 'no-host'
  /** The catalog says nothing that can prove it (no verdict counts, no mapping, no hosts). */
  | 'unknown';

/** What one module does on the hosts the rule applies to (counts of hosts, from the server's verdicts). */
export interface ModuleReach {
  id: string;
  name: string;
  hosts: number;
  working: number;
  failing: number;
  off: number;
}

export interface CategoryCoverage {
  category: string;
  label: string;
  verdict: CoverageVerdict;
  /** Hosts the rule can apply to (its OS, else every host). */
  hosts: number;
  /** Hosts with a working source (a lower bound when several modules can feed the kind: the best single module). */
  covered: number;
  /** The modules (known to this server) that can feed it, with the name the catalog gives them. */
  modules: { id: string; name: string }[];
  /** What each of those modules does on these hosts. */
  reach: ModuleReach[];
  /** The OS the rule is limited to, when there is no host of it. */
  missingOs: OsFamily | null;
  perOs: { os: OsFamily; hosts: number; covered: number }[];
}

const usable = (c: ModuleHealthCounts | undefined): number => (c ? c.working + c.limited : 0);

export function categoryCoverage(category: string, os: OsFamily | null, catalog: readonly ModuleCatalogEntry[], agents: readonly Agent[]): CategoryCoverage {
  const hostsAll = liveAgents(agents);
  const oses: OsFamily[] = os ? [os] : ['windows', 'linux'];
  const wanted = new Set(modulesForCategory(category, os));
  const known = catalog.filter((e) => wanted.has(entryId(e)));
  const modules = known.map((e) => ({ id: entryId(e), name: entryName(e) }));
  const perOs: CategoryCoverage['perOs'] = [];
  const reach = new Map<string, ModuleReach>(modules.map((m) => [m.id, { ...m, hosts: 0, working: 0, failing: 0, off: 0 }]));
  let provable = known.length > 0;
  for (const o of oses) {
    const hosts = hostsAll.filter((a) => a.os_family === o).length;
    if (hosts === 0) continue;
    const mine = known.filter((e) => !entryId(e).startsWith(o === 'windows' ? 'linux.' : 'windows.'));
    if (mine.some((e) => !e.health_summary)) provable = false;
    let best = 0;
    for (const e of mine) {
      const c = e.health_summary?.[o];
      const r = reach.get(entryId(e)) as ModuleReach;
      r.hosts += hosts;
      r.working += Math.min(hosts, usable(c));
      r.failing += Math.min(hosts, c?.needs_attention ?? 0);
      r.off += Math.min(hosts, c?.off ?? 0);
      best = Math.max(best, usable(c));
    }
    perOs.push({ os: o, hosts, covered: Math.min(hosts, best) });
  }
  const hosts = perOs.reduce((n, p) => n + p.hosts, 0);
  const covered = perOs.reduce((n, p) => n + p.covered, 0);
  let verdict: CoverageVerdict = 'unknown';
  const missingOs = os && hostsAll.length > 0 && hosts === 0 ? os : null;
  if (os && hosts === 0) verdict = 'no-host';
  else if (provable && hosts > 0) verdict = covered >= hosts ? 'all' : covered === 0 ? 'none' : 'some';
  return { category, label: categoryLabel(category), verdict, hosts, covered, modules, reach: [...reach.values()].filter((r) => r.hosts > 0), missingOs, perOs };
}

/** "working on 2 of 2 hosts" for one module's reach: the state that most of its hosts are in. */
export function reachWords(r: ModuleReach): string {
  if (r.working > 0) return tn(r.hosts, 'working on {working} of {n} host', 'working on {working} of {n} hosts', { working: r.working });
  if (r.failing > 0) return tn(r.hosts, 'failing on {failing} of {n} host', 'failing on {failing} of {n} hosts', { failing: r.failing });
  if (r.off > 0) return tn(r.hosts, 'off on {off} of {n} host', 'off on {off} of {n} hosts', { off: r.off });
  return tn(r.hosts, 'not reporting on {n} host', 'not reporting on {n} hosts');
}
