// How well a module works, from the module catalog and the reports of the agents: findings, health line, coverage map.

import type {
  Agent,
  CapabilityStatus,
  JsonSchema,
  ModuleCatalogEntry,
  ModuleConfig,
  ModuleHealthCounts,
  ModuleManifest,
  ModuleReport,
  OsFamily,
  SystemRecord,
} from '../../api/types';
import { cellState, type CoverageColumn, type CoverageRow, HEALTH_TEXT } from './coverage';
import { liveAgents, moduleName } from './dataSources';
import { shortId } from '../../lib/format';
import type { AppliedProfiles } from './layers';
import { effectiveEnabled } from './levels';
import { capabilityImpact, capabilityName, ELEVATION_HINT, explainReason, wantsElevation } from './reasons';
import { listOr, t, tn, tServer } from '../../i18n';

export const EMPTY_SCHEMA: JsonSchema = { type: 'object', properties: {} };
export const CAP_STATUSES: CapabilityStatus[] = ['supported', 'limited', 'unavailable', 'not_implemented'];
/** Normalize catalog entries (nested `manifest` or flat); name and description are in the language of the console. */
export function catalogManifest(e: ModuleCatalogEntry): ModuleManifest {
  const m = e.manifest;
  return {
    id: m?.id ?? e.id ?? '',
    name: moduleName(m?.id ?? e.id ?? '', m?.name ?? e.name),
    version: m?.version ?? e.version ?? '',
    description: tServer(m?.description ?? e.description ?? ''),
    kind: m?.kind ?? e.kind ?? 'agent',
    platforms: m?.platforms ?? e.platforms ?? [],
    dependencies: m?.dependencies ?? [],
    config_schema: m?.config_schema ?? e.config_schema ?? EMPTY_SCHEMA,
    default_settings: m?.default_settings ?? e.default_settings ?? {},
    enabled_by_default: m?.enabled_by_default ?? false,
    capabilities: m?.capabilities ?? [],
    permissions: m?.permissions ?? [],
    docs: m?.docs ?? '',
  };
}

const OS_NAME: Record<string, string> = { windows: 'Windows', linux: 'Linux' };
export interface CatalogHealth {
  tone: 'good' | 'warn' | 'muted';
  text: string;
  detail?: string;
  /** The module's detail panel holds instructions (a command or a remedy) for what the line says. */
  fix?: boolean;
}

/** What is known beyond the catalog's per-status counts. */
export interface HealthContext {
  /** Effective on/off of the module at the chosen level (configuration, else the manifest default). */
  enabled?: boolean;
  /** Narrower levels that turn a module on although it is off at the chosen level. */
  onElsewhere?: number;
  /** The reports of the agents the view is scoped to (one per agent that reports the module). */
  scoped?: { agents: number; reports: ModuleReport[] };
}

const attentionText = (n: number) => tn(n, 'Needs attention on {n} agent', 'Needs attention on {n} agents');
const worksText = (working: number, total: number) => tn(total, 'Works on {working} of {n} agent', 'Works on {working} of {n} agents', { working });

/** One thing a module's report says is not as it should be. */
export interface Finding {
  impact: 'problem' | 'limit';
  /** Capability id, or "health" for the module's own state. */
  capId: string;
  reason: string;
  /** More privileges would lift it. */
  elevate: boolean;
}

/** Health text parts that describe partial coverage (some paths unreadable…), not a module that cannot work. */
const PARTIAL_RE = /unreadable|not readable|denied|access is|rescan only|max_files|not tracked/i;

/**
 * What is wrong in one report, by one principle: orange ("problem") when the module's main source is completely
 * unavailable on the host (a whole log channel it cannot read, a disabled channel, a missing policy or service),
 * muted ("limit") when it still delivers its main data with partial coverage (some paths or processes
 * unreadable, polling, a fidelity limit, one of several watched directories denied).
 */
export function reportFindings(r: ModuleReport): Finding[] {
  const caps = r.capabilities ?? [];
  const out: Finding[] = [];
  const watchOk =
    caps.some((c) => c.id.startsWith('file.watch:') && c.status === 'supported') ||
    caps.some((c) => c.id === 'file.changes' && (c.status === 'supported' || c.status === 'limited'));
  for (const c of caps) {
    let impact = capabilityImpact(c);
    if (impact === 'none') continue;
    // one denied directory of several watched ones: the module still reports on the others
    if (impact === 'problem' && c.id.startsWith('file.watch:') && watchOk) impact = 'limit';
    out.push({ impact, capId: c.id, reason: c.detail, elevate: impact === 'limit' && wantsElevation(c) });
  }
  const st = r.health?.state;
  if (st === 'failed' || st === 'degraded') {
    const detail = r.health?.detail || (st === 'failed' ? t('Module reported state failed') : t('Module reported state degraded'));
    const working = caps.some((c) => c.status === 'supported' || c.status === 'limited');
    const covered = out.some((f) => f.impact === 'limit' && f.elevate);
    for (const part of st === 'failed' ? [detail] : detail.split(/\s+\|\s+/)) {
      const partial = st === 'degraded' && working && !/\bunavailable\b/i.test(part) && PARTIAL_RE.test(part);
      if (!partial) out.push({ impact: 'problem', capId: 'health', reason: part, elevate: false });
      else if (!(covered && /unreadable|denied|access is/i.test(part))) out.push({ impact: 'limit', capId: 'health', reason: part, elevate: wantsElevation({ detail: part, mechanism: '', requires_privilege: false }) });
    }
  }
  return out;
}

/** The reason of a finding as the sentence the detail panel shows (the capability's name as subject). */
function findingSentence(f: Finding): string {
  return explainReason(f.reason, f.capId === 'health' ? undefined : capabilityName(f.capId)).sentence;
}

function scopedHealth(scoped: NonNullable<HealthContext['scoped']>): CatalogHealth {
  const { agents, reports } = scoped;
  if (agents === 0) return { tone: 'muted', text: t('No agents here') };
  if (reports.length === 0) return { tone: 'muted', text: t('Not reported by these agents') };
  const on = reports.filter((r) => r.enabled);
  if (on.length === 0) return { tone: 'muted', text: HEALTH_TEXT.off, detail: t('Switched off on these agents') };
  let working = 0;
  let problemAgents = 0;
  let sawWorking = false;
  const issues: Finding[] = [];
  let firstReason = '';
  for (const r of on) {
    const mine = reportFindings(r);
    let any = false;
    for (const c of r.capabilities ?? []) {
      if (c.status === 'supported' || c.status === 'limited') any = true;
      if (!firstReason && c.detail && c.status !== 'supported') firstReason = c.detail;
    }
    if (any) sawWorking = true;
    if (mine.length === 0) working += 1;
    if (mine.some((i) => i.impact === 'problem')) problemAgents += 1;
    issues.push(...mine);
  }
  const problems = issues.filter((i) => i.impact === 'problem');
  if (!sawWorking && problems.length === 0) {
    return { tone: 'muted', text: HEALTH_TEXT.na, detail: firstReason ? explainReason(firstReason).short : undefined };
  }
  const fixable = (list: Finding[]) => list.some((i) => {
    const x = explainReason(i.reason);
    return !!(x.command || x.remedy);
  });
  if (problems.length) {
    const shown = problems.find((i) => i.reason);
    return {
      tone: 'warn',
      text: attentionText(problemAgents),
      detail: shown ? findingSentence(shown) : t('See the agent’s page for details.'),
      ...(fixable(issues) ? { fix: true } : {}),
    };
  }
  if (issues.length) {
    // the limit an administrator can lift comes first, so the hint belongs to the reason shown
    const shown = issues.find((i) => i.elevate && i.reason) ?? issues.find((i) => i.reason);
    const why = shown ? findingSentence(shown) : tn(on.length, 'Without limits on {working} of {n} agent', 'Without limits on {working} of {n} agents', { working });
    return { tone: 'muted', text: HEALTH_TEXT.limited, detail: shown?.elevate ? `${why.replace(/[.!?]$/, '')} · ${ELEVATION_HINT}` : why, ...(fixable(issues) ? { fix: true } : {}) };
  }
  return { tone: 'good', text: worksText(working, on.length) };
}

/** The server's verdict counts for the OSes in view, added up; null when the catalog entry carries none. */
function healthCounts(e: ModuleCatalogEntry, os: OsFamily | ''): ModuleHealthCounts | null {
  if (!e.health_summary) return null;
  const sum: ModuleHealthCounts = { agents: 0, off: 0, working: 0, limited: 0, needs_attention: 0, not_available: 0 };
  for (const name of ['windows', 'linux'] as OsFamily[]) {
    if (os && os !== name) continue;
    const c = e.health_summary[name];
    if (!c) continue;
    for (const k of Object.keys(sum) as (keyof ModuleHealthCounts)[]) sum[k] += c[k] ?? 0;
  }
  return sum;
}

/**
 * The health line from the server's counts of agents per verdict: the same order of checks and the same
 * wording as `scopedHealth`, with the number of agents in place of the reason the counts cannot carry.
 */
export function countedHealth(c: ModuleHealthCounts): CatalogHealth {
  if (c.agents === 0) return { tone: 'muted', text: t('No reports yet') };
  const on = c.agents - c.off;
  if (on === 0) return { tone: 'muted', text: HEALTH_TEXT.off, detail: t('Switched off on these agents') };
  const hint = t('Select a system or an agent for the reason');
  const limits = c.limited > 0 ? tn(c.limited, 'Works with limits on {n} agent', 'Works with limits on {n} agents') : '';
  const na = c.not_available > 0 ? tn(c.not_available, 'Not available on {n} agent', 'Not available on {n} agents') : '';
  const joined = (parts: string[]) => parts.filter(Boolean).join(' · ');
  if (c.needs_attention > 0) return { tone: 'warn', text: attentionText(c.needs_attention), detail: joined([limits, hint]) };
  if (c.not_available === on) return { tone: 'muted', text: HEALTH_TEXT.na };
  if (c.limited + c.not_available > 0) return { tone: 'muted', text: HEALTH_TEXT.limited, detail: joined([limits, na, hint]) };
  return { tone: 'good', text: worksText(c.working, on) };
}

/**
 * One readable line about how a module fares on the hosts that report it.
 *
 * The rule, from the capability statuses the agents report (core `CapabilityStatus`, see `capabilityImpact`):
 * * turned off (configuration, else the manifest default) → "Turned off", muted, whatever the hosts report;
 * * orange ("Needs attention") only when the module cannot do its core job on a host: its health is degraded
 *   or failed, or a capability is `unavailable` for a reason an administrator can fix (access denied to the
 *   whole source, a disabled channel, policy or service, a missing dependency);
 * * everything else that is not fully supported (partial coverage such as "N of M need elevation", polling
 *   and other fidelity limits, settings switched off on purpose, nothing configured) reads "Works, with
 *   limits", muted, with the capability's own reason and, when privileges would lift it, a hint to run the
 *   agent elevated; `not_implemented` is a documented gap and says nothing;
 * * an OS where nothing works at all → "Not available on this OS", muted.
 * The verdict is computed from the reports of the agents in view (`scoped`), the same for "All agents", one
 * system or one agent. For a fleet too large to load report by report, the catalog's `health_summary` holds
 * the server's count of agents per verdict, by the same rule (`agents::module_health` in ilios-server), so the
 * line has the same tone; only the reason is missing ("select a system or an agent for the reason"). A catalog
 * without it holds only counts per capability status, never reasons or module health, and stays neutral
 * ("Some capabilities unavailable on N agents").
 */
export function catalogHealth(e: ModuleCatalogEntry, os: OsFamily | '' = '', ctx: HealthContext = {}): CatalogHealth {
  if (ctx.enabled === false) {
    return { tone: 'muted', text: HEALTH_TEXT.off, detail: ctx.onElsewhere ? tn(ctx.onElsewhere, 'Turned on for {n} narrower level', 'Turned on for {n} narrower levels') : undefined };
  }
  if (ctx.scoped) return scopedHealth(ctx.scoped);
  const counted = healthCounts(e, os);
  if (counted) return countedHealth(counted);
  type OsStat = { os: string; agents: number; limited: number; broken: number; notImpl: number; available: boolean };
  const stats: OsStat[] = [];
  for (const name of ['windows', 'linux'] as OsFamily[]) {
    if (os && os !== name) continue;
    const caps = Object.values(e.capability_summary?.[name] ?? {});
    if (caps.length === 0) continue;
    let agents = 0;
    let limited = 0;
    let broken = 0;
    let notImpl = 0;
    let available = false;
    for (const c of caps) {
      const sup = c?.supported ?? 0;
      const lim = c?.limited ?? 0;
      const un = c?.unavailable ?? 0;
      const ni = c?.not_implemented ?? 0;
      agents = Math.max(agents, sup + lim + un + ni);
      limited = Math.max(limited, lim);
      broken = Math.max(broken, un);
      notImpl = Math.max(notImpl, ni);
      if (sup + lim > 0) available = true;
    }
    stats.push({ os: name, agents, limited, broken, notImpl, available });
  }
  if (stats.length === 0) return { tone: 'muted', text: t('No reports yet') };
  const total = stats.reduce((n, x) => n + x.agents, 0);
  const live = stats.filter((x) => x.available);
  const naNames = stats.filter((x) => !x.available).map((x) => OS_NAME[x.os] ?? x.os);
  if (live.length === 0) {
    return { tone: 'muted', text: os || stats.length === 1 ? HEALTH_TEXT.na : t('Not available on {systems}', { systems: listOr(naNames) }) };
  }
  const limited = live.reduce((n, x) => n + x.limited, 0);
  const broken = live.reduce((n, x) => n + x.broken, 0);
  const affected = live.reduce((n, x) => n + Math.min(x.agents, Math.max(x.limited, x.broken)), 0);
  const working = live.reduce((n, x) => n + x.agents, 0) - affected;
  const na = naNames.length ? t('Not available on {systems}', { systems: listOr(naNames) }) : undefined;
  const joined = (parts: (string | undefined | false)[]) => parts.filter(Boolean).join(' · ') || undefined;
  // The counts say nothing about why: "unavailable" is often by design (no load average on Windows), so it is
  // never orange here. Choose one agent (or system) above to see the reasons and a real warning, if there is one.
  if (broken > 0) {
    return {
      tone: 'muted',
      text: tn(broken, 'Some capabilities unavailable on {n} agent', 'Some capabilities unavailable on {n} agents'),
      detail: joined([working > 0 && worksText(working, total), t('Details are available per system or agent'), na]),
    };
  }
  if (limited > 0) {
    return {
      tone: 'muted',
      text: HEALTH_TEXT.limited,
      detail: joined([tn(limited, 'Reduced method on {n} agent; select an agent for the reason', 'Reduced method on {n} agents; select an agent for the reason'), na]),
    };
  }
  return { tone: 'good', text: worksText(working, total), detail: na };
}

/**
 * The catalog entry as seen by the chosen agents: how many of them report the module and how they report each
 * capability, instead of the counts over all agents (whose `health_summary` is dropped for the same reason).
 */
export function entryForAgents(e: ModuleCatalogEntry, moduleId: string, agents: Agent[]): ModuleCatalogEntry {
  const summary: NonNullable<ModuleCatalogEntry['capability_summary']> = {};
  let n = 0;
  for (const a of agents) {
    const r = a.modules?.find((x) => x.manifest.id === moduleId);
    if (!r) continue;
    n += 1;
    const byCap = (summary[a.os_family] ??= {});
    for (const c of r.capabilities ?? []) {
      const counts = (byCap[c.id] ??= {});
      counts[c.status] = (counts[c.status] ?? 0) + 1;
    }
  }
  // the server's verdict counts are about every agent, not the chosen ones
  return { ...e, agents_reporting: n, capability_summary: summary, health_summary: undefined };
}

/** Up to this many hosts the coverage map has a column per host; above it, one per OS from the catalog's counts. */
export const HOST_COLUMNS_MAX = 16;

/**
 * The coverage map from what the page already loaded: one cell per data source and host, each the stage 1
 * verdict (`catalogHealth` over that agent's own report) named by `cellState`; or, for a large fleet, one cell per
 * OS from the catalog's `health_summary`. `reports` holds each host's module reports once its detail has loaded.
 */
export function buildCoverage(
  entries: ModuleCatalogEntry[],
  allAgents: Agent[],
  reports: Map<string, ModuleReport[] | undefined>,
  configs: ModuleConfig[],
  systems: SystemRecord[] = [],
  applied?: AppliedProfiles,
): { columns: CoverageColumn[]; rows: CoverageRow[] } {
  void systems;
  const hosts = liveAgents(allAgents);
  const perHost = hosts.length <= HOST_COLUMNS_MAX;
  const oses = (['windows', 'linux'] as OsFamily[]).filter((o) => hosts.some((a) => a.os_family === o));
  const columns: CoverageColumn[] = perHost
    ? hosts.map((a) => ({ key: a.id, label: a.name || a.hostname || shortId(a.id), kind: 'host' as const, agentId: a.id, os: a.os_family }))
    : oses.map((o) => ({ key: o, label: OS_NAME[o] ?? o, kind: 'os' as const, os: o, hosts: hosts.filter((a) => a.os_family === o).length }));
  const rows: CoverageRow[] = entries.map((e) => {
    const m = catalogManifest(e);
    const cells: CoverageRow['cells'] = {};
    for (const c of columns) {
      const os = c.os as OsFamily;
      if (m.platforms.length > 0 && !m.platforms.includes(os)) {
        cells[c.key] = { state: 'na', text: HEALTH_TEXT.na };
        continue;
      }
      if (c.kind === 'host') {
        const list = reports.get(c.key as string);
        if (!list) {
          cells[c.key] = { state: 'unknown', text: t('No report yet') };
          continue;
        }
        const eff = effectiveEnabled(m.id, 'agent', c.agentId ?? null, configs, hosts, m.enabled_by_default, applied);
        const mine = list.filter((r) => r.manifest.id === m.id);
        const h = catalogHealth(e, os, { enabled: eff.enabled, scoped: { agents: 1, reports: mine } });
        cells[c.key] = { state: cellState(h), text: h.text, detail: h.detail };
      } else {
        const eff = effectiveEnabled(m.id, 'global', null, configs, hosts, m.enabled_by_default, applied);
        const h = catalogHealth(e, os, { enabled: eff.enabled });
        cells[c.key] = { state: cellState(h), text: h.text, detail: h.detail };
      }
    }
    return { id: m.id, name: m.name, cells };
  });
  return { columns, rows };
}
