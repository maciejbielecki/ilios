// The picture of a system: system → agents (state, OS, last seen) → each agent's data sources with state.
// Built from the agents list of the system and, for the first few agents, their detail (module reports).

import type { Agent, AgentStatus, ModuleReport, SystemRecord } from '../../api/types';
import type { TreeNode } from '../../components/TreeDiagram';
import { moduleTone, type ModuleTone } from '../agents/collects';
import { computersOf, silentFor } from '../agents/agentGroups';
import { moduleName } from '../modules/dataSources';
import { t, tn } from '../../i18n';

/** Agents whose data sources are drawn (each needs its own detail request). */
export const TREE_AGENTS_DETAILED = 8;

const OS: Record<string, string> = { windows: 'Windows', linux: 'Linux' };

export function agentTone(a: Agent): TreeNode['tone'] {
  if (a.status !== 'active') return 'off';
  return a.online ? 'ok' : 'warn';
}

const STATUS_WORD: Record<Exclude<AgentStatus, 'active'>, string> = { disabled: t('disabled'), revoked: t('revoked') };

export function agentMeta(a: Agent, now: number = Date.now()): string {
  const silent = silentFor(a.last_seen_at, now);
  const state =
    a.status !== 'active'
      ? (STATUS_WORD[a.status] ?? a.status)
      : a.online
        ? t('online')
        : silent
          ? t('offline, silent for {duration}', { duration: silent })
          : t('offline, never seen');
  return `${OS[a.os_family] ?? a.os_family} · ${state}`;
}

const MODULE_WORD: Record<ModuleTone, string> = { ok: t('collecting'), warn: t('degraded'), bad: t('failing'), off: t('off') };

export function systemTree(system: Pick<SystemRecord, 'id' | 'name'>, agents: readonly Agent[], details: ReadonlyMap<string, Agent | undefined>, now: number = Date.now()): TreeNode[] {
  const computers = computersOf(agents);
  const live = computers.filter((c) => c.current.status === 'active').map((c) => c.current);
  const children: TreeNode[] = computers.map((c) => {
    const a = c.current;
    const mods: ModuleReport[] | undefined = details.get(a.id)?.modules;
    const health = details.get(a.id)?.health?.modules ?? {};
    const sources: TreeNode[] = (mods ?? []).map((m) => {
      const id = m.manifest?.id ?? '';
      const tone = moduleTone(m, health[id] ?? m.health);
      return { id: `${a.id}:${id}`, label: moduleName(id, m.manifest?.name), meta: MODULE_WORD[tone], tone: tone, to: `/modules?module=${encodeURIComponent(id)}&scope_type=agent&scope_id=${encodeURIComponent(a.id)}`, badge: tone === 'bad' || tone === 'warn' ? MODULE_WORD[tone] : undefined };
    });
    // problems first, so that what needs attention is at the top of a long list
    sources.sort((x, y) => Number(!!y.badge) - Number(!!x.badge) || x.label.localeCompare(y.label));
    return {
      id: a.id,
      label: a.name || a.hostname,
      meta: [agentMeta(a, now), c.retired.length ? tn(c.retired.length, '{n} other identity', '{n} other identities') : ''].filter(Boolean).join(' · '),
      tone: agentTone(a),
      to: `/agents/${a.id}`,
      badge: sources.filter((s) => s.badge).length || (a.status === 'active' && !a.online ? t('silent') : undefined),
      children: sources,
    };
  });
  const down = live.filter((a) => !a.online).length;
  return [{ id: system.id, label: system.name, meta: tn(live.length, '{n} host', '{n} hosts'), tone: down ? 'warn' : live.length ? 'ok' : 'off', children }];
}
