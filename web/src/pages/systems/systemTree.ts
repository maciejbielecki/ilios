// The picture of a system: system → agents (state, OS, last seen) → each agent's data sources with state.
// Built from the agents list of the system and, for the first few agents, their detail (module reports).

import type { Agent, ModuleReport, SystemRecord } from '../../api/types';
import type { TreeNode } from '../../components/TreeDiagram';
import { moduleTone, type ModuleTone } from '../agents/collects';
import { computersOf, silentFor } from '../agents/agentGroups';

/** Agents whose data sources are drawn (each needs its own detail request). */
export const TREE_AGENTS_DETAILED = 8;

const OS: Record<string, string> = { windows: 'Windows', linux: 'Linux' };

export function agentTone(a: Agent): TreeNode['tone'] {
  if (a.status !== 'active') return 'off';
  return a.online ? 'ok' : 'warn';
}

export function agentMeta(a: Agent, now: number = Date.now()): string {
  const state = a.status !== 'active' ? a.status : a.online ? 'online' : 'offline';
  const seen = a.online || a.status !== 'active' ? '' : a.last_seen_at ? `, silent for ${silentFor(a.last_seen_at, now)}` : ', never seen';
  return `${OS[a.os_family] ?? a.os_family} · ${state}${seen}`;
}

const MODULE_WORD: Record<ModuleTone, string> = { ok: 'collecting', warn: 'degraded', bad: 'failing', off: 'off' };

export function systemTree(system: Pick<SystemRecord, 'id' | 'name'>, agents: readonly Agent[], details: ReadonlyMap<string, Agent | undefined>, now: number = Date.now()): TreeNode[] {
  const computers = computersOf(agents);
  const live = computers.filter((c) => c.current.status === 'active').map((c) => c.current);
  const children: TreeNode[] = computers.map((c) => {
    const a = c.current;
    const mods: ModuleReport[] | undefined = details.get(a.id)?.modules;
    const health = details.get(a.id)?.health?.modules ?? {};
    const sources: TreeNode[] = (mods ?? []).map((m) => {
      const id = m.manifest?.id ?? '';
      const t = moduleTone(m, health[id] ?? m.health);
      return { id: `${a.id}:${id}`, label: m.manifest?.name || id, meta: MODULE_WORD[t], tone: t, to: `/modules?module=${encodeURIComponent(id)}&scope_type=agent&scope_id=${encodeURIComponent(a.id)}`, badge: t === 'bad' ? 'failing' : t === 'warn' ? 'degraded' : undefined };
    });
    // problems first, so that what needs attention is at the top of a long list
    sources.sort((x, y) => Number(!!y.badge) - Number(!!x.badge) || x.label.localeCompare(y.label));
    return {
      id: a.id,
      label: a.name || a.hostname,
      meta: agentMeta(a, now) + (c.retired.length ? ` · ${c.retired.length} other ${c.retired.length === 1 ? 'identity' : 'identities'}` : ''),
      tone: agentTone(a),
      to: `/agents/${a.id}`,
      badge: sources.filter((s) => s.badge).length || (a.status === 'active' && !a.online ? 'silent' : undefined),
      children: sources,
    };
  });
  const down = live.filter((a) => !a.online).length;
  return [{ id: system.id, label: system.name, meta: `${live.length} ${live.length === 1 ? 'host' : 'hosts'}`, tone: down ? 'warn' : live.length ? 'ok' : 'off', children }];
}
