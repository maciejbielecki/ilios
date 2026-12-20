// One sentence per system and for the list, and the health bar's segments, from `SystemRecord` counts.

import type { Agent, SystemRecord } from '../../api/types';
import { computerCounts } from '../agents/agentGroups';

export interface HealthBar {
  online: number;
  offline: number;
  total: number;
}

export interface HostCounts {
  total: number;
  reporting: number;
}

/** Hosts (computers, not identities) per system, from the agents list. */
export function countsBySystem(agents: readonly Agent[]): Map<string, HostCounts> {
  const by = new Map<string, Agent[]>();
  for (const a of agents) by.set(a.system_id, [...(by.get(a.system_id) ?? []), a]);
  return new Map([...by.entries()].map(([id, list]) => [id, computerCounts(list)]));
}

/** The counts of a system: from the agents list when it is known, else the record's own (identity) counts. */
export function countsOf(s: Pick<SystemRecord, 'id' | 'agent_count' | 'online_count'>, by?: ReadonlyMap<string, HostCounts>): HostCounts {
  if (by) return by.get(s.id) ?? { total: 0, reporting: 0 };
  return { total: s.agent_count ?? 0, reporting: Math.min(s.agent_count ?? 0, s.online_count ?? 0) };
}

export function healthBar(c: HostCounts): HealthBar {
  const total = c.total;
  const online = Math.min(total, c.reporting);
  return { online, offline: total - online, total };
}

import { nOfM } from '../agents/words';
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function systemsSentence(list: readonly SystemRecord[], by?: ReadonlyMap<string, HostCounts>): { sentence: string; tone: 'ok' | 'warn' | 'bad' | 'neutral' } {
  if (list.length === 0) return { sentence: 'No system yet. A system is a group of hosts you manage together.', tone: 'neutral' };
  const bars = list.map((x) => healthBar(countsOf(x, by)));
  const empty = list.filter((_, i) => bars[i]?.total === 0).length;
  const degraded = list.filter((_, i) => (bars[i]?.offline ?? 0) > 0).length;
  const incidents = list.reduce((n, s) => n + (s.open_incidents ?? 0), 0);
  const parts = [`${plural(list.length, 'system')}: ${list.length - degraded - empty} fully reporting`];
  if (degraded) parts.push(`${degraded} with hosts that are silent`);
  if (empty) parts.push(`${empty} without any host`);
  const tail = incidents ? ` ${plural(incidents, 'incident is', 'incidents are')} open across them.` : '';
  return { sentence: `${parts.join(', ')}.${tail}`, tone: degraded ? 'warn' : incidents ? 'warn' : 'ok' };
}

export function systemSentence(s: SystemRecord, by?: ReadonlyMap<string, HostCounts>): { sentence: string; tone: 'ok' | 'warn' | 'bad' | 'neutral' } {
  const b = healthBar(countsOf(s, by));
  if (b.total === 0) return { sentence: `${s.name} has no host yet. Add one to start collecting events for it.`, tone: 'neutral' };
  const inc = s.open_incidents ?? 0;
  const hosts = b.offline === 0 ? (b.total === 1 ? 'its host is reporting' : `all ${b.total} hosts are reporting`) : nOfM(b.online, b.total, 'host', 'reporting');
  const tail = inc ? ` ${plural(inc, 'incident is', 'incidents are')} open.` : ' No open incidents.';
  return { sentence: `In ${s.name}, ${hosts}.${tail}`, tone: b.offline || inc ? 'warn' : 'ok' };
}
