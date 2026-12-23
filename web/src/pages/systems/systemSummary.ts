// One sentence per system and for the list, and the health bar's segments, from `SystemRecord` counts.

import type { Agent, SystemRecord } from '../../api/types';
import { formatNumber } from '../../lib/format';
import { computerCounts } from '../agents/agentGroups';
import { t, tn } from '../../i18n';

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

export function systemsSentence(list: readonly SystemRecord[], by?: ReadonlyMap<string, HostCounts>): { sentence: string; tone: 'ok' | 'warn' | 'bad' | 'neutral' } {
  if (list.length === 0) return { sentence: t('No system yet. A system is a group of hosts you manage together.'), tone: 'neutral' };
  const bars = list.map((x) => healthBar(countsOf(x, by)));
  const empty = list.filter((s, i) => bars[i]?.total === 0 && !s.device_count).length;
  const degraded = list.filter((_, i) => (bars[i]?.offline ?? 0) > 0).length;
  const incidents = list.reduce((n, s) => n + (s.open_incidents ?? 0), 0);
  const parts = [tn(list.length - degraded - empty, '{n} fully reporting', '{n} fully reporting')];
  if (degraded) parts.push(tn(degraded, '{n} with hosts that are silent', '{n} with hosts that are silent'));
  if (empty) parts.push(tn(empty, '{n} without any host', '{n} without any host'));
  const sentences = [`${tn(list.length, '{n} system', '{n} systems')}: ${parts.join(', ')}.`];
  if (incidents) sentences.push(tn(incidents, '{n} incident is open across them.', '{n} incidents are open across them.'));
  return { sentence: sentences.join(' '), tone: degraded ? 'warn' : incidents ? 'warn' : 'ok' };
}

export function systemSentence(s: SystemRecord, by?: ReadonlyMap<string, HostCounts>): { sentence: string; tone: 'ok' | 'warn' | 'bad' | 'neutral' } {
  const { name } = s;
  const b = healthBar(countsOf(s, by));
  if (b.total === 0 && s.device_count)
    return { sentence: tn(s.device_count, 'In {name} there is no computer with an agent, but {n} device that sends its log.', 'In {name} there is no computer with an agent, but {n} devices that send their log.', { name }), tone: 'neutral' };
  if (b.total === 0) return { sentence: t('{name} has no host yet. Add one to start collecting events for it.', { name }), tone: 'neutral' };
  const inc = s.open_incidents ?? 0;
  const hosts =
    b.offline === 0
      ? b.total === 1
        ? t('In {name}, its host is reporting.', { name })
        : tn(b.total, 'In {name}, all {n} hosts are reporting.', 'In {name}, all {n} hosts are reporting.', { name })
      : b.online === 0
        ? tn(b.total, 'In {name}, 0 of {n} host is reporting.', 'In {name}, 0 of {n} hosts is reporting.', { name })
        : tn(b.online, 'In {name}, {n} of {total} hosts is reporting.', 'In {name}, {n} of {total} hosts are reporting.', { name, total: formatNumber(b.total) });
  const incidents = inc ? tn(inc, '{n} incident is open.', '{n} incidents are open.') : t('No open incidents.');
  return { sentence: `${hosts} ${incidents}`, tone: b.offline || inc ? 'warn' : 'ok' };
}
