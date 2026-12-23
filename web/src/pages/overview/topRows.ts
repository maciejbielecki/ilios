// "Top hosts" and "Top detection rules": the dashboard groups events by agent id and detections by rule id, so one
// host name (or rule name) can legitimately appear several times: an agent enrolled more than once from the same
// computer, a revoked agent whose events are still in the period, two rules with the same title. These pure
// functions say which row is which, using only what the API returns (`/agents` for the agent's state).

import type { Agent, AgentStatus, DashboardOverview } from '../../api/types';
import { t, tn } from '../../i18n';

type TopHost = DashboardOverview['top_hosts'][number];
type TopRule = DashboardOverview['top_rules'][number];

/** `unknown` = the agent list was not available (no permission) or does not contain the agent. */
export type AgentState = AgentStatus | 'unknown';

export interface HostRow {
  agentId: string;
  host: string;
  os: TopHost['os_family'];
  events: number;
  incidents: number;
  state: AgentState;
  online: boolean | null;
  /** Agent name when it differs from the host name. */
  agentName: string | null;
  enrolledAt: string | null;
  lastSeenAt: string | null;
  /** The host name appears on more than one row: the rows need a way to tell them apart. */
  ambiguous: boolean;
}

const norm = (s: string) => s.trim().toLowerCase();

export function buildHostRows(top: readonly TopHost[], agents: readonly Agent[] | null): HostRow[] {
  const byId = new Map((agents ?? []).map((a) => [a.id, a]));
  const count = new Map<string, number>();
  for (const h of top) count.set(norm(h.host), (count.get(norm(h.host)) ?? 0) + 1);
  return top.map((h) => {
    const a = byId.get(h.agent_id);
    return {
      agentId: h.agent_id,
      host: h.host,
      os: h.os_family,
      events: h.events,
      incidents: h.incidents,
      state: a?.status ?? 'unknown',
      online: a ? a.online : null,
      agentName: a && a.name && norm(a.name) !== norm(h.host) ? a.name : null,
      enrolledAt: a?.enrolled_at ?? null,
      lastSeenAt: a?.last_seen_at ?? null,
      ambiguous: (count.get(norm(h.host)) ?? 0) > 1,
    };
  });
}

/** Short word for the agent's state, for the row; empty when there is nothing worth saying (an active agent). */
export function stateWord(r: Pick<HostRow, 'state' | 'online'>): string {
  if (r.state === 'revoked') return t('revoked');
  if (r.state === 'disabled') return t('disabled');
  if (r.state === 'active' && r.online === false) return t('offline');
  return '';
}

const STATE_COUNT: Record<AgentState, (n: number) => string> = {
  active: (n) => tn(n, '{n} active', '{n} active'),
  disabled: (n) => tn(n, '{n} disabled', '{n} disabled'),
  revoked: (n) => tn(n, '{n} revoked', '{n} revoked'),
  unknown: (n) => tn(n, '{n} state unknown', '{n} state unknown'),
};

/** One sentence under the list when a host name repeats, e.g. "DESKTOP-1 appears 3 times: 3 agents report under that name (1 active, 2 revoked)." Null when no name repeats. */
export function duplicateNote(rows: readonly HostRow[]): string | null {
  const groups = new Map<string, HostRow[]>();
  for (const r of rows) if (r.ambiguous) groups.set(norm(r.host), [...(groups.get(norm(r.host)) ?? []), r]);
  if (groups.size === 0) return null;
  return [...groups.values()]
    .map((g) => {
      const states = new Map<AgentState, number>();
      for (const r of g) states.set(r.state, (states.get(r.state) ?? 0) + 1);
      const words = [...states.entries()].map(([state, n]) => STATE_COUNT[state](n)).join(', ');
      return tn(g.length, '{host} appears {n} time: {n} agent reports under that name ({states}).', '{host} appears {n} times: {n} agents report under that name ({states}).', { host: g[0]!.host, states: words });
    })
    .join(' ');
}

export interface RuleRow {
  ruleId: string;
  name: string;
  count: number;
  /** The rule's title is shared with another row: show the id too. */
  ambiguous: boolean;
}

export function buildRuleRows(top: readonly TopRule[]): RuleRow[] {
  const count = new Map<string, number>();
  const label = (r: TopRule) => norm(r.rule_name || r.rule_id);
  for (const r of top) count.set(label(r), (count.get(label(r)) ?? 0) + 1);
  return top.map((r) => ({ ruleId: r.rule_id, name: r.rule_name || r.rule_id, count: r.count, ambiguous: (count.get(label(r)) ?? 0) > 1 }));
}
