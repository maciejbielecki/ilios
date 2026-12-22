// Agents as computers: the list shows the same host name several times when a computer was enrolled again
// (older agents are revoked or disabled, the newest one is current). Pure functions over `Agent` rows.

import type { Agent } from '../../api/types';

import { nOfM } from './words';

export interface Computer {
  key: string;
  /** The identity that speaks for the computer: the active one seen last; else the newest of the others. */
  current: Agent;
  /** The other identities of the same computer, newest first. */
  retired: Agent[];
}

/** One computer = one `machine_id`. An identity without one is its own computer (nothing proves otherwise). */
export function computerKey(a: Agent): string {
  return a.machine_id ? `m:${a.machine_id}` : `i:${a.id}`;
}

const stamp = (a: Agent) => Date.parse(a.last_seen_at ?? a.enrolled_at ?? a.created_at) || 0;

/**
 * The computers behind a list of agent identities. A computer enrolled twice has two active identities; it is
 * still one host, and its state is that of its most recently seen active identity.
 */
export function computersOf(agents: readonly Agent[]): Computer[] {
  const by = new Map<string, Agent[]>();
  for (const a of agents) by.set(computerKey(a), [...(by.get(computerKey(a)) ?? []), a]);
  return [...by.entries()].map(([key, list]) => {
    const sorted = [...list].sort((x, y) => Number(y.status === 'active') - Number(x.status === 'active') || stamp(y) - stamp(x));
    return { key, current: sorted[0] as Agent, retired: sorted.slice(1) };
  });
}
export const groupComputers = computersOf;

/** Not reporting, and that is fine: somebody marked the computer as often switched off. */
const isAway = (a: Agent) => !a.online && a.often_off === true;

/** Computers that have an active identity (the hosts that count), how many report, and how many are off as usual. */
export function computerCounts(agents: readonly Agent[]): { total: number; reporting: number; away: number } {
  const hosts = computersOf(agents).filter((c) => c.current.status === 'active');
  return { total: hosts.length, reporting: hosts.filter((c) => c.current.online).length, away: hosts.filter((c) => isAway(c.current)).length };
}

/** One agent per host that counts (the current identity of each computer with an active identity). */
export function hostAgents(agents: readonly Agent[]): Agent[] {
  return computersOf(agents)
    .filter((c) => c.current.status === 'active')
    .map((c) => c.current);
}

/** "current agent + 1 older identity of the same computer" / "+ 2 retired identities"; empty for a single identity. */
export function identitiesText(c: Computer): string {
  const gone = c.retired.filter((a) => a.status !== 'active').length;
  const older = c.retired.length - gone;
  if (c.retired.length === 0) return '';
  const parts: string[] = [];
  if (older) parts.push(`${older} older ${older === 1 ? 'identity' : 'identities'} of the same computer`);
  if (gone) parts.push(`${gone} ${gone === 1 ? 'revoked or disabled identity' : 'revoked or disabled identities'}`);
  return `${c.current.status === 'active' ? 'current agent' : 'no active agent'} + ${parts.join(' + ')}`;
}

/** "3 hours", "12 minutes", "2 days". */
export function silentFor(iso: string | null | undefined, now: number = Date.now()): string | null {
  const t = iso ? Date.parse(iso) : NaN;
  if (Number.isNaN(t)) return null;
  const m = Math.max(0, Math.floor((now - t) / 60_000));
  if (m < 60) return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} ${h === 1 ? 'hour' : 'hours'}`;
  const d = Math.floor(h / 24);
  return `${d} days`;
}

export interface AgentsOverview {
  sentence: string;
  tone: 'ok' | 'warn' | 'bad' | 'neutral';
  reporting: number;
  total: number;
  away: number;
}

/** "1 of 2 agents is reporting. DESKTOP-1 has been silent for 3 hours." Retired identities are not counted. */
export function agentsOverview(agents: readonly Agent[], now: number = Date.now()): AgentsOverview {
  const computers = computersOf(agents).filter((c) => c.current.status === 'active');
  const total = computers.length;
  if (total === 0) return { sentence: 'No active agent yet.', tone: 'neutral', reporting: 0, total: 0, away: 0 };
  const reporting = computers.filter((c) => c.current.online).length;
  const away = computers.filter((c) => isAway(c.current)).length;
  const silent = computers.filter((c) => !c.current.online && !isAway(c.current));
  const parts = [`${nOfM(reporting, total, 'agent', 'reporting')}.`];
  for (const c of silent.slice(0, 2)) {
    const name = c.current.name || c.current.hostname;
    const d = silentFor(c.current.last_seen_at, now);
    parts.push(d ? `${name} has been silent for ${d}.` : `${name} has never reported.`);
  }
  if (silent.length > 2) parts.push(`${silent.length - 2} more are silent.`);
  if (away === 1) parts.push('1 computer that is often switched off is not connected now.');
  if (away > 1) parts.push(`${away} computers that are often switched off are not connected now.`);
  return { sentence: parts.join(' '), tone: silent.length === 0 ? 'ok' : reporting === 0 ? 'bad' : 'warn', reporting, total, away };
}
