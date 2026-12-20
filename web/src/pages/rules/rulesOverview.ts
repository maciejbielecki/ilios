// What the rules list can say about the whole rule set, from the rows `GET /rules` returns.
//
// "Can this rule fire?" is answered only as far as the row proves it: the list has no event categories (those
// are in the rule's `detect:` conditions, which only `GET /rules/{id}` returns), so the data source of a rule is
// judged in the editor's "How this rule fits", not here. What the row does prove: the rule is on, the engine
// did not reject it, and there is a host of the OS it is limited to.

import type { Agent, DetectionRuleSummary, OsFamily } from '../../api/types';
import { liveAgents } from '../modules/dataSources';

export type ReachState = 'yes' | 'off' | 'rejected' | 'no-host' | 'unknown';

export interface Reach {
  state: ReachState;
  /** Short cell text. */
  text: string;
  /** Hosts the rule applies to (its OS, else all); null while the agents are unknown. */
  hosts: number | null;
}

const OS_NAME: Record<OsFamily, string> = { windows: 'Windows', linux: 'Linux' };
export const DAY_MS = 24 * 3_600_000;

export function ruleReach(rule: Pick<DetectionRuleSummary, 'enabled' | 'os' | 'load_errors'>, agents: readonly Agent[] | undefined): Reach {
  if ((rule.load_errors?.length ?? 0) > 0) return { state: 'rejected', text: 'Rejected by the engine', hosts: null };
  if (!rule.enabled) return { state: 'off', text: 'Turned off', hosts: null };
  if (!agents) return { state: 'unknown', text: '—', hosts: null };
  const live = liveAgents(agents);
  const hosts = rule.os ? live.filter((a) => a.os_family === rule.os).length : live.length;
  if (hosts === 0) return { state: 'no-host', text: rule.os ? `No ${OS_NAME[rule.os]} host` : 'No host enrolled', hosts };
  return { state: 'yes', text: hosts === 1 ? 'Yes, 1 host' : `Yes, ${hosts} hosts`, hosts };
}

export interface RulesOverview {
  total: number;
  on: number;
  /** On but unable to fire, by reason. */
  cannotFire: { rejected: number; noHost: number };
  firedLast24h: number;
  sentence: string;
  tone: 'ok' | 'warn' | 'bad' | 'neutral';
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

export function rulesOverview(rules: readonly DetectionRuleSummary[], agents: readonly Agent[] | undefined, now: number = Date.now()): RulesOverview {
  let on = 0;
  let rejected = 0;
  let noHost = 0;
  let fired = 0;
  for (const r of rules) {
    const reach = ruleReach(r, agents);
    if (r.enabled) on += 1;
    if (r.enabled && reach.state === 'rejected') rejected += 1;
    if (reach.state === 'no-host') noHost += 1; // only an enabled rule gets this state
    const t = r.last_hit_at ? Date.parse(r.last_hit_at) : NaN;
    if (!Number.isNaN(t) && now - t <= DAY_MS) fired += 1;
  }
  const cannot = rejected + noHost;
  const parts: string[] = [`${plural(on, 'rule is', 'rules are')} on`];
  if (cannot > 0) {
    const why = [rejected ? `${rejected} rejected by the engine` : '', noHost ? `${noHost} limited to an OS with no enrolled host` : ''].filter(Boolean).join(', ');
    parts.push(`${cannot} cannot fire (${why})`);
  }
  parts.push(fired === 0 ? 'none fired in the last 24 hours' : `${fired} fired in the last 24 hours`);
  const sentence = `${parts.join('; ')}.`;
  const tone = rejected > 0 ? 'bad' : noHost > 0 ? 'warn' : rules.length === 0 ? 'neutral' : 'ok';
  return { total: rules.length, on, cannotFire: { rejected, noHost }, firedLast24h: fired, sentence, tone };
}
