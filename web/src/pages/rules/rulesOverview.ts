// What the rules list can say about the whole rule set, from the rows `GET /rules` returns.
//
// "Can this rule fire?" is answered only as far as the row proves it: the list has no event categories (those
// are in the rule's `detect:` conditions, which only `GET /rules/{id}` returns), so the data source of a rule is
// judged in the editor's "How this rule fits", not here. What the row does prove: the rule is on, the engine
// did not reject it, and there is a host of the OS it is limited to.

import type { Agent, DetectionRuleSummary, OsFamily } from '../../api/types';
import { liveAgents } from '../modules/dataSources';
import { t, tc, tn } from '../../i18n';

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
  if ((rule.load_errors?.length ?? 0) > 0) return { state: 'rejected', text: t('Rejected by the engine'), hosts: null };
  if (!rule.enabled) return { state: 'off', text: tc('rule', 'Turned off'), hosts: null };
  if (!agents) return { state: 'unknown', text: '—', hosts: null };
  const live = liveAgents(agents);
  const hosts = rule.os ? live.filter((a) => a.os_family === rule.os).length : live.length;
  if (hosts === 0) return { state: 'no-host', text: rule.os ? t('No {os} host', { os: OS_NAME[rule.os] }) : t('No host enrolled'), hosts };
  return { state: 'yes', text: tn(hosts, 'Yes, {n} host', 'Yes, {n} hosts'), hosts };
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
    const ms = r.last_hit_at ? Date.parse(r.last_hit_at) : NaN;
    if (!Number.isNaN(ms) && now - ms <= DAY_MS) fired += 1;
  }
  const cannot = rejected + noHost;
  const parts: string[] = [tn(on, '{n} rule is on', '{n} rules are on')];
  if (cannot > 0) {
    const reasons: string[] = [];
    if (rejected) reasons.push(tn(rejected, '{n} rejected by the engine', '{n} rejected by the engine'));
    if (noHost) reasons.push(tn(noHost, '{n} limited to an OS with no enrolled host', '{n} limited to an OS with no enrolled host'));
    parts.push(tn(cannot, '{n} cannot fire ({reasons})', '{n} cannot fire ({reasons})', { reasons: reasons.join(', ') }));
  }
  parts.push(fired === 0 ? t('none fired in the last 24 hours') : tn(fired, '{n} fired in the last 24 hours', '{n} fired in the last 24 hours'));
  const sentence = `${parts.join('; ')}.`;
  const tone = rejected > 0 ? 'bad' : noHost > 0 ? 'warn' : rules.length === 0 ? 'neutral' : 'ok';
  return { total: rules.length, on, cannotFire: { rejected, noHost }, firedLast24h: fired, sentence, tone };
}
