// A staged agent update in words, and the form for its plan. Pure.

import type { Rollout, RolloutMember, RolloutMemberState, RolloutPlan } from '../../api/operations';
import type { LifecycleStep } from '../../components/Lifecycle';
import { humanize } from '../../lib/format';
import { durationWords } from '../integrations/notify';
import { t, tc, tn } from '../../i18n';

/** Neither finished nor given up: somebody may still have to act on it. */
export const isOpen = (r: Rollout | null | undefined): r is Rollout => r?.state === 'running' || r?.state === 'paused' || r?.state === 'stopped';

export function stageName(s: Rollout['stages'][number]): string {
  if (s.test_group) return t('Test group');
  return s.percent === null || s.percent >= 100 ? t('All computers') : t('{percent}% of the computers', { percent: s.percent });
}

/** Computers with a problem: those that failed and those that went silent after the update. */
export const inTrouble = (r: Rollout): number => (r.counts.failed ?? 0) + (r.counts.silent ?? 0);
/** Those that can install the build themselves: the ones the failure limit counts. */
const able = (r: Rollout): number => r.counts.total - (r.counts.manual ?? 0);

export function rolloutSentence(r: Rollout, version: string): { tone: 'ok' | 'warn' | 'bad' | 'neutral'; text: string } {
  const v = { version };
  switch (r.state) {
    case 'running':
      return r.stage === null
        ? { tone: 'neutral', text: t('Version {version} goes out in stages. The first computers are being chosen, which takes up to a minute.', v) }
        : {
            tone: 'ok',
            text: t('Version {version} goes out in stages, now in stage {stage} of {stages}. The next stage begins by itself when the updated computers have worked for {time}.', {
              version, stage: r.stage + 1, stages: r.stages.length, time: durationWords(r.soak_minutes * 60),
            }),
          };
    case 'paused':
      return { tone: 'warn', text: t('Version {version} is paused. No other computer gets it until you continue. Computers that have it keep it.', v) };
    case 'stopped':
      return inTrouble(r) > 0
        ? {
            tone: 'bad',
            text: tn(inTrouble(r), 'ILIOS stopped version {version}, because {n} of {total} computers has a problem with it. No other computer gets it.', 'ILIOS stopped version {version}, because {n} of {total} computers have a problem with it. No other computer gets it.', {
              version, total: able(r),
            }),
          }
        : { tone: 'warn', text: t('ILIOS stopped version {version}. The computers that had a problem with it work again, so you can continue.', v) };
    case 'aborted':
      return { tone: 'neutral', text: t('The rollout of version {version} was given up. No other computer gets it. Computers that have it keep it.', v) };
    case 'done':
      return { tone: 'ok', text: t('Version {version} went through all stages and is offered to every computer.', v) };
  }
}

export function rolloutSteps(r: Rollout): LifecycleStep[] {
  const at = r.stage ?? 0;
  return r.stages.map((s, i) => ({
    id: String(i),
    label: stageName(s),
    state: r.state === 'done' || i < at ? 'done' : i > at ? 'upcoming' : r.state === 'stopped' ? 'failed' : 'current',
    caption: i === at && r.state === 'paused' ? t('paused') : undefined,
  }));
}

const MEMBER: Record<RolloutMemberState, string> = {
  failed: tc('rollout', 'Update failed'),
  silent: t('Silent since the update'),
  manual: t('To be installed by hand'),
  waiting: t('Waiting for the computer'),
  installing: t('Installing'),
  updated: t('Updated, being watched'),
  healthy: t('Updated and working'),
};
/** A state that a newer server added keeps the name it has there. */
export const memberWord = (s: string): string => MEMBER[s as RolloutMemberState] ?? humanize(s);

/** The states with at least one computer: those that need somebody first, unknown ones last. */
export function memberCounts(r: Rollout): [state: string, computers: number][] {
  const known = Object.keys(MEMBER);
  const other = Object.keys(r.counts).filter((k) => k !== 'total' && !known.includes(k));
  return [...known, ...other].map((k): [string, number] => [k, r.counts[k] ?? 0]).filter(([, n]) => n > 0);
}

/** The current stage has only computers that cannot update themselves, and the build has not worked anywhere yet: the server waits. */
export function waitsForHands(r: Rollout, agents: readonly RolloutMember[] | undefined): boolean {
  const now = (agents ?? []).filter((a) => a.stage === r.stage);
  return r.state === 'running' && !r.counts.healthy && now.length > 0 && now.every((a) => a.state === 'manual');
}

export const troubled = (agents: readonly RolloutMember[] | undefined): RolloutMember[] => (agents ?? []).filter((a) => a.state === 'failed' || a.state === 'silent');

/** What the "Offered" column says about a build. */
export function offerWord(r: Rollout | null | undefined, enabled: boolean): { word: string; tone: 'good' | 'info' | 'warn' | 'bad' | 'muted' } {
  if (!enabled) return { word: t('To nobody'), tone: 'muted' };
  switch (r?.state) {
    case 'running':
      return { word: t('In stages'), tone: 'info' };
    case 'paused':
      return { word: tc('rollout', 'Paused'), tone: 'warn' };
    case 'stopped':
      return { word: tc('rollout', 'Stopped'), tone: 'bad' };
    case 'aborted':
      return { word: t('To nobody, given up'), tone: 'muted' };
    default:
      return { word: t('To everybody'), tone: 'good' };
  }
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

export interface PlanForm {
  test: 'none' | 'system' | 'agents';
  system: string;
  agents: string[];
  percents: string;
  soak_minutes: number;
  max_failed_percent: string;
}

export const newPlan = (): PlanForm => ({ test: 'none', system: '', agents: [], percents: '10, 50', soak_minutes: 60, max_failed_percent: '10' });

export function planOf(f: PlanForm): { plan: RolloutPlan; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const parts = f.percents.split(/[\s,;%]+/).filter(Boolean).map(Number);
  if (parts.length === 0 || parts.length > 5 || parts.some((n, i) => !Number.isInteger(n) || n < 1 || n > 100 || (i > 0 && n <= (parts[i - 1] as number)))) {
    errors.percents = t('Enter up to five growing numbers from 1 to 100, for example 10, 50.');
  }
  const failed = Number(f.max_failed_percent);
  if (f.max_failed_percent.trim() === '' || !Number.isInteger(failed) || failed < 0 || failed > 50) errors.max_failed_percent = t('Enter a number from 0 to 50.');
  if (f.test === 'system' && !f.system) errors.test_system_id = t('Choose a system.');
  if (f.test === 'agents' && f.agents.length === 0) errors.test_agents = t('Choose at least one computer.');
  return {
    plan: {
      test_agents: f.test === 'agents' ? f.agents : [],
      test_system_id: f.test === 'system' ? f.system : null,
      percents: parts,
      soak_minutes: f.soak_minutes,
      max_failed_percent: failed,
    },
    errors,
  };
}
