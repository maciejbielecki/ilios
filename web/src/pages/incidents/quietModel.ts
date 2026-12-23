// "Don't alert again": which program, computer and rule an incident is about, what a suppression made from
// them hides (in whole sentences), and the body for POST /suppressions. Pure functions; the dialog is QuietModal.

import type { Detection, Incident, IncidentEventRow } from '../../api/types';
import { incidentRef } from '../../lib/format';
import { t } from '../../i18n';

export interface QuietProgram {
  /** `process.exe` when the events carry a full path (safer: another program with the same name still alerts). */
  field: 'process.exe' | 'process.name';
  value: string;
}

export interface QuietComputer {
  id: string;
  name: string;
}

export interface QuietRule {
  id: string;
  name: string;
  /** False for detections that do not come from the rule list (behaviour analytics, threat indicators, plugins). */
  listed: boolean;
}

export interface QuietOptions {
  programs: QuietProgram[];
  computers: QuietComputer[];
  rules: QuietRule[];
}

export interface QuietSelection {
  program: QuietProgram | null;
  computer: QuietComputer | null;
  rule: QuietRule | null;
}

/** Distinct values, the most frequent first (first seen wins a tie). */
function ranked<T>(items: readonly T[], key: (entry: T) => string): T[] {
  const seen = new Map<string, { item: T; n: number }>();
  for (const i of items) {
    const k = key(i).toLowerCase();
    const e = seen.get(k);
    if (e) e.n += 1;
    else seen.set(k, { item: i, n: 1 });
  }
  return [...seen.values()].sort((a, b) => b.n - a.n).map((e) => e.item);
}

export function quietOptions(incident: Incident, detections: readonly Detection[], events: readonly IncidentEventRow[]): QuietOptions {
  const programs = events.flatMap((e): QuietProgram[] => {
    const p = e.data?.process;
    if (p?.exe) return [{ field: 'process.exe', value: p.exe }];
    return p?.name ? [{ field: 'process.name', value: p.name }] : [];
  });
  const computers = detections.flatMap((d): QuietComputer[] => (d.agent_id ? [{ id: d.agent_id, name: d.agent_name || d.host || d.agent_id }] : []));
  if (computers.length === 0 && incident.agent_id) computers.push({ id: incident.agent_id, name: incident.agent_name || incident.host || incident.agent_id });
  const rules = detections.map((d): QuietRule => ({ id: d.rule_id, name: d.rule_name || d.rule_id, listed: d.source === 'rule' }));
  if (rules.length === 0 && incident.rule_id) rules.push({ id: incident.rule_id, name: incident.rule?.name || incident.rule_id, listed: incident.source === 'rule' });
  return {
    programs: ranked(programs, (p) => p.value),
    computers: ranked(computers, (c) => c.id),
    rules: ranked(rules.filter((r) => r.id), (r) => r.id),
  };
}

/** The narrowest choice: everything the incident offers. */
export function narrowest(o: QuietOptions): QuietSelection {
  return { program: o.programs[0] ?? null, computer: o.computers[0] ?? null, rule: o.rules[0] ?? null };
}

export interface QuietPreview {
  text: string;
  /** Set when the choice hides much more than this one case. */
  warning: string | null;
}

/** What will be hidden, one whole sentence per combination (nothing is glued together, so it can be translated). */
export function quietPreview(s: QuietSelection): QuietPreview | null {
  const rule = s.rule?.name;
  const program = s.program?.value;
  const computer = s.computer?.name;
  if (rule && program && computer) {
    return { text: t('ILIOS will not alert you when the rule “{rule}” finds the program {program} on the computer {computer}. Everything else still alerts you.', { rule, program, computer }), warning: null };
  }
  if (rule && program) {
    return { text: t('ILIOS will not alert you when the rule “{rule}” finds the program {program} on any computer. Other programs still alert you.', { rule, program }), warning: null };
  }
  if (rule && computer) {
    return { text: t('ILIOS will not alert you when the rule “{rule}” finds anything on the computer {computer}. Other rules and other computers still alert you.', { rule, computer }), warning: null };
  }
  if (program && computer) {
    return {
      text: t('ILIOS will not alert you about the program {program} on the computer {computer}, whatever rule finds it.', { program, computer }),
      warning: t('An attacker who misuses this program on this computer would not be reported. Add the rule to hide less.'),
    };
  }
  if (rule) {
    return {
      text: t('ILIOS will not alert you about anything the rule “{rule}” finds, on any computer.', { rule }),
      warning: t('This switches the rule off for every computer. Add the program or the computer to hide less.'),
    };
  }
  if (program) {
    return {
      text: t('ILIOS will not alert you about the program {program} on any computer, whatever rule finds it.', { program }),
      warning: t('An attacker who misuses this program would not be reported anywhere. Add the rule or the computer to hide less.'),
    };
  }
  if (computer) {
    return {
      text: t('ILIOS will not alert you about anything that happens on the computer {computer}.', { computer }),
      warning: t('This hides every alert of this computer, real attacks included. Add the rule or the program to hide less.'),
    };
  }
  return null;
}

export const QUIET_PERIODS = [
  { value: '7', label: t('For 7 days') },
  { value: '30', label: t('For 30 days') },
  { value: '90', label: t('For 90 days') },
  { value: '', label: t('Forever') },
] as const;

/** Expiry of a period in days; the empty value never expires. */
export function quietUntil(days: string, now: number = Date.now()): string | null {
  return days ? new Date(now + Number(days) * 86_400_000).toISOString() : null;
}

/** Body of `POST /suppressions`. Every chosen part must match, so more parts hide less. */
export function quietBody(inc: Incident, s: QuietSelection, days: string, note: string, now?: number) {
  const conditions: Record<string, string> = {};
  if (s.program) conditions[s.program.field] = s.program.value;
  // the server accepts `rule_id` only for rules of the rule list; other detections are matched by their own field
  if (s.rule && !s.rule.listed) conditions['detection.rule_id'] = s.rule.id;
  const file = s.program?.value.split(/[\\/]/).pop();
  const name = [s.rule?.name, file, s.computer?.name].filter(Boolean).join(' · ');
  return {
    name: name.slice(0, 200),
    // stored on the server and read by everybody, whatever language they use: not translated
    reason: [`Created from ${incidentRef(inc)}.`, note.trim()].filter(Boolean).join(' ').slice(0, 2000),
    rule_id: s.rule?.listed ? s.rule.id : null,
    agent_id: s.computer?.id ?? null,
    conditions,
    expires_at: quietUntil(days, now),
  };
}
