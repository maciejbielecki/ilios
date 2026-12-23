// Collection profiles in words. Pure.

import type { ProfileAssignment, ProfileDiff } from '../../api/operations';
import type { ScopeType } from '../../api/types';
import { labelForKey } from '../../lib/schema';
import { t, tid, tn } from '../../i18n';

/** The state without a profile, as the server calls it. */
export const NO_PROFILE = 'custom';

export const profileName = (id: string, name?: string): string => (id === NO_PROFILE ? t('No profile') : tid(`profile.${id}`, name ?? id));
export const profileDescription = (id: string, description?: string): string =>
  id === NO_PROFILE ? t('Computers use the defaults and your own settings.') : tid(`profile.${id}.description`, description ?? '');

export const assignedTo = (items: readonly ProfileAssignment[], scope: ScopeType, id: string | null): ProfileAssignment | undefined =>
  items.find((a) => a.scope_type === scope && (scope === 'global' || a.scope_id === id));

const POLICY_FIELD: Record<string, string> = {
  heartbeat_interval_secs: t('Heartbeat interval (seconds)'),
  buffer_max_mb: t('Local buffer limit (MiB)'),
};
export const fieldLabel = (moduleId: string | null, field: string): string => (moduleId === null ? (POLICY_FIELD[field] ?? labelForKey(field)) : labelForKey(field));

export function valueWord(v: unknown): string {
  if (v === null || v === undefined) return t('not set');
  if (typeof v === 'boolean') return v ? t('yes') : t('no');
  return typeof v === 'string' || typeof v === 'number' ? String(v) : JSON.stringify(v);
}

export function changeWords(c: ProfileDiff['changes'][number]): string {
  if (c.field === 'enabled') return c.to === true ? t('is turned on') : t('is turned off');
  return t('{field}: {from} → {to}', { field: fieldLabel(c.module_id, c.field), from: valueWord(c.from), to: valueWord(c.to) });
}

export function keptWords(k: ProfileDiff['kept'][number]): string {
  if (k.field === 'enabled') return k.value === true ? t('stays on') : t('stays off');
  return t('{field} stays {value}', { field: fieldLabel(k.module_id, k.field), value: valueWord(k.value) });
}

/** The lead sentence of the preview. */
export function diffSentence(d: ProfileDiff): string {
  if (d.agents_affected === 0) return t('No computer is affected now. Computers that join later get the profile.');
  if (d.changes.length === 0) return t('Nothing changes: the computers already work this way.');
  return tn(d.agents_affected, 'Something changes on {changed} of {n} computer.', 'Something changes on {changed} of {n} computers.', { changed: d.agents_changed });
}

/** Entries of a list by module, in the order they first appear; the agent's own settings have the key "". */
export function byModule<E extends { module_id: string | null }>(items: readonly E[]): [string, E[]][] {
  const out = new Map<string, E[]>();
  for (const i of items) out.set(i.module_id ?? '', [...(out.get(i.module_id ?? '') ?? []), i]);
  return [...out];
}
