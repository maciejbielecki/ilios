// Pure logic behind the "why is this view empty?" hint: are the collectors that
// feed a view switched off? Inputs are the module catalog (`GET /module-catalog`)
// and the stored module configurations (`GET /module-configs`).

import { type AppliedProfiles, profileAt, profilesOfModule } from '../modules/layers';
import type { ModuleCatalogEntry, ModuleConfig } from '../../api/types';
import { VIEW_MODULES, type ExplorerView } from './eventFields';
import { moduleName } from '../modules/dataSources';
import { t } from '../../i18n';

export interface CollectorInfo {
  id: string;
  name: string;
  /** `on`: enabled for at least some agents; `off`: switched off everywhere. */
  state: 'on' | 'off';
}

export type CollectorVerdict =
  /** Every collector of the view that this server knows is switched off for all agents. */
  | { kind: 'off'; collectors: CollectorInfo[] }
  /** At least one collector of the view is enabled. */
  | { kind: 'on'; collectors: CollectorInfo[] }
  /** Nothing known about the collectors of this view. */
  | { kind: 'unknown' };

function entryId(e: ModuleCatalogEntry): string {
  return e.manifest?.id ?? e.id ?? '';
}

function entryName(e: ModuleCatalogEntry): string {
  return moduleName(entryId(e), e.manifest?.name ?? e.name);
}

function entryDefault(e: ModuleCatalogEntry): boolean | undefined {
  return e.manifest?.enabled_by_default;
}

/**
 * Decide whether the collectors feeding `view` are enabled. A module counts as
 * enabled when its global configuration enables it (or, without one, the
 * collection profile, else its `enabled_by_default`), or when any
 * system/agent override or profile enables it.
 */
export function collectorVerdict(
  view: ExplorerView,
  catalog: readonly ModuleCatalogEntry[],
  configs: readonly ModuleConfig[],
  applied?: AppliedProfiles,
): CollectorVerdict {
  const known: CollectorInfo[] = [];
  for (const id of VIEW_MODULES[view]) {
    const entry = catalog.find((e) => entryId(e) === id);
    const rows = configs.filter((c) => c.module_id === id);
    const global = rows.find((c) => c.scope_type === 'global');
    const base = global ? global.enabled : (profileAt(id, 'global', null, [], applied)?.module.enabled ?? (entry ? entryDefault(entry) : undefined));
    if (base === undefined && rows.length === 0) continue; // nothing is known about this module
    const scopedOn = rows.some((c) => c.scope_type !== 'global' && c.enabled) || (!global && profilesOfModule(id, applied).some((p) => p.module.enabled));
    known.push({ id, name: entry ? entryName(entry) : id, state: base === true || scopedOn ? 'on' : 'off' });
  }
  if (known.length === 0) return { kind: 'unknown' };
  return known.every((c) => c.state === 'off') ? { kind: 'off', collectors: known } : { kind: 'on', collectors: known };
}

/** "The Database security collector (agent.database) is turned off for all agents." */
export function offSentence(collectors: readonly CollectorInfo[]): string {
  const off = collectors.filter((c) => c.state === 'off');
  if (off.length === 1) {
    const c = off[0] as CollectorInfo;
    return t('The {name} collector ({id}) is turned off for all agents.', { name: c.name, id: c.id });
  }
  return t('The collectors that feed this view ({collectors}) are turned off for all agents.', { collectors: off.map((c) => `${c.name} (${c.id})`).join(', ') });
}
