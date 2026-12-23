// The levels of agent settings (all agents, one system, one agent): names, and which level decides.

import type { Agent, ModuleConfig, ScopeType, SystemRecord } from '../../api/types';
import { shortId } from '../../lib/format';
import { t } from '../../i18n';

export function scopeLabel(scope: string, id: string | null, systems: SystemRecord[], agents: Agent[]): string {
  if (scope === 'global') return t('All agents');
  if (scope === 'system') return t('System {name}', { name: systems.find((s) => s.id === id)?.name ?? shortId(id) });
  const a = agents.find((x) => x.id === id);
  return t('Agent {name}', { name: a ? a.name || a.hostname : shortId(id) });
}

/** Short name of the audience of a scope, for button labels: "all agents", "Web shop", "web-01". */
export function scopeName(scope: string, id: string | null, systems: SystemRecord[], agents: Agent[]): string {
  if (scope === 'global') return t('all agents');
  if (scope === 'system') return systems.find((s) => s.id === id)?.name ?? shortId(id);
  const a = agents.find((x) => x.id === id);
  return a ? a.name || a.hostname : shortId(id);
}

export type LevelKind = 'default' | 'inherited' | 'custom';
/**
 * How a module is configured at the chosen level: untouched ("Default"),
 * set at a broader level ("Inherited from …") or set right here.
 */
export function levelState(
  moduleId: string,
  scopeType: ScopeType,
  scopeId: string | null,
  configs: ModuleConfig[],
  agents: Agent[],
  systems: SystemRecord[] = [],
): { kind: LevelKind; label: string } {
  const mine = configs.filter((c) => c.module_id === moduleId);
  const at = (scope: ScopeType, id: string | null) => mine.some((c) => c.scope_type === scope && (scope === 'global' ? !c.scope_id : c.scope_id === id));
  if (at(scopeType, scopeId)) return { kind: 'custom', label: t('Customised here') };
  if (scopeType === 'agent') {
    const sysId = agents.find((a) => a.id === scopeId)?.system_id ?? null;
    if (sysId && at('system', sysId)) {
      const name = systems.find((x) => x.id === sysId)?.name;
      return { kind: 'inherited', label: name ? t('Inherited from {name}', { name }) : t('Inherited from its system') };
    }
  }
  if (scopeType !== 'global' && at('global', null)) return { kind: 'inherited', label: t('Inherited from all agents') };
  return { kind: 'default', label: t('Default') };
}

function defaultTitle(global: boolean, on: boolean | undefined): string {
  if (global) {
    if (on === undefined) return t("Nothing was saved for any agent: the module's built-in defaults apply.");
    return on
      ? t("Nothing was saved for any agent: the module's built-in defaults apply (turned on by default).")
      : t("Nothing was saved for any agent: the module's built-in defaults apply (turned off by default).");
  }
  if (on === undefined) return t("Nothing was saved here or at a broader level: the module's built-in defaults apply.");
  return on
    ? t("Nothing was saved here or at a broader level: the module's built-in defaults apply (turned on by default).")
    : t("Nothing was saved here or at a broader level: the module's built-in defaults apply (turned off by default).");
}

/** Wording and tooltip of a level state, for the scope the page is looking at. */
export function levelText(st: { kind: LevelKind; label: string }, scopeType: ScopeType, enabledByDefault?: boolean): { label: string; title: string } {
  if (st.kind === 'custom') {
    const label = scopeType === 'global' ? t('Customised for all agents') : t('Customised here');
    return { label, title: t('Settings were saved for exactly this level, so they apply here and win over broader levels.') };
  }
  if (st.kind === 'inherited') {
    return { label: st.label, title: t('Nothing is saved for this level; the setting of a broader level applies.') };
  }
  return {
    label: t('Default'),
    title: defaultTitle(scopeType === 'global', enabledByDefault),
  };
}

/** Whether a module is on at the chosen level: the narrowest saved setting wins, else the manifest default. */
export function effectiveEnabled(
  moduleId: string,
  scopeType: ScopeType,
  scopeId: string | null,
  configs: ModuleConfig[],
  agents: Agent[],
  enabledByDefault: boolean,
): { enabled: boolean; onElsewhere: number } {
  const mine = configs.filter((c) => c.module_id === moduleId);
  const at = (scope: ScopeType, id: string | null) => mine.find((c) => c.scope_type === scope && (scope === 'global' ? !c.scope_id : c.scope_id === id));
  const sysId = scopeType === 'agent' ? (agents.find((a) => a.id === scopeId)?.system_id ?? null) : null;
  const chain = [
    scopeType === 'agent' ? at('agent', scopeId) : undefined,
    scopeType === 'agent' ? (sysId ? at('system', sysId) : undefined) : scopeType === 'system' ? at('system', scopeId) : undefined,
    at('global', null),
  ];
  const hit = chain.find((c) => c !== undefined);
  const enabled = hit ? hit.enabled : enabledByDefault;
  const narrower = scopeType === 'global' ? mine.filter((c) => c.scope_type !== 'global') : scopeType === 'system' ? mine.filter((c) => c.scope_type === 'agent' && agents.find((a) => a.id === c.scope_id)?.system_id === scopeId) : [];
  return { enabled, onElsewhere: enabled ? 0 : narrower.filter((c) => c.enabled).length };
}
