// What applies to a module at a level, from the bottom: the module's defaults, one collection profile, then the
// settings saved for all agents, the system and the agent. The server puts them together the same way
// (crates/ilios-server/src/agents/config.rs `layer`).

import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { CollectionProfile, ProfileAssignment } from '../../api/operations';
import type { Agent, ListResponse, ModuleConfig, ScopeType } from '../../api/types';
import { assignedTo, profileName } from './profileText';

type Settings = Record<string, unknown>;

/** The collection profiles and where they are applied. */
export interface AppliedProfiles {
  profiles: CollectionProfile[];
  assignments: ProfileAssignment[];
}

/** `data` is undefined until both lists are there; a server without collection profiles has none applied. */
export function useAppliedProfiles(allowed = true): { data: AppliedProfiles | undefined; error: unknown; refetch: () => void } {
  const profiles = useApiQuery<ListResponse<CollectionProfile>>(allowed ? '/collection-profiles' : null);
  const assignments = useApiQuery<ListResponse<ProfileAssignment>>(allowed ? '/collection-profiles/assignments' : null);
  const known = [profiles, assignments].every((q) => q.data !== undefined || q.error?.isUnavailable);
  const failed = [profiles, assignments].find((q) => q.data === undefined && q.error && !q.error.isUnavailable);
  return {
    data: known ? { profiles: asItems(profiles.data), assignments: asItems(assignments.data) } : undefined,
    error: failed?.error ?? null,
    refetch: () => {
      void profiles.refetch();
      void assignments.refetch();
    },
  };
}

export interface ProfileSource {
  assignment: ProfileAssignment;
  name: string;
  /** What the profile sets for the module. */
  module: CollectionProfile['modules'][string];
  /** The applied version is older than the one this server describes, so its values may differ. */
  outdated: boolean;
}

function source(a: ProfileAssignment, moduleId: string, applied: AppliedProfiles): ProfileSource | null {
  const p = applied.profiles.find((x) => x.id === a.profile);
  const module = p?.modules[moduleId];
  return p && module ? { assignment: a, name: profileName(p.id, p.name), module, outdated: a.newer_version !== null } : null;
}

/** Every place where an applied profile sets the module. */
export function profilesOfModule(moduleId: string, applied: AppliedProfiles | undefined): ProfileSource[] {
  return (applied?.assignments ?? []).flatMap((a) => source(a, moduleId, applied!) ?? []);
}

/** The assignment that counts at a level. Of several profiles only the most specific one counts, as a whole. */
function countingAssignment(scopeType: ScopeType, scopeId: string | null, agents: Agent[], applied: AppliedProfiles | undefined): ProfileAssignment | undefined {
  const systemId = scopeType === 'agent' ? (agents.find((a) => a.id === scopeId)?.system_id ?? null) : scopeType === 'system' ? scopeId : null;
  const at = (scope: ScopeType, id: string | null) => assignedTo(applied?.assignments ?? [], scope, id);
  return (scopeType === 'agent' ? at('agent', scopeId) : undefined) ?? (systemId ? at('system', systemId) : undefined) ?? at('global', null);
}

export function countingProfile(scopeType: ScopeType, scopeId: string | null, agents: Agent[], applied: AppliedProfiles | undefined): CollectionProfile | undefined {
  const a = countingAssignment(scopeType, scopeId, agents, applied);
  return applied?.profiles.find((p) => p.id === a?.profile);
}

/** What the profile of a level sets for the module. */
export function profileAt(moduleId: string, scopeType: ScopeType, scopeId: string | null, agents: Agent[], applied: AppliedProfiles | undefined): ProfileSource | null {
  const a = countingAssignment(scopeType, scopeId, agents, applied);
  return a && applied ? source(a, moduleId, applied) : null;
}

const isObject = (v: unknown): v is Settings => !!v && typeof v === 'object' && !Array.isArray(v);
const same = (a: unknown, b: unknown): boolean =>
  isObject(a) && isObject(b) ? [...new Set([...Object.keys(a), ...Object.keys(b)])].every((k) => same(a[k], b[k])) : JSON.stringify(a) === JSON.stringify(b);

/** `over` on top of `base`: objects merge, everything else replaces. */
export function mergeSettings(base: Settings, over: Settings): Settings {
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) out[k] = isObject(out[k]) && isObject(v) ? mergeSettings(out[k], v) : v;
  return out;
}

/** `target` with what differs between `before` and `after`, and nothing else. */
export function withChanges(target: Settings, before: Settings, after: Settings): Settings {
  const out = { ...target };
  for (const k of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const [b, a] = [before[k], after[k]];
    if (same(b, a)) continue;
    if (a === undefined) delete out[k];
    else out[k] = isObject(a) && isObject(b) ? withChanges(isObject(out[k]) ? out[k] : {}, b, a) : a;
  }
  return out;
}

/** What is in effect at the level of all agents or of one system. (One agent: `GET /agents/{id}/config`.) */
export function moduleAt(
  defaults: { enabled: boolean; settings: Settings },
  profile: ProfileSource | null,
  configs: ModuleConfig[],
  systemId: string | null,
): { enabled: boolean; settings: Settings } {
  const own = [configs.find((c) => c.scope_type === 'global'), systemId ? configs.find((c) => c.scope_type === 'system' && c.scope_id === systemId) : undefined];
  return [profile?.module, ...own].reduce<{ enabled: boolean; settings: Settings }>(
    (acc, l) => (l ? { enabled: l.enabled, settings: mergeSettings(acc.settings, l.settings ?? {}) } : acc),
    defaults,
  );
}
