// Which computers have the published agent build, from what the API gives: the agent list (version, system type, online)
// and, for "manual installation required", the last error each agent reports in its detail.

import type { StagedAgentUpdate } from '../../api/operations';
import type { Agent } from '../../api/types';

/** Same order as the server's `compare_versions` (crates/ilios-core/src/version.rs). */
export function compareVersions(a: string, b: string): number {
  const split = (v: string) => {
    const s = v.trim().replace(/^v+/, '').split('+')[0]!;
    const dash = s.indexOf('-');
    return dash < 0 ? { core: s.split('.'), pre: null } : { core: s.slice(0, dash).split('.'), pre: s.slice(dash + 1) };
  };
  const text = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  const [x, y] = [split(a), split(b)];
  for (let i = 0; i < Math.max(x.core.length, y.core.length); i++) {
    const [p, q] = [x.core[i] ?? '0', y.core[i] ?? '0'];
    const d = /^\d+$/.test(p) && /^\d+$/.test(q) ? Number(p) - Number(q) : text(p, q);
    if (d !== 0) return Math.sign(d);
  }
  if (x.pre === null || y.pre === null) return x.pre === y.pre ? 0 : x.pre === null ? 1 : -1;
  return text(x.pre, y.pre);
}

export interface UpdateProgress {
  updated: Agent[];
  /** Older than the build and connected: takes the build at one of the next check-ins, or reports why not. */
  waiting: Agent[];
  offline: Agent[];
}

/** Active agents for whose system type a build is offered, against the newest such build. */
export function updateProgress(agents: readonly Agent[], builds: readonly StagedAgentUpdate[]): UpdateProgress {
  const newest = new Map<string, string>();
  for (const b of builds) {
    // nobody is offered a build whose rollout stopped or was given up
    if (!b.enabled || b.rollout?.state === 'stopped' || b.rollout?.state === 'aborted') continue;
    const key = `${b.os}/${b.arch}`;
    const have = newest.get(key);
    if (have === undefined || compareVersions(b.version, have) > 0) newest.set(key, b.version);
  }
  const out: UpdateProgress = { updated: [], waiting: [], offline: [] };
  for (const a of agents) {
    const target = newest.get(`${a.os_family}/${a.arch}`);
    if (target === undefined || a.status !== 'active') continue;
    if (compareVersions(a.agent_version, target) >= 0) out.updated.push(a);
    else (a.online ? out.waiting : out.offline).push(a);
  }
  return out;
}

export type UpdateTrouble = 'manual' | 'failed';

/** What an agent reports about an update it did not install (crates/ilios-agent/src/transport/link.rs), or null. */
export function updateTrouble(lastError: string | null | undefined): UpdateTrouble | null {
  if (!lastError || !/^update\b/i.test(lastError)) return null;
  if (lastError.includes('manual installation required')) return 'manual';
  return /rejected|failed/.test(lastError) ? 'failed' : null;
}
