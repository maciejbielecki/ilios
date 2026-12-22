// "What this agent collects": the agent's modules (left) and the kinds of events they produce (right), with each
// module's state. Built only from the agent's own module reports; the mapping from module to event kinds is
// docs/architecture/EVENT_VOCABULARY.md §6.1 (modules/dataSources.ts). Modules without a known event kind are
// counted, not drawn.

import type { ModuleReport } from '../../api/types';
import type { FlowEdge, FlowNode } from '../../components/FlowDiagram';
import { categoriesOfModule, categoryLabel } from '../modules/dataSources';

export type ModuleTone = 'ok' | 'warn' | 'bad' | 'off';

/** Coarse state of a module report: off, failing, degraded or fine (the full explanation is on the Modules tab). */
export function moduleTone(m: ModuleReport, health: ModuleReport['health'] | undefined = m.health): ModuleTone {
  if (!m.enabled || health?.state === 'disabled') return 'off';
  if (health?.state === 'failed') return 'bad';
  if (health?.state === 'degraded' || health?.state === 'unavailable') return 'warn';
  return 'ok';
}

const WORD: Record<ModuleTone, string> = { ok: 'collecting', warn: 'degraded', bad: 'failing', off: 'off' };

export interface CollectsGraph {
  nodes: FlowNode[];
  edges: FlowEdge[];
  /** Modules left out because no event kind is known for them. */
  skipped: number;
  /** Modules drawn beyond `max` are not drawn; their count. */
  more: number;
}

export function collectsGraph(modules: readonly ModuleReport[], healthMap: Record<string, ModuleReport['health']> = {}, opts: { max?: number; stale?: boolean } = {}): CollectsGraph {
  const max = opts.max ?? 24;
  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];
  const cats = new Map<string, ModuleTone[]>();
  let skipped = 0;
  let more = 0;
  let drawn = 0;
  const sorted = [...modules].sort((a, b) => (a.manifest?.id ?? '').localeCompare(b.manifest?.id ?? ''));
  for (const m of sorted) {
    const id = m.manifest?.id ?? '';
    const kinds = categoriesOfModule(id);
    if (kinds.length === 0) {
      skipped += 1;
      continue;
    }
    if (drawn >= max) {
      more += 1;
      continue;
    }
    drawn += 1;
    const real = moduleTone(m, healthMap[id] ?? m.health);
    // an agent that is not reporting says nothing about the present: what it last reported is not "OK"
    const tone: ModuleTone | 'neutral' = opts.stale && real === 'ok' ? 'neutral' : real;
    nodes.push({ id: `m:${id}`, label: m.manifest?.name || id, sublabel: opts.stale && real !== 'off' ? `${WORD[real]} when last reported` : WORD[real], tone, column: 0, title: id });
    const toneForCount: ModuleTone = real;
    for (const k of kinds) {
      cats.set(k, [...(cats.get(k) ?? []), toneForCount]);
      edges.push({ from: `m:${id}`, to: `c:${k}`, muted: real === 'off', dashed: real === 'bad' });
    }
  }
  for (const [k, tones] of cats) {
    const live = tones.filter((t) => t === 'ok' || t === 'warn').length;
    nodes.push({ id: `c:${k}`, label: categoryLabel(k), sublabel: live ? `${live} of ${tones.length} ${tones.length === 1 ? 'source' : 'sources'} on` : 'no source on', tone: live ? (opts.stale ? 'neutral' : 'ok') : 'off', column: 1 });
  }
  return { nodes, edges, skipped, more };
}

/** One sentence on an agent's state: reporting or silent, and how many of its modules need a look. */
export function agentSentence(a: { name: string; hostname: string; status: string; online: boolean; often_off?: boolean; last_seen_at: string | null }, modules: readonly ModuleReport[], healthMap: Record<string, ModuleReport['health']> = {}, now: number = Date.now()): { tone: 'ok' | 'warn' | 'bad' | 'off'; text: string } {
  const name = a.name || a.hostname;
  if (a.status === 'revoked') return { tone: 'off', text: `${name}’s identity is revoked: it can no longer connect.` };
  if (a.status === 'disabled') return { tone: 'off', text: `${name} is disabled: it is blocked from connecting until you enable it.` };
  const tones = modules.map((m) => moduleTone(m, healthMap[m.manifest?.id ?? ''] ?? m.health));
  const bad = tones.filter((t) => t === 'bad' || t === 'warn').length;
  const off = tones.filter((t) => t === 'off').length;
  const mods = modules.length === 0 ? 'It has not reported its modules yet.' : bad ? `${bad} of ${modules.length} modules need a look.` : off ? `All modules that are on work; ${off} ${off === 1 ? 'is' : 'are'} off.` : `All ${modules.length} modules work.`;
  if (!a.online) {
    const t = a.last_seen_at ? Date.parse(a.last_seen_at) : NaN;
    const mins = Number.isNaN(t) ? null : Math.max(0, Math.floor((now - t) / 60_000));
    const ago = mins === null ? 'has never reported' : `has been silent for ${mins < 60 ? `${mins} minutes` : mins < 2880 ? `${Math.floor(mins / 60)} hours` : `${Math.floor(mins / 1440)} days`}`;
    if (a.often_off) return { tone: 'off', text: `${name} ${ago}. That is nothing unusual: this computer is marked as often switched off. ${mods}` };
    return { tone: 'warn', text: `${name} ${ago}. Check that the computer is on and the agent service is running. ${mods}` };
  }
  return { tone: bad ? 'warn' : 'ok', text: `${name} is reporting. ${mods}` };
}
