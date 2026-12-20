import type { ModuleReport } from '../../api/types';

export interface CapRow {
  key: string;
  module: string;
  id: string;
  status: string;
  mechanism: string;
  detail: string;
  requires_privilege: boolean;
}

/** Problems first: limited, unavailable, then not implemented, then what works. */
const STATUS_RANK: Record<string, number> = { limited: 0, unavailable: 1, not_implemented: 2, supported: 3 };

export function capabilityRank(status: string): number {
  return STATUS_RANK[status] ?? 4;
}

/** Flat capability rows of an agent's modules, problems first, then by module and capability. */
export function capabilityRows(modules: ModuleReport[]): CapRow[] {
  const rows: CapRow[] = modules.flatMap((m) =>
    (m.capabilities ?? []).map((c) => ({
      key: `${m.manifest?.id}/${c.id}`,
      module: m.manifest?.id ?? '?',
      id: c.id,
      status: c.status,
      mechanism: c.mechanism,
      detail: c.detail,
      requires_privilege: c.requires_privilege,
    })),
  );
  return rows
    .map((r, i) => ({ r, i }))
    .sort((a, b) => capabilityRank(a.r.status) - capabilityRank(b.r.status) || a.r.module.localeCompare(b.r.module) || a.r.id.localeCompare(b.r.id) || a.i - b.i)
    .map((x) => x.r);
}
