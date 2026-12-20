// Which detections (and so incidents) an event belongs to, from the detections the page already loaded
// (GET /detections: `event_ids` per detection; there is no "detections of this event" endpoint).

import type { Detection } from '../../api/types';

export function detectionsByEvent(list: readonly Detection[] | undefined): Map<string, Detection[]> {
  const out = new Map<string, Detection[]>();
  for (const d of list ?? []) {
    if (d.suppressed) continue;
    for (const id of Array.isArray(d.event_ids) ? d.event_ids : []) {
      const arr = out.get(id);
      if (arr) arr.push(d);
      else out.set(id, [d]);
    }
  }
  return out;
}

/** Detection counts per event id (for the badge on a process node). */
export function detectionCounts(byEvent: ReadonlyMap<string, readonly Detection[]>): Map<string, number> {
  return new Map([...byEvent].map(([id, ds]) => [id, ds.length]));
}

export interface RelatedIncident {
  id: string;
  ref: string | null;
  detections: number;
}

/** The incidents behind a set of detections (distinct, in the order met). */
export function incidentsOf(ds: readonly Detection[]): RelatedIncident[] {
  const out = new Map<string, RelatedIncident>();
  for (const d of ds) {
    if (!d.incident_id) continue;
    const cur = out.get(d.incident_id);
    if (cur) cur.detections++;
    else out.set(d.incident_id, { id: d.incident_id, ref: d.incident_ref, detections: 1 });
  }
  return [...out.values()];
}
