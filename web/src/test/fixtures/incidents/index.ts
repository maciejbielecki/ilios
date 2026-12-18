// Payloads captured from a live ILIOS server (2026-12-17), trimmed; host and
// user names neutralised (WIN-HOST-01, operator, admin).

import type {
  Detection,
  Incident,
  IncidentEventRow,
  IncidentListItem,
  IncidentStats,
  Page,
  RemediationAction,
  RemediationCatalogEntry,
  RemediationPolicy,
  TimelineEntry,
} from '../../../api/types';
import detail from './incident-detail.json';
import list from './incidents-list.json';
import stats from './stats.json';
import timeline from './timeline.json';
import events from './events.json';
import detections from './detections.json';
import rem from './remediations.json';

export const incidentDetail = detail as Incident;
export const incidentList = list as Page<IncidentListItem>;
export const incidentStats = stats as IncidentStats;
export const incidentTimeline = timeline as Page<TimelineEntry>;
export const incidentEvents = events as Page<IncidentEventRow>;
export const incidentDetections = detections as Page<Detection>;
export const remProposedManual = rem.proposedManual as RemediationAction;
export const remApprovedManual = rem.approvedManual as RemediationAction;
export const remBlocked = rem.blocked as RemediationAction;
export const remServerSucceeded = rem.serverSucceeded as RemediationAction;
// JSON array literal types merge the per-entry schemas into `prop?: undefined` unions, which do not overlap JsonSchema
export const remCatalog = rem.catalog as unknown as RemediationCatalogEntry[];
export const remPolicies = rem.policies as Page<RemediationPolicy>;

export function page<T>(items: T[]): Page<T> {
  return { items, total: items.length, limit: 50, offset: 0 };
}
