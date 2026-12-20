// Hand-built payloads for the Overview page tests (shapes follow docs/api/REST.md).

import type { AiStatusResponse, DashboardOverview, IncidentListItem, NotificationChannel, NotificationPolicy, Page, RemediationAction } from '../../../api/types';
import { incidentList } from '../incidents';
import aiStatusJson from '../ai/status.json';
import channelsJson from '../integrations/channels.json';
import policiesJson from '../integrations/policies.json';
import { page } from '../incidents';

export function overviewPayload(agents: { total: number; online: number }): DashboardOverview {
  return {
    systems: 1,
    agents: { total: agents.total, online: agents.online, offline: agents.total - agents.online, by_os: { windows: { total: agents.total, online: agents.online } } },
    incidents: { open: 2, by_severity: { medium: 1, high: 1 }, by_status: { open: 1, investigating: 1 } },
    events: { total: 629, by_category: { process: 400, network: 229 } },
    detections: { total: 5 },
    top_rules: [],
    top_hosts: [],
    recent_incidents: [],
  };
}

export const healthyAi = aiStatusJson as unknown as AiStatusResponse;
export const failingAi: AiStatusResponse = {
  ...healthyAi,
  breakers: { p1: { open: true, consecutive_failures: 5 } },
};
export const channels = channelsJson as unknown as NotificationChannel[];
export const policies = policiesJson as unknown as NotificationPolicy[];

/** Incidents list where `severe` of the items are high/critical and unassigned. */
export function severeIncidents(unassigned: number): Page<IncidentListItem> {
  const base = incidentList.items[0]!;
  return page(Array.from({ length: unassigned }, (_, n) => ({ ...base, id: `inc-${n}`, severity: 'high', assignee_id: null, assignee_name: null })));
}

export const emptyRemediations = page<RemediationAction>([]);
