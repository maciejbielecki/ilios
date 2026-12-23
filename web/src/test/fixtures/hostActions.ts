// `GET /agents/{id}/response` and remediation rows of host actions, as docs/api/REST.md describes them.

import type { HostOrder, HostResponse, OrderState } from '../../api/hostActions';
import type { RemediationAction } from '../../api/types';
import { remProposedManual } from './incidents';

const KINDS = ['isolate_host', 'release_host', 'stop_process'] as const;
const LABELS = { isolate_host: 'Isolate host (by the agent)', release_host: 'End the isolation (by the agent)', stop_process: 'Stop process (by the agent)' };
const soon = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();

export function hostResponse(o: Partial<HostResponse> = {}, not?: { code: string; reason: string }): HostResponse {
  return {
    host_actions: true,
    reported: { enabled: true, actions: [...KINDS], unavailable: {} },
    actions: KINDS.map((k) => ({ action_type: `agent_${k}`, label: LABELS[k], possible: !not, code: not?.code ?? null, reason: not?.reason ?? null })),
    isolation: null,
    orders: [],
    ...o,
  };
}

export const switchedOff = () =>
  hostResponse({ host_actions: false, reported: { enabled: false, actions: [], unavailable: {} } }, { code: 'host_actions_disabled', reason: 'host actions are switched off on the server (setting remediation.host_actions)' });

export function hostOrder(state: OrderState, o: Partial<HostOrder> = {}): HostOrder {
  return {
    id: `order-${state}`, remediation_id: 'rem-host', action: 'isolate_host', params: { hours: 4 }, approved_by: 'admin', state, detail: '',
    created_at: soon(-1), expires_at: soon(14), delivered_at: null, finished_at: null, released_at: null, released_reason: null, ...o,
  };
}

export function hostRemediation(o: Partial<RemediationAction> = {}): RemediationAction {
  return {
    ...remProposedManual, id: 'rem-host', incident_id: null, incident_ref: null, action_type: 'agent_isolate_host', label: LABELS.isolate_host, executor: 'agent', risk: 'high',
    params: { hours: 4 }, rationale: 'ransomware note found', proposed_by: 'u-anna', proposed_by_name: 'anna', order: null, ...o,
  };
}

export const isolation = (minutes = 180, confirmed = true) => ({ order_id: 'order-executed', since: soon(-60), until: soon(minutes), confirmed });
export const STOP_PARAMS = { event_id: 'ev-1', pid: 4242, start_time: '2026-12-17T10:00:00Z', exe: 'C:\\Users\\bob\\evil.exe' };
