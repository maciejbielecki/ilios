// Host actions: what an agent does to its own computer by a signed order of the server (docs/api/REST.md
// "Host actions"): isolate it, end the isolation, stop one process.

import { useQuery } from '@tanstack/react-query';
import { api, asItems, type ApiError } from './client';
import { apiKey, retryInOutage, type ApiQueryKey } from './hooks';
import type { ListResponse, RemediationAction, Timestamp, Uuid } from './types';

export type HostActionType = 'agent_isolate_host' | 'agent_release_host' | 'agent_stop_process';
export type HostActionKind = 'isolate_host' | 'release_host' | 'stop_process';
export type OrderState = 'waiting' | 'running' | 'executed' | 'refused' | 'failed' | 'expired';

/** The order in a remediation row; `null` there while nobody has approved. */
export interface ResponseOrder {
  id: Uuid;
  action: HostActionKind | string;
  state: OrderState | string;
  detail: string | null;
  created_at: Timestamp;
  /** The computer has to answer until then. */
  expires_at: Timestamp;
  delivered_at: Timestamp | null;
  finished_at: Timestamp | null;
  /** Isolation only: when and why it ended. */
  released_at: Timestamp | null;
  released_reason: string | null;
}

export interface HostOrder extends ResponseOrder {
  remediation_id: Uuid | null;
  params: Record<string, unknown>;
  approved_by: string | null;
}

export interface HostActionState {
  action_type: HostActionType | string;
  label: string;
  possible: boolean;
  code: string | null;
  reason: string | null;
}

export interface HostIsolation {
  order_id: Uuid;
  since: Timestamp;
  until: Timestamp;
  confirmed: boolean;
}

/** `GET /agents/{id}/response` (remediation:read); 404 for a device. */
export interface HostResponse {
  /** Setting `remediation.host_actions`. */
  host_actions: boolean;
  /** What agent.toml on the computer allows; null when the agent says nothing about it. */
  /** `unavailable`: allowed, but not possible now, with the reason; left out when there is nothing. */
  reported: { enabled: boolean; actions: string[]; unavailable?: Record<string, string> } | null;
  actions: HostActionState[];
  isolation: HostIsolation | null;
  /** The latest 20. */
  orders: HostOrder[];
}

export const HOST_ACTIONS_KEY = 'remediation.host_actions';

/** The computer has not answered yet. */
export function isOpenOrder(o: Pick<ResponseOrder, 'state'> | null | undefined): boolean {
  return o?.state === 'waiting' || o?.state === 'running';
}

/** An order is answered within seconds of the next heartbeat; without an open one nothing is asked again. */
const OPEN_ORDER_INTERVAL = 5_000;
export const whileOrderOpen = (orders: readonly (Pick<ResponseOrder, 'state'> | null | undefined)[]): number | false => (orders.some(isOpenOrder) ? OPEN_ORDER_INTERVAL : false);

/** `refetchInterval` for lists of remediations. */
export const rowsInterval = (q: { state: { data?: ListResponse<RemediationAction> } }): number | false => {
  return whileOrderOpen(asItems(q.state.data).map((r) => r.order));
};

/**
 * Not under `/agents/{id}`: every batch of events refreshes that prefix, and this answer changes only with
 * orders and with the state of the connection (`realtime/invalidation.ts`).
 */
export const HOST_RESPONSE = '/host-response';

export function useHostResponse(agentId: string | null) {
  return useQuery<HostResponse, ApiError, HostResponse, ApiQueryKey>({
    queryKey: apiKey(`${HOST_RESPONSE}/${agentId ?? ''}`),
    queryFn: ({ signal }) => api.get<HostResponse>(`/agents/${agentId}/response`, undefined, { signal }),
    enabled: agentId !== null,
    refetchInterval: retryInOutage((q) => whileOrderOpen(q.state.data?.orders ?? [])),
    placeholderData: undefined,
  });
}
