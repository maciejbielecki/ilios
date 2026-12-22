// Gathers the facts the pipeline and the summary are built from. Every query is made only when the user may
// read it; the ones the Overview and the sidebar already make share their cache keys (no second request).

import { useMemo } from 'react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, DashboardOverview, ListResponse, NotificationChannel, NotificationPolicy, PipelineStats, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { useAttentionSources } from './NeedsAttention';
import type { Access, OverviewFacts } from './model';

/** Ingested events do not refresh the dashboard; this does. Paused by React Query while the tab is hidden. */
export const DASHBOARD_POLL_MS = 60_000;

export function useAccess(): Access {
  const { can } = useAuth();
  return useMemo(
    () => ({
      agents: can('agents:read'),
      enroll: can('agents:enroll'),
      events: can('events:read'),
      rules: can('rules:read'),
      incidents: can('incidents:read'),
      ai: can('ai:read'),
      aiWrite: can('ai:write'),
      integrations: can('integrations:read'),
      integrationsWrite: can('integrations:write'),
      remediation: can('remediation:read'),
    }),
    [can],
  );
}

export interface OverviewFactsResult {
  facts: OverviewFacts;
  /** The dashboard query itself (the page renders its tiles and lists from it). */
  overview: ReturnType<typeof useApiQuery<DashboardOverview>>;
  /** True until every source has answered (the summary waits for them so it does not change under the reader). */
  loading: boolean;
}

export function useOverviewFacts(range: string, systemId?: string): OverviewFactsResult {
  const { can } = useAuth();
  const access = useAccess();
  const overview = useApiQuery<DashboardOverview>(can('dashboard:read') ? '/dashboard/overview' : null, { range, system_id: systemId ?? '' }, { refetchInterval: DASHBOARD_POLL_MS });
  const src = useAttentionSources();
  // the same query as "Top hosts" makes: computers are counted from the identities, not taken from the server's aggregate
  const agents = useApiQuery<ListResponse<Agent>>(access.agents ? '/agents' : null, { limit: 500 }, { staleTime: 60_000 });
  const stats = useApiQuery<PipelineStats>(access.rules ? '/pipeline/stats' : null, undefined, { staleTime: 30_000, retry: false });
  const channels = useApiQuery<ListResponse<NotificationChannel>>(access.integrations ? '/notifications/channels' : null, { limit: 500 }, { staleTime: 60_000 });
  const policies = useApiQuery<ListResponse<NotificationPolicy>>(access.integrations ? '/notifications/policies' : null, { limit: 500 }, { staleTime: 60_000 });
  const done = useApiQuery<ListResponse<RemediationAction>>(access.remediation ? '/remediations' : null, { status: 'succeeded', limit: 1 }, { staleTime: 60_000 });

  const facts: OverviewFacts = {
    overview: overview.data,
    range,
    systemId: systemId || undefined,
    agents: agents.data ? asItems(agents.data) : null,
    stats: stats.data ?? null,
    ai: src.ai ?? null,
    channels: channels.data && policies.data ? asItems(channels.data) : null,
    policies: channels.data && policies.data ? asItems(policies.data) : null,
    failedDeliveries: src.failedDeliveries ?? null,
    unassignedSevere: src.unassignedSevere ?? null,
    approvals: src.approvals ?? null,
    actionsDone: done.data ? totalOf(done.data) : null,
    access,
  };
  const loading = src.loading || [agents, stats, channels, policies, done].some((q) => q.isLoading);
  return { facts, overview, loading };
}
