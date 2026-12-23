import { useMemo } from 'react';
import { Link } from 'react-router';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { AiStatusResponse, IncidentListItem, ListResponse, NotificationDelivery, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { isOpenManualTask } from '../../lib/remediation';
import { listAnd, t, tn } from '../../i18n';

export interface AttentionRow {
  key: string;
  text: string;
  /** Link label, e.g. "Review agents". */
  action: string;
  to: string;
  tone: 'bad' | 'warn';
}

/** Why AI analysis cannot do its job right now, or null when it is fine (or switched off on purpose). */
export function aiProblem(s: AiStatusResponse | undefined): string | null {
  if (!s || !s.enabled) return null;
  if (!s.service_running) return t('AI analysis is enabled, but its service is not running.');
  const open = Object.values(s.breakers ?? {}).filter((b) => b?.open).length;
  if (open > 0) return tn(open, '{n} LLM provider is failing and temporarily paused.', '{n} LLM providers are failing and temporarily paused.');
  if ((s.routes_configured ?? 0) === 0) return t('AI analysis is enabled, but no model is ready to answer: add a provider and route a task to it.');
  const failed = s.analyses_24h?.error ?? 0;
  if (failed > 0) return tn(failed, '{n} AI analysis failed in the last 24 hours.', '{n} AI analyses failed in the last 24 hours.');
  return null;
}

export interface AttentionInput {
  agentsOffline: number;
  systemId?: string;
  /** Live high/critical incidents nobody owns yet (the server's count); undefined = unknown (hide the row). */
  unassignedSevere?: number;
  approvals?: { proposed: number; tasks: number };
  failedDeliveries?: number;
  ai?: AiStatusResponse;
}

/** Pure rule set behind the panel: one row per condition that holds. */
export function buildAttentionRows(i: AttentionInput): AttentionRow[] {
  const rows: AttentionRow[] = [];
  if (i.agentsOffline > 0) {
    rows.push({
      key: 'agents',
      text: tn(i.agentsOffline, '{n} agent is offline and not reporting.', '{n} agents are offline and not reporting.'),
      action: t('Review agents'),
      to: `/agents?online=false${i.systemId ? `&system_id=${encodeURIComponent(i.systemId)}` : ''}`,
      tone: 'bad',
    });
  }
  const u = i.unassignedSevere ?? 0;
  if (u > 0) {
    rows.push({
      key: 'incidents',
      text: tn(u, '{n} high or critical incident has no owner yet.', '{n} high or critical incidents have no owner yet.'),
      action: t('Review high and critical incidents'),
      // `assignee=unassigned` is the Incidents list's own filter value (UNASSIGNED in IncidentsPage)
      to: '/incidents?severity_min=high&assignee=unassigned',
      tone: 'bad',
    });
  }
  const a = i.approvals;
  if (a && a.proposed + a.tasks > 0) {
    const parts = [
      a.proposed > 0 ? tn(a.proposed, '{n} response action awaiting approval', '{n} response actions awaiting approval') : '',
      a.tasks > 0 ? tn(a.tasks, '{n} manual task to complete', '{n} manual tasks to complete') : '',
    ].filter(Boolean);
    rows.push({ key: 'approvals', text: `${listAnd(parts)}.`, action: t('Open approvals'), to: '/approvals', tone: 'warn' });
  }
  if ((i.failedDeliveries ?? 0) > 0) {
    const n = i.failedDeliveries as number;
    rows.push({
      key: 'deliveries',
      text: tn(n, '{n} notification could not be delivered in the last 24 hours.', '{n} notifications could not be delivered in the last 24 hours.'),
      action: t('See delivery log'),
      to: '/notifications?tab=deliveries',
      tone: 'warn',
    });
  }
  const ai = aiProblem(i.ai);
  if (ai) rows.push({ key: 'ai', text: ai, action: t('Open AI settings'), to: '/ai', tone: 'warn' });
  return rows;
}

/** Everything the attention rules need besides the agent count: one query per source, each only when permitted. */
export function useAttentionSources(): {
  loading: boolean;
  unassignedSevere: number | undefined;
  approvals: { proposed: number; tasks: number } | undefined;
  failedDeliveries: number | undefined;
  ai: AiStatusResponse | undefined;
} {
  const { can } = useAuth();
  const incidents = useApiQuery<ListResponse<IncidentListItem>>(
    can('incidents:read') ? '/incidents' : null,
    // the server filters and counts: one row is enough, `total` is the number
    { status: 'live', severity_min: 'high', unassigned: true, limit: 1 },
    { staleTime: 30_000 },
  );
  const proposed = useApiQuery<ListResponse<RemediationAction>>(can('remediation:read') ? '/remediations' : null, { status: 'proposed', limit: 200 });
  const approved = useApiQuery<ListResponse<RemediationAction>>(can('remediation:read') ? '/remediations' : null, { status: 'approved', limit: 200 });
  // one stable value per mount, so the query key does not change on every render
  const since = useMemo(() => new Date(Math.floor(Date.now() / 60_000) * 60_000 - 24 * 3600_000).toISOString(), []);
  const deliveries = useApiQuery<ListResponse<NotificationDelivery>>(
    can('integrations:read') ? '/notifications/deliveries' : null,
    { status: 'failed', from: since, limit: 1 },
    { staleTime: 30_000 },
  );
  const ai = useApiQuery<AiStatusResponse>(can('ai:read') ? '/ai/status' : null, undefined, { staleTime: 30_000 });
  return {
    loading: [incidents, proposed, approved, deliveries, ai].some((q) => q.isLoading),
    unassignedSevere: incidents.data ? totalOf(incidents.data) : undefined,
    approvals: proposed.data && approved.data ? { proposed: totalOf(proposed.data), tasks: asItems(approved.data).filter(isOpenManualTask).length } : undefined,
    failedDeliveries: deliveries.data ? totalOf(deliveries.data) : undefined,
    ai: ai.data,
  };
}

/** The rows as a panel (nothing when there are none: the caller says "all quiet" in its own words). */
export function NeedsAttentionList({ rows, title = t('Needs attention') }: { rows: readonly AttentionRow[]; title?: string }) {
  if (rows.length === 0) return null;
  return (
    <section className="panel attention" aria-labelledby="attention-title">
      <div className="panel-head">
        <h2 className="panel-title" id="attention-title">
          {title}
        </h2>
      </div>
      <ul className="attention-list">
        {rows.map((r) => (
          <li key={r.key} className={`attention-row attention-${r.tone}`}>
            <AlertTriangle size={15} aria-hidden />
            <span className="attention-text">{r.text}</span>
            <Link to={r.to} className="attention-link">
              {r.action}
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * "Needs attention": the short answer to "what should I do now?". Every source is
 * queried only when the user holds the permission; a failed query hides only its own row.
 */
export function NeedsAttention({ agentsOffline, systemId }: { agentsOffline: number; systemId?: string }) {
  const src = useAttentionSources();
  if (src.loading) return null;

  const rows = buildAttentionRows({
    agentsOffline,
    systemId,
    unassignedSevere: src.unassignedSevere,
    approvals: src.approvals,
    failedDeliveries: src.failedDeliveries,
    ai: src.ai,
  });

  if (rows.length === 0) {
    return (
      <section className="attention attention-calm" aria-label={t('Needs attention')}>
        <CheckCircle2 size={16} aria-hidden /> <span>{t('Nothing needs your attention.')}</span>
      </section>
    );
  }
  return <NeedsAttentionList rows={rows} />;
}
