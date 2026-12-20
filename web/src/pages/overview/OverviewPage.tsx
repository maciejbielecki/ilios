import { useNavigate } from 'react-router';
import { Gauge } from 'lucide-react';
import { useApiQuery } from '../../api/hooks';
import { SEVERITIES, type DashboardOverview, type IncidentSummary, type OsFamily, type TimeSeries } from '../../api/types';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { BarList, TimeSeriesChart } from '../../components/charts';
import { DataTable } from '../../components/DataTable';
import { BUCKET_FOR_RANGE, SystemSelect, TimeRangeSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { AgentRef, IncidentRef, SystemRef } from '../../components/refs';
import { PageHeader, Panel, Stat } from '../../components/ui';
import { formatCompact, formatCount, formatNumber, humanize } from '../../lib/format';
import { SEVERITY_LABEL, severityRank } from '../../lib/severity';
import { SEVERITY_COLORS, useResolvedTheme } from '../../lib/theme';
import { useUrlState } from '../../lib/urlState';
import '../../styles/overview.css';
import { GetStarted } from './GetStarted';
import { NeedsAttention } from './NeedsAttention';

function osCount(v: DashboardOverview['agents']['by_os'][OsFamily]): { total?: number; online?: number; offline?: number } {
  if (typeof v === 'number') return { total: v };
  return v ?? {};
}

/** `2/3` online of total; `none` when no agent of that OS is enrolled. */
function osOnline(c: { total?: number; online?: number }): string {
  if (c.total === 0) return 'none';
  return `${formatNumber(c.online ?? c.total)}${c.online !== undefined && c.total !== undefined ? `/${c.total}` : ''}`;
}

function SeverityStrip({ counts }: { counts: Partial<Record<string, number>> }) {
  const theme = useResolvedTheme();
  const total = SEVERITIES.reduce((s, k) => s + (counts[k] ?? 0), 0);
  if (total === 0) return null;
  return (
    <div className="sev-strip" aria-hidden>
      {[...SEVERITIES].reverse().map((s) =>
        counts[s] ? <span key={s} style={{ flex: counts[s], background: SEVERITY_COLORS[theme][s] }} title={`${SEVERITY_LABEL[s]}: ${counts[s]}`} /> : null,
      )}
    </div>
  );
}

export default function OverviewPage() {
  const [f, setF] = useUrlState({ range: '24h', system_id: '' });
  const navigate = useNavigate();
  const bucket = BUCKET_FOR_RANGE[f.range] ?? '1h';
  const overview = useApiQuery<DashboardOverview>('/dashboard/overview', { range: f.range, system_id: f.system_id }, { refetchInterval: 60_000 });
  const evTs = useApiQuery<TimeSeries>('/dashboard/timeseries', { metric: 'events', range: f.range, bucket, group_by: 'category', system_id: f.system_id });
  const incTs = useApiQuery<TimeSeries>('/dashboard/timeseries', { metric: 'incidents', range: f.range, bucket, group_by: 'severity', system_id: f.system_id });

  return (
    <div className="stack">
      <PageHeader
        icon={<Gauge size={20} />}
        title="Overview"
        subtitle="Live security posture across all monitored systems"
        actions={
          <div className="row">
            <SystemSelect value={f.system_id} onChange={(v) => setF({ system_id: v })} />
            <TimeRangeSelect value={f.range} onChange={(v) => setF({ range: v })} />
          </div>
        }
      />
      {overview.data ? <NeedsAttention agentsOffline={overview.data.agents?.offline ?? 0} systemId={f.system_id || undefined} /> : null}
      <GetStarted />
      <QueryState query={overview} skeletonRows={3}>
        {(o) => {
          const offline = o.agents?.offline ?? 0;
          const topCategory = Object.entries(o.events?.by_category ?? {}).sort((a, b) => b[1] - a[1])[0];
          const win = osCount(o.agents?.by_os?.windows);
          const lin = osCount(o.agents?.by_os?.linux);
          const sev = o.incidents?.by_severity ?? {};
          return (
            <div className="grid-stats">
              <Stat
                label="Agents online"
                to={offline > 0 ? `/agents?online=false${f.system_id ? `&system_id=${encodeURIComponent(f.system_id)}` : ''}` : '/agents'}
                tone={offline > 0 ? ((o.agents?.online ?? 0) === 0 ? 'bad' : 'warn') : (o.agents?.total ?? 0) > 0 ? 'good' : 'default'}
                value={
                  <>
                    {formatNumber(o.agents?.online)}
                    <span className="faint small"> / {formatNumber(o.agents?.total)}</span>
                  </>
                }
                hint={
                  <>
                    <span>{offline > 0 ? `${formatNumber(offline)} not reporting` : (o.agents?.total ?? 0) > 0 ? 'all reporting' : 'none enrolled yet'}</span>
                    <span className="row" style={{ gap: 4 }}>
                      <OsBadge os="windows" /> <span className="mono">{osOnline(win)}</span>
                    </span>
                    <span className="row" style={{ gap: 4 }}>
                      <OsBadge os="linux" /> <span className="mono">{osOnline(lin)}</span>
                    </span>
                  </>
                }
              />
              <Stat
                label="Open incidents"
                to="/incidents"
                tone={(sev.critical ?? 0) + (sev.high ?? 0) > 0 ? 'bad' : 'default'}
                value={formatNumber(o.incidents?.open)}
                hint={
                  <div className="stack-sm" style={{ width: '100%' }}>
                    <SeverityStrip counts={sev} />
                    <div className="row" style={{ gap: 6 }}>
                      {[...SEVERITIES].reverse().filter((s) => (sev[s] ?? 0) > 0).map((s) => (
                        <span key={s} className="row" style={{ gap: 3 }}>
                          <SeverityBadge value={s} compact /> <span className="mono">{sev[s]}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                }
              />
              <Stat
                label={`Events (${f.range})`}
                to="/logs"
                tone="accent"
                value={formatCompact(o.events?.total)}
                hint={topCategory ? `mostly ${humanize(topCategory[0])}` : 'nothing collected in this range'}
              />
              <Stat label={`Detections (${f.range})`} to="/rules" value={formatNumber(o.detections?.total)} hint={`across ${formatCount(o.systems, 'monitored system')}`} />
            </div>
          );
        }}
      </QueryState>

      <div className="grid-2">
        <Panel title="Event volume by category">
          <QueryState query={evTs}>{(d) => <TimeSeriesChart data={d} groupBy="category" label="Event volume by category" />}</QueryState>
        </Panel>
        <Panel title="New incidents by severity">
          <QueryState query={incTs}>{(d) => <TimeSeriesChart data={d} groupBy="severity" label="Incidents by severity" />}</QueryState>
        </Panel>
      </div>

      <div className="grid-2">
        <Panel title="Top detection rules">
          <QueryState query={overview}>
            {(o) => (
              <BarList
                empty="No detections in this time range."
                items={(o.top_rules ?? []).map((r) => ({ key: r.rule_id, label: r.rule_name || r.rule_id, title: r.rule_id, value: r.count, href: `/rules/${encodeURIComponent(r.rule_id)}` }))}
              />
            )}
          </QueryState>
        </Panel>
        <Panel title="Top hosts">
          <QueryState query={overview}>
            {(o) => (
              <BarList
                empty="No host activity in this time range."
                items={(o.top_hosts ?? []).map((h) => ({
                  key: h.agent_id,
                  label: h.host,
                  value: h.events,
                  href: `/agents/${h.agent_id}`,
                  extra: (
                    <>
                      <OsBadge os={h.os_family} />
                      {h.incidents ? <span className="badge badge-bad">{h.incidents} inc.</span> : null}
                    </>
                  ),
                }))}
              />
            )}
          </QueryState>
        </Panel>
      </div>

      <Panel title="Recent incidents" flush>
        <QueryState query={overview}>
          {(o) => (
            <DataTable<IncidentSummary>
              rows={o.recent_incidents ?? []}
              rowKey={(i) => i.id}
              onRowClick={(i) => navigate(`/incidents/${i.id}`)}
              rowClassName={(i) => `sev-stripe-${SEVERITIES[severityRank(i.severity)]}`}
              empty="No incidents in this time range."
              columns={[
                { id: 'ref', header: 'Ref', width: 110, nowrap: true, cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
                { id: 'sev', header: 'Severity', width: 100, cell: (i) => <SeverityBadge value={i.severity} compact /> },
                { id: 'title', header: 'Title', className: 'cell-grow', cell: (i) => <span className="truncate">{i.title}</span> },
                { id: 'status', header: 'Status', width: 120, cell: (i) => <IncidentStatusBadge status={i.status} /> },
                { id: 'system', header: 'System', hideBelow: 'xl', cell: (i) => <SystemRef id={i.system_id} name={i.system_name} /> },
                { id: 'agent', header: 'Host', hideBelow: 'lg', cell: (i) => (i.agent_id ? <AgentRef id={i.agent_id} name={i.agent_name ?? i.host} os={i.os_family} /> : <span className="mono">{i.host || '—'}</span>) },
                { id: 'when', header: 'Last activity', width: 110, cell: (i) => <Time value={i.last_event_at ?? i.created_at} /> },
              ]}
            />
          )}
        </QueryState>
      </Panel>
    </div>
  );
}
