import { Link, useNavigate } from 'react-router';
import { Gauge } from 'lucide-react';
import { useApiQuery } from '../../api/hooks';
import { SEVERITIES, type DashboardOverview, type IncidentSummary, type OsFamily, type TimeSeries } from '../../api/types';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { TimeSeriesChart } from '../../components/charts';
import { DataTable } from '../../components/DataTable';
import { BUCKET_FOR_RANGE, SystemSelect, TimeRangeSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { AgentRef, IncidentRef, SystemRef } from '../../components/refs';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { Page, PageHeader, Panel, Stat } from '../../components/ui';
import { formatCompact, formatNumber, humanize } from '../../lib/format';
import { SEVERITY_LABEL, severityRank } from '../../lib/severity';
import { SEVERITY_COLORS, useResolvedTheme } from '../../lib/theme';
import { useUrlState } from '../../lib/urlState';
import '../../styles/overview.css';
import { MaintenanceNotice } from '../../components/MaintenanceNotice';
import { GetStarted } from './GetStarted';
import { buildPipeline, buildSummary, hostCounts, rangeShort, remainingAttention } from './model';
import { NeedsAttentionList } from './NeedsAttention';
import { TopHosts, TopRules } from './TopLists';
import { hasSystemProblem, SystemStatusBanner } from '../status/SystemStatusBanner';
import { troubled, useSystemStatus } from '../status/systemStatus';
import { DASHBOARD_POLL_MS, useOverviewFacts } from './useOverviewFacts';
import { t, tn } from '../../i18n';
import { T } from '../../i18n/T';

function osCount(v: DashboardOverview['agents']['by_os'][OsFamily]): { total?: number; online?: number; offline?: number } {
  if (typeof v === 'number') return { total: v };
  return v ?? {};
}

/** `2/3` online of total; `none` when no agent of that OS is enrolled. */
function osOnline(c: { total?: number; online?: number }): string {
  if (c.total === 0) return t('none');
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

/** The sentence at the top: what is going on, and where to act. Waits for every source so it does not change under the reader. */
function OverviewSummary({ summary }: { summary: ReturnType<typeof buildSummary> }) {
  if (!summary) return null;
  return (
    <Summary
      tone={summary.tone}
      actions={summary.actions.map((a) => (
        <Link key={a.to} className="btn btn-sm" to={a.to}>
          {a.label}
        </Link>
      ))}
    >
      {summary.text}
    </Summary>
  );
}

const GUIDE = 'page-overview';

export default function OverviewPage() {
  const [f, setF] = useUrlState({ range: '24h', system_id: '' });
  const navigate = useNavigate();
  const bucket = BUCKET_FOR_RANGE[f.range] ?? '1h';
  const { facts, overview, loading } = useOverviewFacts(f.range, f.system_id);
  const evTs = useApiQuery<TimeSeries>('/dashboard/timeseries', { metric: 'events', range: f.range, bucket, group_by: 'category', system_id: f.system_id }, { refetchInterval: DASHBOARD_POLL_MS });
  const incTs = useApiQuery<TimeSeries>('/dashboard/timeseries', { metric: 'incidents', range: f.range, bucket, group_by: 'severity', system_id: f.system_id }, { refetchInterval: DASHBOARD_POLL_MS });

  const status = useSystemStatus(DASHBOARD_POLL_MS);

  // the banner about ILIOS itself already tells of messages that are not delivered
  const told = troubled(status.data).some((c) => c.id === 'notifications');
  const said = told ? { ...facts, failedDeliveries: 0 } : facts;
  const summary = loading ? null : buildSummary(said);
  const rest = summary ? remainingAttention(said, summary.covered) : [];
  const pipeline = buildPipeline(facts);

  return (
    <Page className="stack">
      <PageHeader
        icon={<Gauge size={20} />}
        title={t('Overview')}
        subtitle={t('Live security posture across all monitored systems')}
        actions={
          <div className="row ov-header-actions">
            <PageGuideTrigger id={GUIDE} />
            <SystemSelect value={f.system_id} onChange={(v) => setF({ system_id: v })} />
            <TimeRangeSelect value={f.range} onChange={(v) => setF({ range: v })} />
          </div>
        }
      />
      <SystemStatusBanner query={status} />
      <MaintenanceNotice />
      {/* "nothing needs you" would contradict the banner */}
      {overview.data && !loading ? <OverviewSummary summary={summary?.tone === 'ok' && hasSystemProblem(status) ? null : summary} /> : overview.data ? <div className="skeleton" style={{ height: 44 }} aria-hidden /> : null}

      <PageGuide id={GUIDE} title={t('How this page works')}>
        <p>
          <T text="The sentence above says whether anything needs you; each stage below is one step of ILIOS, with the state of this installation. Click a stage to open it. New here? <a>How ILIOS works</a> explains it in a few minutes." tags={{ a: (c) => <Link to="/how-it-works">{c}</Link> }} />
        </p>
      </PageGuide>

      <div className="dash-grid ov-grid">
        <Panel
          title={t('How ILIOS works, and where this installation stands')}
          className="col-12 ov-pipeline"
          actions={
            <Link to="/how-it-works" className="small">
              {t('How ILIOS works')}
            </Link>
          }
        >
          {overview.data ? (
            <FlowDiagram layout="pipeline" label={t('ILIOS pipeline and the state of each stage')} nodes={pipeline.nodes} edges={pipeline.edges} />
          ) : (
            <QueryState query={overview} skeletonRows={3}>
              {() => null}
            </QueryState>
          )}
        </Panel>

        <div className="col-12 col-3xl-8 ov-tiles">
          <QueryState query={overview} skeletonRows={3}>
            {(o) => {
              // computers, as everywhere on this page (the server's aggregate counts agent identities)
              const hc = hostCounts(facts) ?? { total: 0, online: 0, offline: 0, away: 0, windows: 0, linux: 0 };
              const offline = hc.offline;
              const missing = hc.offline - hc.away;
              const topCategory = Object.entries(o.events?.by_category ?? {}).sort((a, b) => b[1] - a[1])[0];
              const win = facts.agents ? undefined : osCount(o.agents?.by_os?.windows);
              const lin = facts.agents ? undefined : osCount(o.agents?.by_os?.linux);
              const sev = o.incidents?.by_severity ?? {};
              return (
                <div className="grid-stats">
                  <Stat
                    label={t('Agents online')}
                    to={offline > 0 ? `/agents?online=false${f.system_id ? `&system_id=${encodeURIComponent(f.system_id)}` : ''}` : '/agents'}
                    tone={missing > 0 ? (hc.online === 0 ? 'bad' : 'warn') : hc.total > 0 ? 'good' : 'default'}
                    value={
                      <>
                        {formatNumber(hc.online)}
                        <span className="faint small"> / {formatNumber(hc.total)}</span>
                      </>
                    }
                    hint={
                      <>
                        <span>{missing > 0 ? tn(missing, '{n} not reporting', '{n} not reporting') : offline > 0 ? t('the others are often switched off') : hc.total > 0 ? t('all reporting') : t('none enrolled yet')}</span>
                        <span className="row" style={{ gap: 4 }}>
                          <OsBadge os="windows" /> <span className="mono">{win ? osOnline(win) : hc.windows}</span>
                        </span>
                        <span className="row" style={{ gap: 4 }}>
                          <OsBadge os="linux" /> <span className="mono">{lin ? osOnline(lin) : hc.linux}</span>
                        </span>
                      </>
                    }
                  />
                  <Stat
                    label={t('Open incidents')}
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
                    label={t('Events ({range})', { range: rangeShort(f.range) })}
                    to="/logs"
                    tone="accent"
                    value={formatCompact(o.events?.total)}
                    hint={topCategory ? t('mostly {category}', { category: humanize(topCategory[0]) }) : t('nothing collected in this range')}
                  />
                  <Stat label={t('Detections ({range})', { range: rangeShort(f.range) })} to="/rules" value={formatNumber(o.detections?.total)} hint={tn(o.systems, 'across {n} monitored system', 'across {n} monitored systems')} />
                </div>
              );
            }}
          </QueryState>
        </div>
        {/* what the sentence did not say, and the account nudge; empty (and collapsed) when there is nothing to add */}
        <div className="col-12 col-3xl-4 ov-extras">
          <NeedsAttentionList rows={rest} title={t('Also needs attention')} />
          <GetStarted only={['mfa']} />
        </div>

        <Panel title={t('Event volume by category')} className="col-6 col-2xl-4 col-3xl-3 ov-events">
          <QueryState query={evTs}>{(d) => <TimeSeriesChart data={d} groupBy="category" label={t('Event volume by category')} />}</QueryState>
        </Panel>
        <Panel title={t('New incidents by severity')} className="col-6 col-2xl-4 col-3xl-3 ov-incidents">
          <QueryState query={incTs}>{(d) => <TimeSeriesChart data={d} groupBy="severity" label={t('Incidents by severity')} />}</QueryState>
        </Panel>
        <Panel title={t('Top detection rules')} className="col-6 col-2xl-4 col-3xl-3 ov-rules">
          <QueryState query={overview}>{(o) => <TopRules rules={o.top_rules ?? []} />}</QueryState>
        </Panel>
        <Panel title={t('Top hosts')} className="col-6 col-2xl-4 col-3xl-3 ov-hosts">
          <QueryState query={overview}>{(o) => <TopHosts hosts={o.top_hosts ?? []} />}</QueryState>
        </Panel>

        <Panel title={t('Recent incidents')} flush className="col-12 col-2xl-8 col-3xl-6 ov-recent">
          <QueryState query={overview}>
            {(o) => (
              <DataTable<IncidentSummary>
                rows={o.recent_incidents ?? []}
                rowKey={(i) => i.id}
                onRowClick={(i) => navigate(`/incidents/${i.id}`)}
                rowClassName={(i) => `sev-stripe-${SEVERITIES[severityRank(i.severity)]}`}
                empty={t('No incidents in this time range.')}
                columns={[
                  { id: 'ref', header: t('Ref'), width: 110, nowrap: true, cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
                  { id: 'sev', header: t('Severity'), width: 100, cell: (i) => <SeverityBadge value={i.severity} compact /> },
                  { id: 'title', header: t('Title'), className: 'cell-grow', cell: (i) => <span className="truncate">{i.title}</span> },
                  { id: 'status', header: t('Status'), width: 120, cell: (i) => <IncidentStatusBadge status={i.status} /> },
                  { id: 'system', header: t('System'), hideBelow: 'xl', cell: (i) => <SystemRef id={i.system_id} name={i.system_name} /> },
                  { id: 'agent', header: t('Host'), hideBelow: 'lg', cell: (i) => (i.agent_id ? <AgentRef id={i.agent_id} name={i.agent_name ?? i.host} os={i.os_family} kind={i.agent_kind} /> : <span className="mono">{i.host || '—'}</span>) },
                  { id: 'events', header: t('Events'), width: 80, hideBelow: '3xl', cell: (i) => <span className="mono">{formatNumber(i.event_count)}</span> },
                  { id: 'when', header: t('Last activity'), width: 110, cell: (i) => <Time value={i.last_event_at ?? i.created_at} /> },
                ]}
              />
            )}
          </QueryState>
        </Panel>
      </div>
    </Page>
  );
}
