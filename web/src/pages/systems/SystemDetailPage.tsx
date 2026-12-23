import { useState } from 'react';
import { useQueries } from '@tanstack/react-query';
import { Link, useNavigate, useParams } from 'react-router';
import { Boxes, CalendarClock, Pencil, Puzzle, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { Summary } from '../../components/Summary';
import { TreeDiagram } from '../../components/TreeDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { hostAgents } from '../agents/agentGroups';
import { countsBySystem, countsOf, systemSentence } from './systemSummary';
import { systemTree, TREE_AGENTS_DETAILED } from './systemTree';
import '../../styles/agents.css';
import { apiKey, useApiMutation, useApiQuery } from '../../api/hooks';
import type { Agent, IncidentSummary, ListResponse, SystemRecord, TimeSeries } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { IncidentStatusBadge, OnlineBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { TimeSeriesChart } from '../../components/charts';
import { DataTable } from '../../components/DataTable';
import { BUCKET_FOR_RANGE, TimeRangeSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { IncidentRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton, KeyValue, PageHeader, Panel, Stat, Tags } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { criticalityLabel, environmentLabel, SystemFormModal } from './SystemFormModal';
import { t, tc } from '../../i18n';

export default function SystemDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const [range, setRange] = useState('24h');
  const [editOpen, setEditOpen] = useState(false);

  const sys = useApiQuery<SystemRecord>(`/systems/${id}`, undefined, { placeholderData: undefined });
  const agents = useApiQuery<ListResponse<Agent>>(can('agents:read') ? '/agents' : null, { system_id: id, limit: 500 });
  const incidents = useApiQuery<ListResponse<IncidentSummary>>(can('incidents:read') ? '/incidents' : null, {
    system_id: id,
    status: 'live',
    sort: 'severity',
    order: 'desc',
    limit: 50,
  });
  const hist = useApiQuery<TimeSeries>(can('events:read') ? '/events/histogram' : null, { system_id: id, range, bucket: BUCKET_FOR_RANGE[range] }, { refetchInterval: 60_000 });

  // the first agents' detail (module reports) for the tree; same keys as the agent pages, so they are shared
  const agentList = asItems(agents.data);
  const hosts = hostAgents(agentList);
  const detailIds = hosts.slice(0, TREE_AGENTS_DETAILED).map((a) => a.id);
  const by = agents.data ? countsBySystem(agentList) : undefined;
  const detailQs = useQueries({ queries: detailIds.map((aid) => ({ queryKey: apiKey(`/agents/${aid}`), queryFn: () => api.get<Agent>(`/agents/${aid}`), staleTime: 30_000 })) });
  const details = new Map<string, Agent | undefined>(detailIds.map((aid, i) => [aid, detailQs[i]?.data]));

  const del = useApiMutation(() => api.del(`/systems/${id}`), {
    invalidate: ['/systems', '/dashboard'],
    onSuccess: () => {
      toast.success(t('System deleted'));
      navigate('/systems');
    },
    onError: (e) =>
      toast.error(t('Delete refused'), e.status === 409 ? t('The system still has agents, devices or incidents. Move or remove them first.') : errorMessage(e)),
  });

  return (
    <QueryState query={sys} skeletonRows={8}>
      {(s) => (
        <div className="stack">
          <PageHeader
            icon={<Boxes size={20} />}
            title={s.name}
            subtitle={s.description || t('System')}
            actions={
              <>
                <PageGuideTrigger id="page-system" />
                <Link className="btn" to={`/modules?scope_type=system&scope_id=${s.id}`}>
                  <Puzzle size={14} aria-hidden />
                  <span>{t('Module configuration')}</span>
                </Link>
                {can('rules:write') && can('integrations:read') ? (
                  <Link className="btn" to={`/notifications?tab=maintenance&plan=system:${s.id}`}>
                    <CalendarClock size={14} aria-hidden />
                    <span>{t('Plan maintenance')}</span>
                  </Link>
                ) : null}
                {can('systems:write') ? (
                  <>
                    <Button icon={<Pencil size={14} />} onClick={() => setEditOpen(true)}>
                      {t('Edit')}
                    </Button>
                    <ConfirmButton
                      icon={<Trash2 size={14} />}
                      title={t('Delete system {name}?', { name: s.name })}
                      message={t('The server refuses deletion while agents or incidents reference this system.')}
                      confirmLabel={t('Delete')}
                      onConfirm={() => del.mutateAsync()}
                    >
                      {t('Delete')}
                    </ConfirmButton>
                  </>
                ) : null}
              </>
            }
          />
          <Summary tone={systemSentence(s, by).tone}>{systemSentence(s, by).sentence}</Summary>
          <PageGuide id="page-system" title={t('How a system page reads')}>
            <p>
              {t('A system is a group of hosts managed together. The picture lists its hosts and, under each, the data sources it collects; the rest of the page is what happened there: events, incidents and the hosts’ details.')}
            </p>
          </PageGuide>
          <div className="dash-grid">
          <div className="col-12 col-2xl-5">
          {agents.data ? (
            <Panel title={t('Hosts and what they collect')}>
              <TreeDiagram label={t('{name}: agents and their data sources', { name: s.name })} nodes={systemTree(s, agentList, details)} defaultOpenDepth={2} maxChildren={12} />
              <p className="sys-tree-note">
                {t('Hosts are listed first; open one to see its data sources. Problems are marked and listed first.')}
                {hosts.length > TREE_AGENTS_DETAILED ? ` ${t('Data sources are loaded for the first {count} agents only; open the others from the list below.', { count: TREE_AGENTS_DETAILED })}` : ''}
              </p>
            </Panel>
          ) : null}
          </div>
          <div className="col-12 col-2xl-7 sys-main stack">
          <div className="grid-stats">
            <Stat label={t('Hosts reporting')} value={<>{formatNumber(countsOf(s, by).reporting)}<span className="faint small"> / {formatNumber(countsOf(s, by).total)}</span></>} tone={countsOf(s, by).total > countsOf(s, by).reporting ? 'warn' : 'good'} />
            <Stat label={t('Open incidents')} value={formatNumber(s.open_incidents)} tone={(s.open_incidents ?? 0) > 0 ? 'bad' : 'default'} />
            <Stat label={t('Criticality')} value={<span className="small">{criticalityLabel(s.criticality)}</span>} />
            <Stat label={t('Environment')} value={<span className="small">{environmentLabel(s.environment)}</span>} />
          </div>
          <div className="split-wide">
            <div className="stack">
              <Panel title={t('Event volume')} actions={<TimeRangeSelect value={range} onChange={setRange} />}>
                <QueryState query={hist}>{(d) => <TimeSeriesChart data={d} groupBy="category" label={t('System event volume')} />}</QueryState>
              </Panel>
              <Panel title={t('Live incidents')} flush actions={<Link to={`/incidents?system_id=${s.id}`}>{t('All incidents')}</Link>}>
                <QueryState query={incidents}>
                  {(d) => (
                    <DataTable<IncidentSummary>
                      rows={asItems(d)}
                      rowKey={(i) => i.id}
                      onRowClick={(i) => navigate(`/incidents/${i.id}`)}
                      empty={t('No open, investigating or contained incidents.')}
                      // Panel width: 653px @1280 (987 - 320 side column - 14 gap), 753 @1440, 913 @1600.
                      // Fixed: Ref 110 + Severity 100 + Status 120 + Last activity 110 = 440 -> Title (flexible,
                      // truncates, min 160) gets 213 @1280, 313 @1440, 473 @1600. Nothing needs hiding.
                      columns={[
                        { id: 'ref', header: t('Ref'), width: 110, nowrap: true, cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
                        { id: 'sev', header: t('Severity'), width: 100, nowrap: true, cell: (i) => <SeverityBadge value={i.severity} compact /> },
                        { id: 'title', header: t('Title'), grow: true, cell: (i) => <span className="truncate" title={i.title}>{i.title}</span> },
                        { id: 'status', header: t('Status'), width: 120, nowrap: true, cell: (i) => <IncidentStatusBadge status={i.status} /> },
                        { id: 'when', header: t('Last activity'), width: 110, nowrap: true, cell: (i) => <Time value={i.last_event_at ?? i.created_at} /> },
                      ]}
                    />
                  )}
                </QueryState>
              </Panel>
            </div>
            <div className="stack">
              <Panel title={t('Details')}>
                <KeyValue
                  items={[
                    ['ID', <span className="mono small">{s.id}</span>],
                    [tc('system', 'Owner'), s.owner],
                    [t('Environment'), environmentLabel(s.environment)],
                    [t('Criticality'), criticalityLabel(s.criticality)],
                    [t('Tags'), <Tags tags={s.tags} />],
                    ...(s.device_count ? [[t('Devices without an agent'), <Link to="/agents?tab=devices">{formatNumber(s.device_count)}</Link>] as [string, React.ReactNode]] : []),
                    [t('Created'), <Time value={s.created_at} absolute />],
                    [t('Updated'), <Time value={s.updated_at} />],
                  ]}
                />
              </Panel>
            </div>
          </div>
          <Panel title={t('Agents')} flush actions={can('agents:enroll') ? <Link to={`/agents/enroll?system_id=${s.id}`}>{t('Add computer')}</Link> : null}>
            <QueryState query={agents}>
              {(d) => (
                <DataTable<Agent>
                  rows={asItems(d)}
                  rowKey={(a) => a.id}
                  onRowClick={(a) => navigate(`/agents/${a.id}`)}
                  empty={t('No hosts in this system yet.')}
                  defaultSort={{ key: 'name', dir: 'asc' }}
                  // Wrapper 987px @1280 (1147 @1440, 1307 @1600): OS 100 + Hostname 200 + State 110 + Version 100
                  // + Last seen 110 = 620 -> Name (flexible) 367 @1280, 527 @1440, 687 @1600.
                  columns={[
                    { id: 'os', header: 'OS', width: 100, nowrap: true, sortValue: (a) => a.os_family, cell: (a) => <OsBadge os={a.os_family} detail={a.os_name} /> },
                    { id: 'name', header: t('Name'), grow: true, sortValue: (a) => a.name, cell: (a) => <strong className="truncate" title={a.name || a.hostname}>{a.name || a.hostname}</strong> },
                    { id: 'host', header: t('Hostname'), width: 200, nowrap: true, hideBelow: 'md', cell: (a) => <span className="mono truncate" style={{ display: 'block', maxWidth: 180 }} title={a.hostname}>{a.hostname}</span> },
                    { id: 'state', header: t('State'), width: 110, nowrap: true, sortValue: (a) => (a.online ? 1 : 0), cell: (a) => <OnlineBadge online={a.online} status={a.status} /> },
                    { id: 'ver', header: t('Version'), width: 100, nowrap: true, hideBelow: 'sm', cell: (a) => <span className="mono">{a.agent_version || '—'}</span> },
                    { id: 'seen', header: t('Last seen'), width: 110, nowrap: true, sortValue: (a) => a.last_seen_at ?? '', cell: (a) => <Time value={a.last_seen_at} /> },
                  ]}
                />
              )}
            </QueryState>
          </Panel>
          </div>
          </div>
          <SystemFormModal open={editOpen} onOpenChange={setEditOpen} system={s} />
        </div>
      )}
    </QueryState>
  );
}
