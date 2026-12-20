import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { Boxes, Pencil, Puzzle, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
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
import { criticalityLabel, SystemFormModal } from './SystemFormModal';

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
  const hist = useApiQuery<TimeSeries>(can('events:read') ? '/events/histogram' : null, { system_id: id, range, bucket: BUCKET_FOR_RANGE[range] });

  const del = useApiMutation(() => api.del(`/systems/${id}`), {
    invalidate: ['/systems', '/dashboard'],
    onSuccess: () => {
      toast.success('System deleted');
      navigate('/systems');
    },
    onError: (e) =>
      toast.error('Delete refused', e.status === 409 ? 'The system still has agents or incidents. Move or remove them first.' : errorMessage(e)),
  });

  return (
    <QueryState query={sys} skeletonRows={8}>
      {(s) => (
        <div className="stack">
          <PageHeader
            icon={<Boxes size={20} />}
            title={s.name}
            subtitle={s.description || 'System'}
            actions={
              <>
                <Link className="btn" to={`/modules?scope_type=system&scope_id=${s.id}`}>
                  <Puzzle size={14} aria-hidden />
                  <span>Module configuration</span>
                </Link>
                {can('systems:write') ? (
                  <>
                    <Button icon={<Pencil size={14} />} onClick={() => setEditOpen(true)}>
                      Edit
                    </Button>
                    <ConfirmButton
                      icon={<Trash2 size={14} />}
                      title={`Delete system ${s.name}?`}
                      message="The server refuses deletion while agents or incidents reference this system."
                      confirmLabel="Delete"
                      onConfirm={() => del.mutateAsync()}
                    >
                      Delete
                    </ConfirmButton>
                  </>
                ) : null}
              </>
            }
          />
          <div className="grid-stats">
            <Stat label="Agents online" value={<>{formatNumber(s.online_count)}<span className="faint small"> / {formatNumber(s.agent_count)}</span></>} tone={(s.agent_count ?? 0) > (s.online_count ?? 0) ? 'warn' : 'good'} />
            <Stat label="Open incidents" value={formatNumber(s.open_incidents)} tone={(s.open_incidents ?? 0) > 0 ? 'bad' : 'default'} />
            <Stat label="Criticality" value={<span className="small">{criticalityLabel(s.criticality)}</span>} />
            <Stat label="Environment" value={<span className="small">{s.environment}</span>} />
          </div>
          <div className="split-wide">
            <div className="stack">
              <Panel title="Event volume" actions={<TimeRangeSelect value={range} onChange={setRange} />}>
                <QueryState query={hist}>{(d) => <TimeSeriesChart data={d} groupBy="category" label="System event volume" />}</QueryState>
              </Panel>
              <Panel title="Live incidents" flush actions={<Link to={`/incidents?system_id=${s.id}`}>All incidents</Link>}>
                <QueryState query={incidents}>
                  {(d) => (
                    <DataTable<IncidentSummary>
                      rows={asItems(d)}
                      rowKey={(i) => i.id}
                      onRowClick={(i) => navigate(`/incidents/${i.id}`)}
                      empty="No open, investigating or contained incidents."
                      // Panel width: 653px @1280 (987 - 320 side column - 14 gap), 753 @1440, 913 @1600.
                      // Fixed: Ref 110 + Severity 100 + Status 120 + Last activity 110 = 440 -> Title (flexible,
                      // truncates, min 160) gets 213 @1280, 313 @1440, 473 @1600. Nothing needs hiding.
                      columns={[
                        { id: 'ref', header: 'Ref', width: 110, nowrap: true, cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
                        { id: 'sev', header: 'Severity', width: 100, nowrap: true, cell: (i) => <SeverityBadge value={i.severity} compact /> },
                        { id: 'title', header: 'Title', className: 'cell-grow', cell: (i) => <span className="truncate" title={i.title}>{i.title}</span> },
                        { id: 'status', header: 'Status', width: 120, nowrap: true, cell: (i) => <IncidentStatusBadge status={i.status} /> },
                        { id: 'when', header: 'Last activity', width: 110, nowrap: true, cell: (i) => <Time value={i.last_event_at ?? i.created_at} /> },
                      ]}
                    />
                  )}
                </QueryState>
              </Panel>
            </div>
            <div className="stack">
              <Panel title="Details">
                <KeyValue
                  items={[
                    ['ID', <span className="mono small">{s.id}</span>],
                    ['Owner', s.owner],
                    ['Environment', s.environment],
                    ['Criticality', criticalityLabel(s.criticality)],
                    ['Tags', <Tags tags={s.tags} />],
                    ['Created', <Time value={s.created_at} absolute />],
                    ['Updated', <Time value={s.updated_at} />],
                  ]}
                />
              </Panel>
            </div>
          </div>
          <Panel title="Agents" flush actions={can('agents:enroll') ? <Link to={`/agents/enroll?system_id=${s.id}`}>Add host</Link> : null}>
            <QueryState query={agents}>
              {(d) => (
                <DataTable<Agent>
                  rows={asItems(d)}
                  rowKey={(a) => a.id}
                  onRowClick={(a) => navigate(`/agents/${a.id}`)}
                  empty="No hosts in this system yet."
                  defaultSort={{ key: 'name', dir: 'asc' }}
                  // Wrapper 987px @1280 (1147 @1440, 1307 @1600): OS 100 + Hostname 200 + State 110 + Version 100
                  // + Last seen 110 = 620 -> Name (flexible) 367 @1280, 527 @1440, 687 @1600.
                  columns={[
                    { id: 'os', header: 'OS', width: 100, nowrap: true, sortValue: (a) => a.os_family, cell: (a) => <OsBadge os={a.os_family} detail={a.os_name} /> },
                    { id: 'name', header: 'Name', className: 'cell-grow', sortValue: (a) => a.name, cell: (a) => <strong className="truncate" title={a.name || a.hostname}>{a.name || a.hostname}</strong> },
                    { id: 'host', header: 'Hostname', width: 200, nowrap: true, hideBelow: 'md', cell: (a) => <span className="mono truncate" style={{ display: 'block', maxWidth: 180 }} title={a.hostname}>{a.hostname}</span> },
                    { id: 'state', header: 'State', width: 110, nowrap: true, sortValue: (a) => (a.online ? 1 : 0), cell: (a) => <OnlineBadge online={a.online} status={a.status} /> },
                    { id: 'ver', header: 'Version', width: 100, nowrap: true, hideBelow: 'sm', cell: (a) => <span className="mono">{a.agent_version || '—'}</span> },
                    { id: 'seen', header: 'Last seen', width: 110, nowrap: true, sortValue: (a) => a.last_seen_at ?? '', cell: (a) => <Time value={a.last_seen_at} /> },
                  ]}
                />
              )}
            </QueryState>
          </Panel>
          <SystemFormModal open={editOpen} onOpenChange={setEditOpen} system={s} />
        </div>
      )}
    </QueryState>
  );
}
