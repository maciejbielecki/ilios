import { Link, useNavigate } from 'react-router';
import { Plus, Server } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, ListResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OnlineBadge, OsBadge, Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { OsSelect, SystemSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { SystemLink } from './SystemLink';
import { EmptyState, PageHeader, Panel, SearchInput, Select, Tabs, Toolbar } from '../../components/ui';
import { formatCount } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { EnrollmentTokens } from './EnrollmentTokens';

export default function AgentsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [f, setF] = useUrlState({ system_id: '', os: '', online: '', status: '', q: '', tab: 'agents' });
  const q = useApiQuery<ListResponse<Agent>>('/agents', {
    system_id: f.system_id,
    os: f.os,
    online: f.online,
    status: f.status,
    q: f.q,
    limit: 500,
  });

  const list = (
    <>
      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v })} placeholder="Search name, hostname, IP…" />
        <SystemSelect value={f.system_id} onChange={(v) => setF({ system_id: v })} />
        <OsSelect value={f.os} onChange={(v) => setF({ os: v })} />
        <Select
          aria-label="Connection"
          value={f.online}
          onChange={(e) => setF({ online: e.target.value })}
          placeholder="Online & offline"
          options={[
            { value: 'true', label: 'Online' },
            { value: 'false', label: 'Offline' },
          ]}
        />
        <Select
          aria-label="Status"
          value={f.status}
          onChange={(e) => setF({ status: e.target.value })}
          placeholder="Any status"
          options={[
            { value: 'active', label: 'Active' },
            { value: 'disabled', label: 'Disabled' },
            { value: 'revoked', label: 'Revoked' },
          ]}
        />
      </Toolbar>
      <Panel flush>
        <QueryState
          query={q}
          isEmpty={(d) => asItems(d).length === 0 && !f.q && !f.system_id && !f.os && !f.online && !f.status}
          empty={
            <EmptyState title="No agents enrolled">
              {can('agents:enroll') ? (
                <>
                  <Link to="/agents/enroll">Add your first host</Link>: pick a system, copy one install command and run it on a Windows or Linux machine.
                </>
              ) : (
                'No agent has enrolled with this server yet.'
              )}
            </EmptyState>
          }
        >
          {(d) => (
            <>
              <DataTable<Agent>
                rows={asItems(d)}
                rowKey={(a) => a.id}
                onRowClick={(a) => navigate(`/agents/${a.id}`)}
                defaultSort={{ key: 'name', dir: 'asc' }}
                empty="No agent matches the filters."
                caption="Agents"
                columns={[
                  { id: 'os', header: 'OS', width: 104, sortValue: (a) => a.os_family, cell: (a) => <OsBadge os={a.os_family} detail={[a.os_name, a.os_version].filter(Boolean).join(' ')} /> },
                  {
                    id: 'name',
                    header: 'Name',
                    sortValue: (a) => (a.name || a.hostname).toLowerCase(),
                    cell: (a) => (
                      <div style={{ minWidth: 0 }}>
                        <strong className="truncate">{a.name || a.hostname}</strong>
                        {a.name && a.hostname && a.name !== a.hostname ? <span className="mono faint small truncate">{a.hostname}</span> : null}
                      </div>
                    ),
                  },
                  { id: 'state', header: 'State', width: 110, sortValue: (a) => (a.status !== 'active' ? -1 : a.online ? 1 : 0), cell: (a) => <OnlineBadge online={a.online} status={a.status} /> },
                  { id: 'osname', header: 'Operating system', hideBelow: 'md', sortValue: (a) => a.os_name, cell: (a) => <span className="small">{[a.os_name, a.os_version].filter(Boolean).join(' ') || '—'} <span className="faint mono">{a.arch}</span></span> },
                  { id: 'ver', header: 'Agent', sortValue: (a) => a.agent_version, hideBelow: 'sm', cell: (a) => <span className="mono">{a.agent_version || '—'}</span> },
                  { id: 'system', header: 'System', sortValue: (a) => a.system_name ?? a.system_id, cell: (a) => <span onClick={(e) => e.stopPropagation()}><SystemLink id={a.system_id} name={a.system_name} /></span> },
                  { id: 'ip', header: 'IP', hideBelow: 'md', cell: (a) => <span className="mono small">{(a.ip_addresses ?? []).slice(0, 2).join(', ') || '—'}</span> },
                  { id: 'seen', header: 'Last seen', width: 110, sortValue: (a) => a.last_seen_at ?? '', cell: (a) => <Time value={a.last_seen_at} /> },
                ]}
              />
              <div className="pager">
                <span className="muted">{formatCount(totalOf(d), 'agent')}</span>
              </div>
            </>
          )}
        </QueryState>
      </Panel>
    </>
  );

  return (
    <div>
      <PageHeader
        icon={<Server size={20} />}
        title="Agents"
        subtitle="The Windows and Linux hosts that report to this server"
        actions={
          can('agents:enroll') ? (
            <Link className="btn btn-primary" to={f.system_id ? `/agents/enroll?system_id=${f.system_id}` : '/agents/enroll'}>
              <Plus size={14} aria-hidden />
              <span>Add host</span>
            </Link>
          ) : null
        }
      />
      {can('agents:enroll') ? (
        <Tabs
          value={f.tab}
          onValueChange={(v) => setF({ tab: v })}
          tabs={[
            { value: 'agents', label: 'Agents', content: list },
            {
              value: 'tokens',
              label: 'Install commands',
              content: (
                <Panel flush>
                  <EnrollmentTokens />
                </Panel>
              ),
            },
          ]}
        />
      ) : (
        list
      )}
    </div>
  );
}
