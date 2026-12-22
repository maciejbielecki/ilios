import { useState } from 'react';
import { useNavigate } from 'react-router';
import { Boxes, Pencil, Plus, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ListResponse, SystemRecord } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { DataTable } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { TreeDiagram } from '../../components/TreeDiagram';
import type { Agent } from '../../api/types';
import { countsBySystem, countsOf, healthBar, systemsSentence } from './systemSummary';
import '../../styles/agents.css';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, EmptyState, IconButton, PageHeader, Panel, SearchInput, Tags, Toolbar } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { criticalityLabel, SystemFormModal } from './SystemFormModal';

export default function SystemsPage() {
  const { can } = useAuth();
  const canWrite = can('systems:write');
  const navigate = useNavigate();
  const toast = useToast();
  const [f, setF] = useUrlState({ q: '' });
  const [editing, setEditing] = useState<SystemRecord | null>(null);
  const [open, setOpen] = useState(false);
  const q = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agentsQ = useApiQuery<ListResponse<Agent>>(can('agents:read') ? '/agents' : null, { limit: 500 });
  const by = agentsQ.data ? countsBySystem(asItems(agentsQ.data)) : undefined;

  const del = useApiMutation((id: string) => api.del(`/systems/${id}`), {
    invalidate: ['/systems', '/dashboard'],
    onSuccess: () => toast.success('System deleted'),
    onError: (e) =>
      toast.error(
        'Delete refused',
        e.status === 409 ? 'The system still has agents or incidents. Move or remove them first.' : errorMessage(e),
      ),
  });

  const needle = f.q.toLowerCase();
  return (
    <div>
      <PageHeader
        icon={<Boxes size={20} />}
        title="Systems"
        subtitle="Independently managed IT systems; each groups its agents, configuration and incidents"
        actions={
          <>
          <PageGuideTrigger id="page-systems" />
          {canWrite ? (
            <Button
              variant="primary"
              icon={<Plus size={14} />}
              onClick={() => {
                setEditing(null);
                setOpen(true);
              }}
            >
              New system
            </Button>
          ) : null}
          </>
        }
      />
      {q.data ? <Summary tone={systemsSentence(asItems(q.data), by).tone}>{systemsSentence(asItems(q.data), by).sentence}</Summary> : null}
      <PageGuide id="page-systems" title="What a system is">
        <p>
          A system is a group of hosts you manage together, for example one application or one office. Module settings and notification policies can be set
          per system, and incidents are grouped by system.
        </p>
        <TreeDiagram
          label="Example: a system with two hosts"
          defaultOpenDepth={3}
          nodes={[{ id: 'sys', label: 'Web shop', meta: 'a system', children: [{ id: 'h1', label: 'web-01', meta: 'Linux host with an agent' }, { id: 'h2', label: 'db-01', meta: 'Linux host with an agent' }] }]}
        />
      </PageGuide>
      
      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v })} placeholder="Filter by name, owner, tag…" />
      </Toolbar>
      <Panel flush>
        <QueryState
          query={q}
          isEmpty={(d) => asItems(d).length === 0}
          empty={
            <EmptyState title="No systems yet">
              {canWrite ? 'Create a system, then add computers to it.' : 'An operator has not created any system yet.'}
            </EmptyState>
          }
        >
          {(d) => {
            const rows = asItems(d).filter(
              (s) =>
                !needle ||
                s.name.toLowerCase().includes(needle) ||
                (s.owner ?? '').toLowerCase().includes(needle) ||
                (s.tags ?? []).some((t) => t.toLowerCase().includes(needle)),
            );
            return (
              <DataTable<SystemRecord>
                rows={rows}
                rowKey={(s) => s.id}
                onRowClick={(s) => navigate(`/systems/${s.id}`)}
                defaultSort={{ key: 'name', dir: 'asc' }}
                empty="No system matches the filter."
                columns={[
                  { id: 'name', header: 'Name', grow: true, sortValue: (s) => s.name.toLowerCase(), cell: (s) => <strong>{s.name}</strong> },
                  { id: 'env', header: 'Environment', sortValue: (s) => s.environment, cell: (s) => <Badge tone={s.environment === 'production' ? 'accent' : 'neutral'}>{s.environment}</Badge> },
                  { id: 'crit', header: 'Criticality', sortValue: (s) => s.criticality, cell: (s) => <span className="mono">{criticalityLabel(s.criticality)}</span>, hideBelow: 'sm' },
                  { id: 'owner', header: 'Owner', sortValue: (s) => s.owner, cell: (s) => s.owner || <span className="muted">—</span>, hideBelow: 'md' },
                  { id: 'tags', header: 'Tags', cell: (s) => <Tags tags={s.tags} />, hideBelow: 'md' },
                  {
                    id: 'health',
                    header: 'Health',
                    width: 150,
                    sortValue: (s) => healthBar(countsOf(s, by)).offline,
                    cell: (s) => {
                      const b = healthBar(countsOf(s, by));
                      const text = b.total === 0 ? 'no hosts' : b.offline === 0 ? 'all reporting' : `${b.offline} silent`;
                      return (
                        <span className="health-cell">
                          <span className="health-bar" role="img" aria-label={`${b.online} of ${b.total} agents online`}>
                            <i className="hb-on" style={{ width: `${b.total ? (b.online / b.total) * 100 : 0}%` }} />
                            <i className="hb-off" style={{ width: `${b.total ? (b.offline / b.total) * 100 : 0}%` }} />
                          </span>
                          <span className="small">{text}</span>
                        </span>
                      );
                    },
                  },
                  {
                    id: 'agents',
                    header: 'Hosts reporting',
                    align: 'right',
                    sortValue: (s) => s.agent_count ?? 0,
                    cell: (s) => {
                      const c = countsOf(s, by);
                      return (
                        <span className="mono">
                          {formatNumber(c.reporting)}
                          <span className="faint"> / {formatNumber(c.total)}</span>
                        </span>
                      );
                    },
                  },
                  {
                    id: 'inc',
                    header: 'Open incidents',
                    align: 'right',
                    sortValue: (s) => s.open_incidents ?? 0,
                    cell: (s) => (s.open_incidents ? <Badge tone="bad">{s.open_incidents}</Badge> : <span className="mono faint">{formatNumber(s.open_incidents)}</span>),
                  },
                  ...(canWrite
                    ? [
                        {
                          id: 'actions',
                          header: <span className="sr-only">Actions</span>,
                          width: 90,
                          cell: (s: SystemRecord) => (
                            <span className="row" style={{ flexWrap: 'nowrap', gap: 2 }} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                              <IconButton
                                label={`Edit ${s.name}`}
                                onClick={() => {
                                  setEditing(s);
                                  setOpen(true);
                                }}
                              >
                                <Pencil size={14} />
                              </IconButton>
                              <ConfirmButton
                                variant="ghost"
                                size="sm"
                                icon={<Trash2 size={14} />}
                                title={`Delete system ${s.name}?`}
                                message="The server refuses deletion while agents or incidents reference this system."
                                confirmLabel="Delete"
                                onConfirm={() => del.mutateAsync(s.id)}
                              >
                                <span className="sr-only">Delete {s.name}</span>
                              </ConfirmButton>
                            </span>
                          ),
                        },
                      ]
                    : []),
                ]}
              />
            );
          }}
        </QueryState>
      </Panel>
      <SystemFormModal open={open} onOpenChange={setOpen} system={editing} />
    </div>
  );
}
