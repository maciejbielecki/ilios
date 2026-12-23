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
import { criticalityLabel, environmentLabel, SystemFormModal } from './SystemFormModal';
import { t, tc, tn } from '../../i18n';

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
    onSuccess: () => toast.success(t('System deleted')),
    onError: (e) =>
      toast.error(
        t('Delete refused'),
        e.status === 409 ? t('The system still has agents, devices or incidents. Move or remove them first.') : errorMessage(e),
      ),
  });

  const needle = f.q.toLowerCase();
  return (
    <div>
      <PageHeader
        icon={<Boxes size={20} />}
        title={t('Systems')}
        subtitle={t('Independently managed IT systems; each groups its agents, configuration and incidents')}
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
              {t('New system')}
            </Button>
          ) : null}
          </>
        }
      />
      {q.data ? <Summary tone={systemsSentence(asItems(q.data), by).tone}>{systemsSentence(asItems(q.data), by).sentence}</Summary> : null}
      <PageGuide id="page-systems" title={t('What a system is')}>
        <p>
          {t('A system is a group of hosts you manage together, for example one application or one office. Module settings and notification policies can be set per system, and incidents are grouped by system.')}
        </p>
        <TreeDiagram
          label={t('Example: a system with two hosts')}
          defaultOpenDepth={3}
          nodes={[{ id: 'sys', label: t('Web shop'), meta: t('a system'), children: [{ id: 'h1', label: 'web-01', meta: t('Linux host with an agent') }, { id: 'h2', label: 'db-01', meta: t('Linux host with an agent') }] }]}
        />
      </PageGuide>
      
      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v })} placeholder={t('Filter by name, owner, tag…')} />
      </Toolbar>
      <Panel flush>
        <QueryState
          query={q}
          isEmpty={(d) => asItems(d).length === 0}
          empty={
            <EmptyState title={t('No systems yet')}>
              {canWrite ? t('Create a system, then add computers to it.') : t('An operator has not created any system yet.')}
            </EmptyState>
          }
        >
          {(d) => {
            const rows = asItems(d).filter(
              (s) =>
                !needle ||
                s.name.toLowerCase().includes(needle) ||
                (s.owner ?? '').toLowerCase().includes(needle) ||
                (s.tags ?? []).some((txt) => txt.toLowerCase().includes(needle)),
            );
            return (
              <DataTable<SystemRecord>
                rows={rows}
                rowKey={(s) => s.id}
                onRowClick={(s) => navigate(`/systems/${s.id}`)}
                defaultSort={{ key: 'name', dir: 'asc' }}
                empty={t('No system matches the filter.')}
                columns={[
                  { id: 'name', header: t('Name'), grow: true, sortValue: (s) => s.name.toLowerCase(), cell: (s) => <strong>{s.name}</strong> },
                  { id: 'env', header: t('Environment'), sortValue: (s) => s.environment, cell: (s) => <Badge tone={s.environment === 'production' ? 'accent' : 'neutral'}>{environmentLabel(s.environment)}</Badge> },
                  { id: 'crit', header: t('Criticality'), sortValue: (s) => s.criticality, cell: (s) => <span className="mono">{criticalityLabel(s.criticality)}</span>, hideBelow: 'sm' },
                  { id: 'owner', header: tc('system', 'Owner'), sortValue: (s) => s.owner, cell: (s) => s.owner || <span className="muted">—</span>, hideBelow: 'md' },
                  { id: 'tags', header: t('Tags'), cell: (s) => <Tags tags={s.tags} />, hideBelow: 'md' },
                  {
                    id: 'health',
                    header: t('Health'),
                    width: 150,
                    sortValue: (s) => healthBar(countsOf(s, by)).offline,
                    cell: (s) => {
                      const b = healthBar(countsOf(s, by));
                      const text = b.total === 0 ? (s.device_count ? tn(s.device_count, '{n} device', '{n} devices') : t('no hosts')) : b.offline === 0 ? t('all reporting') : tn(b.offline, '{n} silent', '{n} silent');
                      return (
                        <span className="health-cell">
                          <span className="health-bar" role="img" aria-label={t('{online} of {total} agents online', { online: b.online, total: b.total })}>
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
                    header: t('Hosts reporting'),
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
                    header: t('Open incidents'),
                    align: 'right',
                    sortValue: (s) => s.open_incidents ?? 0,
                    cell: (s) => (s.open_incidents ? <Badge tone="bad">{s.open_incidents}</Badge> : <span className="mono faint">{formatNumber(s.open_incidents)}</span>),
                  },
                  ...(canWrite
                    ? [
                        {
                          id: 'actions',
                          header: <span className="sr-only">{t('Actions')}</span>,
                          width: 90,
                          cell: (s: SystemRecord) => (
                            <span className="row" style={{ flexWrap: 'nowrap', gap: 2 }} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                              <IconButton
                                label={t('Edit {name}', { name: s.name })}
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
                                title={t('Delete system {name}?', { name: s.name })}
                                message={t('The server refuses deletion while agents or incidents reference this system.')}
                                confirmLabel={t('Delete')}
                                onConfirm={() => del.mutateAsync(s.id)}
                              >
                                <span className="sr-only">{t('Delete {name}', { name: s.name })}</span>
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
