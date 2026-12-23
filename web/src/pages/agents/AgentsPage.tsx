import { useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { Plus, Server } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, ListResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OftenOffBadge, OnlineBadge, OsBadge, Time } from '../../components/badges';
import { selectionColumn, useSelection } from '../../components/Bulk';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { OsSelect, SystemSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { SplitView, useSplitDocked } from '../../components/SplitView';
import { BulkAgents } from './BulkAgents';
import { fitColumns, type ColumnWidth } from './columnFit';
import { useKnownTab } from './useKnownTab';
import { AgentPreview } from './AgentPreview';
import { agentsOverview, groupComputers, identitiesText } from './agentGroups';
import { AddDeviceButton, DevicesPanel } from './DevicesPanel';
import { SystemLink } from './SystemLink';
import { Badge, EmptyState, PageHeader, Panel, SearchInput, Select, Switch, Tabs, Toolbar } from '../../components/ui';
import { useElementWidth } from '../../lib/useElementWidth';
import { useUrlState } from '../../lib/urlState';
import { EnrollmentTokens } from './EnrollmentTokens';
import { t, tc, tid, tn } from '../../i18n';
import { T } from '../../i18n/T';

/** The most agents the server returns at once. */
const PAGE = 500;
const SPLIT_FROM = 1500;
const PANE_ALWAYS_FROM = 2200;
/** Columns after the name, in the order they are given up (last first), with their nominal widths; see `fitColumns`. */
export const AGENT_COLUMN_ORDER: ColumnWidth[] = [
  { id: 'state', width: 110 },
  { id: 'seen', width: 110 },
  { id: 'os', width: 104 },
  { id: 'system', width: 240 },
  { id: 'ver', width: 90 },
  { id: 'osname', width: 280 },
  { id: 'ip', width: 150 },
  { id: 'ids', width: 220 },
  { id: 'event', width: 110 },
  { id: 'priv', width: 100 },
  { id: 'enrolled', width: 110 },
  { id: 'cfg', width: 90 },
];
export const AGENT_NAME_MIN = 200;

function AgentsPane({ rows }: { rows: readonly Agent[] }) {
  const o = agentsOverview(rows);
  const silent = o.total - o.reporting - o.away;
  return (
    <div className="stack">
      <p style={{ margin: 0, maxWidth: 'var(--measure, 68ch)' }}>{t('Select an agent to see what it collects, when it last reported and the way to its page.')}</p>
      <dl className="kv-list">
        <dt>{t('Computers')}</dt><dd>{o.total}</dd>
        <dt>{t('Reporting')}</dt><dd>{o.reporting}</dd>
        <dt>{t('Silent')}</dt><dd style={silent > 0 ? { color: 'var(--warn)' } : undefined}>{silent}</dd>
        {o.away > 0 ? <><dt>{t('Often off, not connected')}</dt><dd>{o.away}</dd></> : null}
      </dl>
      <p className="small muted" style={{ margin: 0 }}>{o.sentence}</p>
    </div>
  );
}

function listColumns<T>(cols: Column<T>[], listWidth: number | null): Column<T>[] {
  const fit = fitColumns(AGENT_COLUMN_ORDER, AGENT_NAME_MIN, listWidth);
  return fit ? cols.filter((c) => c.id === 'name' || c.id === 'select' || fit.has(c.id)) : cols;
}

function AgentsSummary() {
  const q = useApiQuery<ListResponse<Agent>>('/agents', { limit: PAGE });
  // one page does not hold them all: ask the server for the two numbers instead of counting a part
  const more = !!q.data && totalOf(q.data) > PAGE;
  const active = useApiQuery<ListResponse<Agent>>(more ? '/agents' : null, { status: 'active', limit: 1 });
  const online = useApiQuery<ListResponse<Agent>>(more ? '/agents' : null, { status: 'active', online: true, limit: 1 });
  if (!q.data) return null;
  if (more) {
    if (!active.data || !online.data) return null;
    const [n, up] = [totalOf(active.data), totalOf(online.data)];
    return <Summary tone={up === n ? 'ok' : up === 0 ? 'bad' : 'warn'}>{t('Reporting: {reporting} of {total} agents.', { reporting: up, total: n })}</Summary>;
  }
  const o = agentsOverview(asItems(q.data));
  if (o.total === 0) return null;
  return <Summary tone={o.tone}>{o.sentence}</Summary>;
}

export default function AgentsPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [f, setF] = useUrlState({ system_id: '', os: '', online: '', status: '', q: '', tab: 'agents', sel: '', offset: '0' });
  const offset = Math.max(0, Number(f.offset) || 0);
  const canWrite = can('agents:write');
  const picked = useSelection();
  const tabNow = useKnownTab(f.tab, can('agents:enroll') ? ['agents', 'devices', 'tokens'] : ['agents', 'devices'], (v) => setF({ tab: v }));
  const docked = useSplitDocked(SPLIT_FROM) === true;
  const masterRef = useRef<HTMLDivElement>(null);
  const masterWidth = useElementWidth(masterRef);
  const q = useApiQuery<ListResponse<Agent>>('/agents', {
    system_id: f.system_id,
    os: f.os,
    online: f.online,
    status: f.status,
    q: f.q,
    limit: PAGE,
    offset: offset || undefined,
  });

  // a computer enrolled again shows once (its current agent) unless a status is filtered or the user asks for every identity
  const [every, setEvery] = useState(false);
  const list = (
    <>
      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v, offset: '0' })} placeholder={t('Search name, hostname, IP…')} />
        <SystemSelect value={f.system_id} onChange={(v) => setF({ system_id: v, offset: '0' })} />
        <OsSelect value={f.os} onChange={(v) => setF({ os: v, offset: '0' })} />
        <Select
          aria-label={t('Connection')}
          value={f.online}
          onChange={(e) => setF({ online: e.target.value, offset: '0' })}
          placeholder={t('Online & offline')}
          options={[
            { value: 'true', label: t('Online') },
            { value: 'false', label: t('Offline') },
          ]}
        />
        <Select
          aria-label={t('Status')}
          value={f.status}
          onChange={(e) => setF({ status: e.target.value, offset: '0' })}
          placeholder={t('Any status')}
          options={[
            { value: 'active', label: tc('agent', 'Active') },
            { value: 'disabled', label: t('Disabled') },
            { value: 'revoked', label: t('Revoked') },
          ]}
        />
        <Switch checked={every || !!f.status} disabled={!!f.status} onChange={setEvery} label={t('Show every identity of re-enrolled computers')} />
      </Toolbar>
      <Panel flush>
        <QueryState
          query={q}
          isEmpty={(d) => asItems(d).length === 0 && !f.q && !f.system_id && !f.os && !f.online && !f.status}
          empty={
            <EmptyState title={t('No agents enrolled')}>
              {can('agents:enroll') ? (
                <T text="<a>Add your first computer</a>: choose Windows or Linux, install the agent there and paste one code." tags={{ a: (c) => <Link to="/agents/enroll">{c}</Link> }} />
              ) : (
                t('No agent has enrolled with this server yet.')
              )}
            </EmptyState>
          }
        >
          {(d) => {
            const all = asItems(d);
            const computers = groupComputers(all);
            const byId = new Map(computers.map((c) => [c.current.id, c]));
            const showAll = every || !!f.status;
            const rows = showAll ? all : computers.map((c) => c.current);
            return (
            <>
              <SplitView
                open={docked && !!f.sel}
                onClose={() => setF({ sel: '' })}
                title={all.find((a) => a.id === f.sel)?.name || all.find((a) => a.id === f.sel)?.hostname || t('Agent')}
                detail={f.sel ? <AgentPreview id={f.sel} /> : null}
                minWidth={SPLIT_FROM}
                keepPaneFrom={PANE_ALWAYS_FROM}
                placeholder={<AgentsPane rows={all} />}
              >
              <div ref={masterRef}>
              {canWrite ? <BulkAgents rows={rows} sel={picked} /> : null}
              <DataTable<Agent>
                rows={rows}
                activeKey={docked ? f.sel || null : null}
                rowKey={(a) => a.id}
                onRowClick={(a) => (docked ? setF({ sel: a.id }) : navigate(`/agents/${a.id}`))}
                defaultSort={{ key: 'name', dir: 'asc' }}
                empty={t('No agent matches the filters.')}
                caption={t('Agents')}
                columns={listColumns([
                  ...(canWrite ? [selectionColumn({ rows, sel: picked, id: (a: Agent) => a.id, label: (a: Agent) => t('Select {name}', { name: a.name || a.hostname }), all: t('Select all agents on this page') })] : []),
                  { id: 'os', header: 'OS', width: 104, sortValue: (a) => a.os_family, cell: (a) => <OsBadge os={a.os_family} detail={[a.os_name, a.os_version].filter(Boolean).join(' ')} /> },
                  {
                    id: 'name',
                    header: t('Name'),
                    grow: true,
                    sortValue: (a) => (a.name || a.hostname).toLowerCase(),
                    cell: (a) => (
                      <div style={{ minWidth: 0 }}>
                        <strong className="truncate">{a.name || a.hostname}</strong>
                        {a.often_off ? <OftenOffBadge /> : null}
                        {a.name && a.hostname && a.name !== a.hostname ? <span className="mono faint small truncate">{a.hostname}</span> : null}
                      </div>
                    ),
                  },
                  { id: 'state', header: t('State'), width: 110, sortValue: (a) => (a.status !== 'active' ? -1 : a.online ? 1 : 0), cell: (a) => <OnlineBadge online={a.online} status={a.status} /> },
                  { id: 'osname', header: t('Operating system'), hideBelow: 'md', maxWidth: 280, sortValue: (a) => a.os_name, cell: (a) => <span className="small">{[a.os_name, a.os_version].filter(Boolean).join(' ') || '—'} <span className="faint mono">{a.arch}</span></span> },
                  { id: 'ver', header: t('Agent'), sortValue: (a) => a.agent_version, hideBelow: 'sm', cell: (a) => <span className="mono">{a.agent_version || '—'}</span> },
                  { id: 'system', header: t('System'), maxWidth: 240, sortValue: (a) => a.system_name ?? a.system_id, cell: (a) => <span onClick={(e) => e.stopPropagation()}><SystemLink id={a.system_id} name={a.system_name} /></span> },
                  { id: 'ip', header: 'IP', hideBelow: 'md', width: 150, maxWidth: 200, cell: (a) => <span className="mono small">{(a.ip_addresses ?? []).slice(0, 2).join(', ') || '—'}</span> },
                  { id: 'seen', header: t('Last seen'), width: 110, sortValue: (a) => a.last_seen_at ?? '', cell: (a) => <Time value={a.last_seen_at} /> },
                  {
                    id: 'ids',
                    header: t('Identities'),
                    hideBelow: 'xl',
                    width: 220,
                    maxWidth: 320,
                    cell: (a) => {
                      const c = byId.get(a.id);
                      if (showAll) {
                        if (a.status !== 'active') return <Badge tone="muted">{a.status === 'revoked' ? t('revoked identity') : t('disabled identity')}</Badge>;
                        return <span className="faint small">{byId.has(a.id) ? t('current agent') : t('older identity of the same computer')}</span>;
                      }
                      return c && c.retired.length ? <span className="small">{identitiesText(c)}</span> : <span className="faint small">—</span>;
                    },
                  },
                  { id: 'event', header: t('Last event'), width: 110, hideBelow: '2xl', sortValue: (a) => a.last_event_at ?? '', cell: (a) => <Time value={a.last_event_at} /> },
                  { id: 'priv', header: t('Privilege'), width: 100, hideBelow: '2xl', sortValue: (a) => String(a.privilege_level), cell: (a) => <span className="small">{tid(`privilege.${a.privilege_level}`, String(a.privilege_level))}</span> },
                  { id: 'enrolled', header: t('Enrolled'), width: 110, hideBelow: '3xl', sortValue: (a) => a.enrolled_at, cell: (a) => <Time value={a.enrolled_at} /> },
                  { id: 'cfg', header: t('Config'), width: 90, hideBelow: '3xl', cell: (a) => <span className="mono small">v{a.applied_config_version}/{a.config_version}</span> },
                ], masterWidth)}
              />
              </div>
              </SplitView>
              <div className="pager">
                <span className="muted">
                  {totalOf(d) > PAGE ? tn(rows.length, '{n} computer on this page', '{n} computers on this page') : tn(rows.length, '{n} computer', '{n} computers')}
                  {rows.length !== totalOf(d) ? ` · ${tn(totalOf(d), '{n} agent identity', '{n} agent identities')}` : ''}
                </span>
                {totalOf(d) > PAGE ? <span className="muted small">{t('Search and filters look through all agents. Sorting works within this page.')}</span> : null}
              </div>
              <Pager total={totalOf(d)} limit={PAGE} offset={offset} onOffset={(o) => setF({ offset: String(o) })} />
            </>
            );
          }}
        </QueryState>
      </Panel>
    </>
  );

  return (
    <div>
      <PageHeader
        icon={<Server size={20} />}
        title={t('Agents')}
        subtitle={t('The Windows and Linux hosts that report to this server')}
        actions={
          <>
          <PageGuideTrigger id="page-agents" />
          {tabNow === 'devices' ? (canWrite ? <AddDeviceButton /> : null) : can('agents:enroll') ? (
            <Link className="btn btn-primary" to={f.system_id ? `/agents/enroll?system_id=${f.system_id}` : '/agents/enroll'}>
              <Plus size={14} aria-hidden />
              <span>{t('Add computer')}</span>
            </Link>
          ) : null}
          </>
        }
      />
      {tabNow === 'agents' ? <AgentsSummary /> : null}
      <PageGuide id="page-agents" title={t('How agents work')}>
        <p>
          {t('An agent is a small service on one computer. It collects events with its modules and sends them to this server; the server never connects into the host. A computer that is enrolled again gets a new agent identity. The list shows each computer once, with its current agent; its older identities are counted next to it, and “Show every identity” lists them all.')}
        </p>
        <FlowDiagram
          label={t('From a computer to this server')}
          layout="pipeline"
          nodes={[
            { id: 'host', label: t('Computer'), sublabel: t('Windows or Linux') },
            { id: 'agent', label: t('Agent'), sublabel: t('one service, one identity') },
            { id: 'mods', label: t('Modules'), sublabel: t('what it collects'), to: '/modules' },
            { id: 'srv', label: t('This server'), sublabel: t('stores events, runs rules'), to: '/rules' },
          ]}
        />
      </PageGuide>
      <Tabs
        value={tabNow}
        onValueChange={(v) => setF({ tab: v })}
        tabs={[
          { value: 'agents', label: t('Agents'), content: list },
          { value: 'devices', label: t('Devices without an agent'), content: <DevicesPanel /> },
          {
            value: 'tokens',
            label: t('Install codes'),
            hidden: !can('agents:enroll'),
            content: (
              <Panel flush>
                <EnrollmentTokens />
              </Panel>
            ),
          },
        ]}
      />
    </div>
  );
}
