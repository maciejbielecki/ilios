import { useState } from 'react';
import { Link, useNavigate } from 'react-router';
import { Plus, Siren, X } from 'lucide-react';
import { api, asItems, totalOf } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { INCIDENT_STATUSES, SEVERITIES, type Incident, type IncidentListItem, type IncidentStats, type ListResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Can } from '../../auth/Can';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, Pager, type Column, type SortState } from '../../components/DataTable';
import { AgentSelect, MoreFilters, SeveritySelect, SystemSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { IncidentRef } from '../../components/refs';
import { SystemLink } from './EntityRef';
import { useToast } from '../../components/Toasts';
import { Button, Field, Input, Modal, PageHeader, Panel, SearchInput, Select, Stat, Term, Textarea, Toolbar } from '../../components/ui';
import { formatConfidence, formatCount, formatDuration, formatNumber, humanize, isoToLocalInput, localInputToIso } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { useUrlState } from '../../lib/urlState';

const LIMIT = 50;

const DEFAULTS = {
  status: 'live',
  severity_min: '',
  system: '',
  agent: '',
  assignee: '',
  category: '',
  q: '',
  from: '',
  to: '',
  sort: 'last_event_at',
  order: 'desc',
  offset: '0',
};

/** Value of the assignee filter (and of `?assignee=` in the address) for incidents nobody is assigned to. */
export const UNASSIGNED = 'unassigned';

const STATUS_CHIPS = ['live', ...INCIDENT_STATUSES] as const;
const ACTIVE_HELP = 'Open, investigating and contained incidents: everything that is not yet resolved or closed.';

export interface AssignableUser {
  id: string;
  username: string;
  display_name: string;
}

export function useAssignableUsers(): AssignableUser[] {
  const { can } = useAuth();
  // /users/assignable needs only incidents:write and returns just id, username and display name
  // of enabled users who may be assigned incidents (no e-mail, role or MFA state).
  const q = useApiQuery<AssignableUser[]>(can('incidents:write') ? '/users/assignable' : null, undefined, { staleTime: 60_000 });
  return Array.isArray(q.data) ? q.data : [];
}

export default function IncidentsPage() {
  const [f, setF] = useUrlState(DEFAULTS);
  const { user } = useAuth();
  const navigate = useNavigate();
  const users = useAssignableUsers();
  const [creating, setCreating] = useState(false);
  const offset = Number(f.offset) || 0;

  // 'all' = no status filter (an empty value would fall back to the default 'live')
  const statuses = f.status && f.status !== 'all' ? f.status.split(',').filter(Boolean) : [];
  const stats = useApiQuery<IncidentStats>('/incidents/stats', { range: '30d' }, { staleTime: 60_000 });
  const q = useApiQuery<ListResponse<IncidentListItem>>('/incidents', {
    status: f.status === 'all' ? undefined : f.status,
    severity_min: f.severity_min,
    system_id: f.system,
    agent_id: f.agent,
    assignee_id: f.assignee === UNASSIGNED ? undefined : f.assignee,
    unassigned: f.assignee === UNASSIGNED ? true : undefined,
    category: f.category,
    q: f.q,
    from: f.from,
    to: f.to,
    sort: f.sort,
    order: f.order,
    limit: LIMIT,
    offset,
  });

  const categories = Array.from(new Set(asItems(q.data).map((i) => i.category).filter((c): c is string => !!c))).sort();
  const hiddenFilterCount = [f.system, f.agent, f.category, f.from, f.to].filter(Boolean).length;
  const categoryListId = 'incident-categories';
  // anything that narrows the list: the hidden filters, the toolbar, and a status chip other than the default
  const filtered = hiddenFilterCount > 0 || !!f.q || !!f.severity_min || !!f.assignee || f.status !== DEFAULTS.status;
  const clearAll = () =>
    setF({ status: DEFAULTS.status, severity_min: '', system: '', agent: '', assignee: '', category: '', q: '', from: '', to: '', offset: '0' });

  const toggleStatus = (s: string) => {
    let next: string[];
    if (s === 'live') next = statuses.includes('live') ? [] : ['live'];
    else {
      const base = statuses.filter((x) => x !== 'live');
      next = base.includes(s) ? base.filter((x) => x !== s) : [...base, s];
    }
    setF({ status: next.length ? next.join(',') : 'all', offset: '0' });
  };

  const columns: Column<IncidentListItem>[] = [
    { id: 'ref', header: 'Ref', width: 104, nowrap: true, sortKey: 'number', cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
    { id: 'sev', header: 'Severity', width: 104, sortKey: 'severity', cell: (i) => <SeverityBadge value={i.severity} /> },
    {
      id: 'title',
      header: 'Title',
      sortKey: 'title',
      className: 'cell-grow',
      cell: (i) => (
        <div style={{ minWidth: 0 }}>
          <Link to={`/incidents/${i.id}`} className="truncate" title={i.title} style={{ color: 'var(--text)', fontWeight: 500 }}>
            {i.title}
          </Link>
          {i.category ? <span className="faint small">{humanize(i.category)}</span> : null}
        </div>
      ),
    },
    { id: 'status', header: 'Status', width: 120, sortKey: 'status', cell: (i) => <IncidentStatusBadge status={i.status} /> },
    { id: 'system', header: 'System', width: 140, hideBelow: 'xl', cell: (i) => <SystemLink id={i.system_id} name={i.system_name} /> },
    {
      id: 'host',
      header: 'Host',
      width: 180,
      hideBelow: 'sm',
      cell: (i) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          {i.os_family ? <OsBadge os={i.os_family} /> : null}
          {i.agent_id ? (
            <Link to={`/agents/${i.agent_id}`} className="mono small truncate">
              {i.agent_name || i.host || i.agent_id.slice(0, 8)}
            </Link>
          ) : (
            <span className="mono small">{i.host || '—'}</span>
          )}
        </span>
      ),
    },
    {
      id: 'conf',
      header: <Term help="How sure the detection logic is that this is a real threat (0–100%).">Confidence</Term>,
      width: 96,
      align: 'right',
      sortKey: 'confidence',
      hideBelow: 'xl', cell: (i) => <span className="mono small">{formatConfidence(i.confidence)}</span>,
    },
    { id: 'events', header: 'Events', width: 70, align: 'right', sortKey: 'event_count', hideBelow: 'xl', cell: (i) => <span className="mono small">{formatNumber(i.event_count)}</span> },
    { id: 'assignee', header: 'Assignee', width: 120, hideBelow: 'lg', cell: (i) => (i.assignee_name ? <span className="small">{i.assignee_name}</span> : <span className="faint small">unassigned</span>) },
    { id: 'last', header: 'Last event', width: 104, nowrap: true, sortKey: 'last_event_at', cell: (i) => <Time value={i.last_event_at} /> },
  ];

  const sort: SortState = { key: f.sort, dir: f.order === 'asc' ? 'asc' : 'desc' };

  return (
    <div className="stack">
      <PageHeader
        title="Incidents"
        subtitle="Correlated detections requiring attention"
        icon={<Siren size={20} />}
        actions={
          <Can perm="incidents:write">
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => setCreating(true)}>
              New incident
            </Button>
          </Can>
        }
      />

      <IncidentKpis stats={stats.data} />

      <div className="chip-list" role="group" aria-label="Status filter">
        {STATUS_CHIPS.map((s) => (
          <button
            key={s}
            type="button"
            className="chip"
            aria-pressed={statuses.includes(s)}
            title={s === 'live' ? ACTIVE_HELP : undefined}
            onClick={() => toggleStatus(s)}
          >
            {s === 'live' ? 'Active' : humanize(s)}
          </button>
        ))}
        {statuses.length === 0 ? <span className="muted small">All statuses</span> : null}
      </div>

      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v, offset: '0' })} placeholder="Search title, host, rule…" />
        <SeveritySelect value={f.severity_min} onChange={(v) => setF({ severity_min: v, offset: '0' })} />
        <Select
          aria-label="Assignee"
          value={f.assignee}
          onChange={(e) => setF({ assignee: e.target.value, offset: '0' })}
          placeholder="Any assignee"
          options={[
            { value: UNASSIGNED, label: 'Unassigned' },
            ...(user ? [{ value: user.id, label: 'Assigned to me' }] : []),
            ...users.filter((u) => u.id !== user?.id).map((u) => ({ value: u.id, label: u.display_name || u.username })),
          ]}
        />
        <MoreFilters activeCount={hiddenFilterCount} onClear={() => setF({ system: '', agent: '', category: '', from: '', to: '', offset: '0' })}>
          <SystemSelect value={f.system} onChange={(v) => setF({ system: v, agent: '', offset: '0' })} />
          <AgentSelect value={f.agent} systemId={f.system || undefined} onChange={(v) => setF({ agent: v, offset: '0' })} />
          <Input
            aria-label="Category"
            list={categoryListId}
            placeholder="Category"
            value={f.category}
            onChange={(e) => setF({ category: e.target.value, offset: '0' })}
            style={{ width: 180 }}
          />
          <datalist id={categoryListId}>
            {categories.map((c) => (
              <option key={c} value={c} label={humanize(c)} />
            ))}
          </datalist>
          <label className="row small muted" style={{ gap: 4 }}>
            From
            <Input type="datetime-local" aria-label="From" value={isoToLocalInput(f.from)} onChange={(e) => setF({ from: localInputToIso(e.target.value) ?? '', offset: '0' })} style={{ width: 190 }} />
          </label>
          <label className="row small muted" style={{ gap: 4 }}>
            To
            <Input type="datetime-local" aria-label="To" value={isoToLocalInput(f.to)} onChange={(e) => setF({ to: localInputToIso(e.target.value) ?? '', offset: '0' })} style={{ width: 190 }} />
          </label>
        </MoreFilters>
      </Toolbar>

      <Panel flush title={q.data ? formatCount(totalOf(q.data), 'incident') : 'Incidents'}>
        <QueryState query={q} skeletonRows={10}>
          {(d) => (
            <>
              <DataTable
                columns={columns}
                rows={asItems(d)}
                rowKey={(i) => i.id}
                onRowClick={(i) => navigate(`/incidents/${i.id}`)}
                sort={sort}
                onSortChange={(s) => setF({ sort: s.key, order: s.dir, offset: '0' })}
                rowClassName={(i) => `sev-stripe-${normalizeSeverity(i.severity)}`}
                empty={
                  filtered ? (
                    <div className="stack-sm" style={{ alignItems: 'center' }}>
                      <span>No incidents match these filters.</span>
                      <Button size="sm" icon={<X size={13} aria-hidden />} onClick={clearAll}>
                        Clear filters
                      </Button>
                    </div>
                  ) : (
                    'No incidents match these filters.'
                  )
                }
                caption="Incidents"
              />
              <Pager total={totalOf(d)} limit={LIMIT} offset={offset} onOffset={(o) => setF({ offset: String(o) })} />
            </>
          )}
        </QueryState>
      </Panel>

      {creating ? <CreateIncidentModal onClose={() => setCreating(false)} onCreated={(id) => navigate(`/incidents/${id}`)} /> : null}
    </div>
  );
}

/** Real figures from `GET /incidents/stats?range=30d` (MTTA/MTTR over incidents created in the window). */
function IncidentKpis({ stats }: { stats: IncidentStats | undefined }) {
  if (!stats) return null;
  return (
    <div className="grid-stats">
      <Stat label="Active now" tone={stats.open_now > 0 ? 'warn' : 'good'} value={formatNumber(stats.open_now)} hint="open, investigating or contained" />
      <Stat label="New (30 days)" value={formatNumber(stats.total)} hint={`${formatNumber(stats.by_status.resolved + stats.by_status.closed + stats.by_status.false_positive)} resolved or closed`} />
      <Stat
        label={
          <>
            <Term help="Time to acknowledge: how long an incident waits before someone picks it up. The tile shows the median (the typical incident); the average is in the line below.">MTTA</Term> (median, 30 days)
          </>
        }
        value={formatDuration(stats.mtta_secs.median)}
        hint={stats.mtta_secs.samples ? `${formatNumber(stats.mtta_secs.samples)} acknowledged · avg ${formatDuration(stats.mtta_secs.avg)}` : 'no incident acknowledged yet'}
      />
      <Stat
        label={
          <>
            <Term help="Time to resolve: how long it takes from creation until an incident is resolved. The tile shows the median (the typical incident); the average is in the line below.">MTTR</Term> (median, 30 days)
          </>
        }
        value={formatDuration(stats.mttr_secs.median)}
        hint={stats.mttr_secs.samples ? `${formatNumber(stats.mttr_secs.samples)} resolved · avg ${formatDuration(stats.mttr_secs.avg)}` : 'no incident resolved yet'}
      />
    </div>
  );
}

function CreateIncidentModal({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const toast = useToast();
  const [form, setForm] = useState({ title: '', description: '', severity: 'medium', system_id: '', agent_id: '', category: '' });
  const m = useApiMutation(
    () =>
      api.post<Incident>('/incidents', {
        title: form.title,
        description: form.description || undefined,
        severity: form.severity,
        system_id: form.system_id,
        agent_id: form.agent_id || undefined,
        category: form.category || undefined,
      }),
    {
      invalidate: ['/incidents', '/dashboard'],
      onSuccess: (inc) => {
        toast.success('Incident created', inc?.title);
        onClose();
        if (inc?.id) onCreated(inc.id);
      },
    },
  );
  const fieldErrors = m.error?.fieldErrors() ?? {};
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title="Create manual incident"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!form.title.trim() || !form.system_id} onClick={() => m.mutate()}>
            Create
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label="Title" htmlFor="ni-title" required className="full" error={fieldErrors.title}>
          <Input id="ni-title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} autoFocus />
        </Field>
        <Field label="Severity" htmlFor="ni-sev" required error={fieldErrors.severity}>
          <Select id="ni-sev" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))} />
        </Field>
        <Field label="Category" htmlFor="ni-cat" hint="e.g. credential_access" error={fieldErrors.category}>
          <Input id="ni-cat" mono value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
        </Field>
        <Field label="System" htmlFor="ni-sys" required error={fieldErrors.system_id}>
          <SystemSelect id="ni-sys" required value={form.system_id} onChange={(v) => setForm({ ...form, system_id: v, agent_id: '' })} />
        </Field>
        <Field label="Agent" htmlFor="ni-agent" error={fieldErrors.agent_id}>
          <AgentSelect id="ni-agent" allLabel="(none)" systemId={form.system_id || undefined} value={form.agent_id} onChange={(v) => setForm({ ...form, agent_id: v })} />
        </Field>
        <Field label="Description" htmlFor="ni-desc" className="full" error={fieldErrors.description}>
          <Textarea id="ni-desc" rows={4} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
      </div>
      {m.error ? <div className="inline-error" style={{ marginTop: 12 }}>{m.error.message}</div> : null}
    </Modal>
  );
}
