import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { Plus, Siren, X } from 'lucide-react';
import { api, asItems, totalOf } from '../../api/client';
import { sourcePath } from '../../api/intake';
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
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { SPLIT_MIN_WIDTH, SplitView } from '../../components/SplitView';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { useElementWidth } from '../../lib/useElementWidth';
import { selectionColumn, useSelection } from '../../components/Bulk';
import { BulkIncidents } from './BulkIncidents';
import { IncidentPane } from './IncidentPane';
import { MaintenanceNotice } from '../../components/MaintenanceNotice';
import { IncidentTabs } from './IncidentTabs';
import { listSummary, overviewOf } from './listModel';
import { Button, Field, Input, Modal, PageHeader, Panel, SearchInput, Select, Stat, Term, Textarea, Toolbar } from '../../components/ui';
import { formatConfidence, formatDuration, formatNumber, humanize, isoToLocalInput, localInputToIso } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';
import { useUrlState } from '../../lib/urlState';
import { t, tc, tid, tn } from '../../i18n';
import { T } from '../../i18n/T';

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

const GUIDE = 'page-incidents';
/** Page width (px) from which the pane is always there (a placeholder with the list's figures while nothing is open). */
const PANE_ALWAYS_FROM = 2200;
/** `history.state` marker: the pane was opened by a push, so closing it can go Back. */
const PANE_STATE = 'incidentPane';
/** Master widths (px) from which the docked list shows its optional column groups. */
const DOCKED_MID = 1100;
const DOCKED_WIDE = 1450;
const DOCKED_FULL = 1800;

const STATUS_CHIPS = ['live', ...INCIDENT_STATUSES] as const;
const ACTIVE_HELP = t('Open, investigating and contained incidents: everything that is not yet resolved or closed.');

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
  const { user, can } = useAuth();
  const canWrite = can('incidents:write');
  const sel = useSelection();
  const navigate = useNavigate();
  const users = useAssignableUsers();
  const [creating, setCreating] = useState(false);
  const offset = Number(f.offset) || 0;
  // The page's own width (an element that is always rendered): docked from ~1500 px, the pane always there from 2200 px
  const pageRef = useRef<HTMLDivElement>(null);
  const pageWidth = useElementWidth(pageRef);
  const docked = pageWidth !== null && pageWidth >= SPLIT_MIN_WIDTH + 16;
  const permanent = docked && pageWidth >= PANE_ALWAYS_FROM;
  // the list itself (also always rendered, outside the query state): its width decides which columns fit
  const masterRef = useRef<HTMLDivElement>(null);
  const masterWidth = useElementWidth(masterRef) ?? 0;
  // `?open=<id>` is handled with the router's own API: opening from nothing pushes a history entry (Back closes
  // the pane), switching incidents replaces it
  const [sp, setSp] = useSearchParams();
  const location = useLocation();
  const wantedId = sp.get('open') ?? '';
  const openId = docked ? wantedId : '';
  const paneShown = !!openId || permanent;
  function setOpen(id: string) {
    const push = !!id && !wantedId;
    const keep = (location.state ?? {}) as Record<string, unknown>;
    setSp(
      (prev) => {
        const n = new URLSearchParams(prev);
        if (id) n.set('open', id);
        else n.delete('open');
        return n;
      },
      { replace: !push, state: id ? { ...keep, [PANE_STATE]: push ? true : keep[PANE_STATE] } : undefined },
    );
  }
  function closePane() {
    // pushed by the pane itself: Back removes it without leaving a dead entry; otherwise (reload, shared link) replace
    if ((location.state as Record<string, unknown> | null)?.[PANE_STATE] === true) void navigate(-1);
    else setOpen('');
  }
  // below the docking width there is no pane: a stale `?open=` goes to the incident's page
  useEffect(() => {
    if (pageWidth !== null && !docked && wantedId) void navigate(`/incidents/${encodeURIComponent(wantedId)}`, { replace: true });
  }, [pageWidth, docked, wantedId, navigate]);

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

  // the pane takes 40 % of the page: the list then shows only the columns that fit in what is left of it
  // width not measured yet: start from the narrow column set, never the widest (no one-frame flash of 14 columns)
  // The list is measured before the pane has taken its share (the pane mounts one commit later), so it first reads
  // as wide as the page: the pane's share (40 %, 520–960 px, as the kit's SplitView) is taken off at once.
  const paneShare = pageWidth === null ? 0 : Math.min(960, Math.max(520, pageWidth * 0.4)) + 16;
  const listWidth = paneShown && pageWidth !== null ? Math.min(masterWidth || Infinity, pageWidth - paneShare) : masterWidth;
  const fits = (min: number) => pageWidth !== null && (!paneShown || listWidth >= min);
  const openIncident = (i: IncidentListItem) => (docked ? setOpen(i.id) : navigate(`/incidents/${i.id}`));
  const all: (Column<IncidentListItem> | false)[] = [
    canWrite && selectionColumn({ rows: asItems(q.data), sel, id: (i) => i.id, label: (i) => t('Select {ref}', { ref: i.ref }), all: t('Select all incidents on this page') }),
    { id: 'ref', header: t('Ref'), width: 104, nowrap: true, sortKey: 'number', cell: (i) => <IncidentRef id={i.id} ref={i.ref} number={i.number} /> },
    { id: 'sev', header: t('Severity'), width: 104, sortKey: 'severity', cell: (i) => <SeverityBadge value={i.severity} /> },
    {
      id: 'title',
      header: t('Title'),
      sortKey: 'title',
      className: 'cell-grow',
      cell: (i) => (
        <div style={{ minWidth: 0 }}>
          <Link
            to={`/incidents/${i.id}`}
            className="truncate"
            title={i.title}
            style={{ color: 'var(--text)', fontWeight: 500 }}
            onClick={(e) => {
              // docked: a click opens the pane; a modified click still opens the page
              if (!docked || e.ctrlKey || e.metaKey || e.shiftKey) return;
              e.preventDefault();
              setOpen(i.id);
            }}
          >
            {i.title}
          </Link>
          {i.category ? <span className="faint small">{humanize(i.category)}</span> : null}
        </div>
      ),
    },
    { id: 'status', header: t('Status'), width: 120, sortKey: 'status', cell: (i) => <IncidentStatusBadge status={i.status} /> },
    fits(DOCKED_WIDE) && { id: 'system', header: t('System'), width: 140, hideBelow: 'xl', cell: (i) => <SystemLink id={i.system_id} name={i.system_name} /> },
    fits(DOCKED_MID) && {
      id: 'host',
      header: t('Host'),
      width: 180,
      hideBelow: 'sm',
      cell: (i) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          {i.os_family && i.agent_kind !== 'device' ? <OsBadge os={i.os_family} /> : null}
          {i.agent_id ? (
            <Link to={sourcePath(i.agent_id, i.agent_kind)} className="mono small truncate">
              {i.agent_name || i.host || i.agent_id.slice(0, 8)}
            </Link>
          ) : (
            <span className="mono small">{i.host || '—'}</span>
          )}
        </span>
      ),
    },
    fits(DOCKED_WIDE) && {
      id: 'conf',
      header: <Term help={t('How sure the detection logic is that this is a real threat (0–100%).')}>{t('Confidence')}</Term>,
      width: 96,
      align: 'right',
      sortKey: 'confidence',
      hideBelow: 'xl', cell: (i) => <span className="mono small">{formatConfidence(i.confidence)}</span>,
    },
    fits(DOCKED_WIDE) && { id: 'events', header: t('Events'), width: 70, align: 'right', sortKey: 'event_count', hideBelow: 'xl', cell: (i) => <span className="mono small">{formatNumber(i.event_count)}</span> },
    fits(DOCKED_MID) && { id: 'assignee', header: t('Assignee'), width: 120, hideBelow: 'lg', cell: (i) => (i.assignee_name ? <span className="small">{i.assignee_name}</span> : <span className="faint small">{t('unassigned')}</span>) },
    // only with lots of room (from 1920 / 2560 px)
    fits(DOCKED_FULL) && { id: 'source', header: t('Source'), width: 110, hideBelow: '2xl', cell: (i) => <span className="small">{humanize(i.source)}</span> },
    fits(DOCKED_FULL) && { id: 'first', header: t('First seen'), width: 104, nowrap: true, hideBelow: '2xl', cell: (i) => <Time value={i.first_event_at} /> },
    fits(DOCKED_FULL) && { id: 'dets', header: t('Detections'), width: 96, align: 'right', hideBelow: '3xl', cell: (i) => <span className="mono small">{formatNumber(i.detection_count)}</span> },
    fits(DOCKED_FULL) && { id: 'ai', header: 'AI', width: 104, hideBelow: '3xl', cell: (i) => <span className="small">{i.ai_status === 'none' ? <span className="faint">{t('not analysed')}</span> : tid(`ai_status.${i.ai_status}`, humanize(i.ai_status))}</span> },
    { id: 'last', header: t('Last event'), width: 104, nowrap: true, sortKey: 'last_event_at', cell: (i) => <Time value={i.last_event_at} /> },
  ];
  const columns = all.filter((c): c is Column<IncidentListItem> => c !== false);

  // with the pane open the arrow keys move between incidents: the table moves the focus, this follows it
  function followFocus(e: KeyboardEvent<HTMLDivElement>, rows: readonly IncidentListItem[]) {
    if (!docked || !openId || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
    const tr = (document.activeElement as HTMLElement | null)?.closest('tbody tr');
    if (!tr || !e.currentTarget.contains(tr)) return;
    const index = Array.from(tr.parentElement?.children ?? []).indexOf(tr);
    const row = rows[index];
    if (row && row.id !== openId) setOpen(row.id);
  }

  const selected = asItems(q.data).find((i) => i.id === openId);
  // the table marks the open row with a class only: say it to assistive technology too
  useEffect(() => {
    masterRef.current?.querySelectorAll('tbody tr').forEach((tr) => {
      if (tr.classList.contains('active')) tr.setAttribute('aria-current', 'true');
      else tr.removeAttribute('aria-current');
    });
  });
  const sort: SortState = { key: f.sort, dir: f.order === 'asc' ? 'asc' : 'desc' };

  return (
    <div className="stack" ref={pageRef}>
      <PageHeader
        title={t('Incidents')}
        subtitle={t('Correlated detections requiring attention')}
        icon={<Siren size={20} />}
        actions={
          <>
            <PageGuideTrigger id={GUIDE} />
            <Can perm="incidents:write">
              <Button variant="primary" icon={<Plus size={14} />} onClick={() => setCreating(true)}>
                {t('New incident')}
              </Button>
            </Can>
          </>
        }
      />

      <MaintenanceNotice />
      <IncidentTabs />

      {q.data ? <ListSummary rows={asItems(q.data)} total={totalOf(q.data)} live={f.status === 'live'} openNow={stats.data?.open_now} /> : null}

      <PageGuide
        id={GUIDE}
        title={t('How incidents work')}
        steps={[
          { title: tc('status', 'Open'), text: t('new: nobody has started on it.') },
          { title: t('Investigating'), text: t('someone is working on it.') },
          { title: t('Contained'), text: t('the threat is stopped, the clean-up is not finished.') },
          { title: t('Resolved, False positive, Closed'), text: t('finished; you can reopen it if it comes back.') },
        ]}
      >
        <p>
          {t('An incident is one problem for you to handle. Agents send what happens on a machine; rules (and the AI) mark the suspicious parts as detections; detections that belong together are grouped into one incident, so you read one story instead of hundreds of alerts.')}
        </p>
        <FlowDiagram
          label={t('How an incident is born')}
          layout="pipeline"
          nodes={[
            { id: 'ev', label: t('Events'), sublabel: t('what machines report') },
            { id: 'det', label: t('Detections'), sublabel: t('rules and AI mark the suspicious ones') },
            { id: 'inc', label: t('Incident'), sublabel: t('related detections, grouped') },
            { id: 'you', label: t('You decide'), sublabel: t('close it, or act on it') },
          ]}
        />
      </PageGuide>

      <IncidentKpis stats={stats.data} />

      <div className="chip-list" role="group" aria-label={t('Status filter')}>
        {STATUS_CHIPS.map((s) => (
          <button
            key={s}
            type="button"
            className="chip"
            aria-pressed={statuses.includes(s)}
            title={s === 'live' ? ACTIVE_HELP : undefined}
            onClick={() => toggleStatus(s)}
          >
            {s === 'live' ? tc('incidents', 'Active') : humanize(s)}
          </button>
        ))}
        {statuses.length === 0 ? <span className="muted small">{t('All statuses')}</span> : null}
      </div>

      <Toolbar>
        <SearchInput value={f.q} onChange={(v) => setF({ q: v, offset: '0' })} placeholder={t('Search title, host, rule…')} />
        <SeveritySelect value={f.severity_min} onChange={(v) => setF({ severity_min: v, offset: '0' })} />
        <Select
          aria-label={t('Assignee')}
          value={f.assignee}
          onChange={(e) => setF({ assignee: e.target.value, offset: '0' })}
          placeholder={t('Any assignee')}
          options={[
            { value: UNASSIGNED, label: t('Unassigned') },
            ...(user ? [{ value: user.id, label: t('Assigned to me') }] : []),
            ...users.filter((u) => u.id !== user?.id).map((u) => ({ value: u.id, label: u.display_name || u.username })),
          ]}
        />
        <MoreFilters activeCount={hiddenFilterCount} onClear={() => setF({ system: '', agent: '', category: '', from: '', to: '', offset: '0' })}>
          <SystemSelect value={f.system} onChange={(v) => setF({ system: v, agent: '', offset: '0' })} />
          <AgentSelect value={f.agent} systemId={f.system || undefined} onChange={(v) => setF({ agent: v, offset: '0' })} />
          <Input
            aria-label={t('Category')}
            list={categoryListId}
            placeholder={t('Category')}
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
            {t('From')}
            <Input type="datetime-local" aria-label={t('From')} value={isoToLocalInput(f.from)} onChange={(e) => setF({ from: localInputToIso(e.target.value) ?? '', offset: '0' })} style={{ width: 190 }} />
          </label>
          <label className="row small muted" style={{ gap: 4 }}>
            {t('To')}
            <Input type="datetime-local" aria-label={t('To')} value={isoToLocalInput(f.to)} onChange={(e) => setF({ to: localInputToIso(e.target.value) ?? '', offset: '0' })} style={{ width: 190 }} />
          </label>
        </MoreFilters>
      </Toolbar>

      <SplitView
        open={!!openId}
        onClose={closePane}
        keepPaneFrom={PANE_ALWAYS_FROM}
        placeholder={<ListOverviewPane rows={asItems(q.data)} total={q.data ? totalOf(q.data) : 0} />}
        minWidth={SPLIT_MIN_WIDTH}
        title={selected ? `${selected.ref} ${selected.title}` : t('Incident')}
        detail={openId ? <IncidentPane id={openId} key={openId} /> : null}
      >
      <div ref={masterRef} className="inc-list-cap" onKeyDown={(e) => { if (e.key === 'Escape' && openId) { e.stopPropagation(); closePane(); } else followFocus(e, asItems(q.data)); }}>
      <Panel flush title={q.data ? tn(totalOf(q.data), '{n} incident', '{n} incidents') : t('Incidents')}>
        <QueryState query={q} skeletonRows={10}>
          {(d) => (
            <>
              {canWrite ? <BulkIncidents rows={asItems(d)} sel={sel} users={users} /> : null}
              <DataTable
                columns={columns}
                rows={asItems(d)}
                rowKey={(i) => i.id}
                onRowClick={openIncident}
                activeKey={openId || null}
                sort={sort}
                onSortChange={(s) => setF({ sort: s.key, order: s.dir, offset: '0' })}
                rowClassName={(i) => `sev-stripe-${normalizeSeverity(i.severity)}`}
                empty={
                  filtered ? (
                    <div className="stack-sm" style={{ alignItems: 'center' }}>
                      <span>{t('No incidents match these filters.')}</span>
                      <Button size="sm" icon={<X size={13} aria-hidden />} onClick={clearAll}>
                        {t('Clear filters')}
                      </Button>
                    </div>
                  ) : (
                    t('No incidents match these filters.')
                  )
                }
                caption={t('Incidents')}
              />
              <Pager total={totalOf(d)} limit={LIMIT} offset={offset} onOffset={(o) => setF({ offset: String(o) })} />
            </>
          )}
        </QueryState>
      </Panel>
      </div>
      </SplitView>

      {creating ? <CreateIncidentModal onClose={() => setCreating(false)} onCreated={(id) => navigate(`/incidents/${id}`)} /> : null}
    </div>
  );
}

/** The pane while nothing is open on a very wide page: what to do, and the list's own figures. */
function ListOverviewPane({ rows, total }: { rows: IncidentListItem[]; total: number }) {
  const o = overviewOf(rows);
  return (
    <div className="stack inc-overview">
      <p style={{ margin: 0 }}>{t('Select an incident to see it here.')}</p>
      <p className="muted small" style={{ margin: 0 }}>
        {total > rows.length
          ? tn(rows.length, 'The list shows {n} incident of {total}. Click one, or move through them with the arrow keys.', 'The list shows {n} incidents of {total}. Click one, or move through them with the arrow keys.', { total: formatNumber(total) })
          : tn(rows.length, 'The list shows {n} incident. Click one, or move through them with the arrow keys.', 'The list shows {n} incidents. Click one, or move through them with the arrow keys.')}
      </p>
      {rows.length === 0 ? null : (
        <dl className="kv kv-cols-1">
          <div className="kv-row">
            <dt>{t('Open, by severity')}</dt>
            <dd>{o.bySeverity.length ? o.bySeverity.map((x) => t('{n} {severity}', { n: x.count, severity: x.label.toLowerCase() })).join(', ') : t('none')}</dd>
          </div>
          <div className="kv-row">
            <dt>{t('Without an owner')}</dt>
            <dd>{o.unowned}</dd>
          </div>
          <div className="kv-row">
            <dt>{t('Oldest waiting')}</dt>
            <dd>{o.oldest ?? '—'}</dd>
          </div>
        </dl>
      )}
    </div>
  );
}

function ListSummary({ rows, total, live, openNow }: { rows: IncidentListItem[]; total: number; live: boolean; openNow?: number | null }) {
  const s = listSummary({ rows, total, live, openNow });
  return (
    <Summary tone={s.tone === 'neutral' ? 'neutral' : s.tone}>{s.text}</Summary>
  );
}

/** Real figures from `GET /incidents/stats?range=30d` (MTTA/MTTR over incidents created in the window). */
function IncidentKpis({ stats }: { stats: IncidentStats | undefined }) {
  if (!stats) return null;
  return (
    <div className="grid-stats">
      <Stat label={t('Active now')} tone={stats.open_now > 0 ? 'warn' : 'good'} value={formatNumber(stats.open_now)} hint={t('open, investigating or contained')} />
      <Stat label={t('New (30 days)')} value={formatNumber(stats.total)} hint={t('{count} resolved or closed', { count: formatNumber(stats.by_status.resolved + stats.by_status.closed + stats.by_status.false_positive) })} />
      <Stat
        label={
          <T
            text="Time to acknowledge (<term>MTTA</term>, median, 30 days)"
            tags={{ term: (c) => <Term help={t('Time to acknowledge: how long an incident waits before someone picks it up. The tile shows the median (the typical incident); the average is in the line below.')}>{c}</Term> }}
          />
        }
        value={formatDuration(stats.mtta_secs.median)}
        hint={stats.mtta_secs.samples ? t('{count} acknowledged · avg {average}', { count: formatNumber(stats.mtta_secs.samples), average: formatDuration(stats.mtta_secs.avg) }) : t('no incident acknowledged yet')}
      />
      <Stat
        label={
          <T
            text="Time to resolve (<term>MTTR</term>, median, 30 days)"
            tags={{ term: (c) => <Term help={t('Time to resolve: how long it takes from creation until an incident is resolved. The tile shows the median (the typical incident); the average is in the line below.')}>{c}</Term> }}
          />
        }
        value={formatDuration(stats.mttr_secs.median)}
        hint={stats.mttr_secs.samples ? t('{count} resolved · avg {average}', { count: formatNumber(stats.mttr_secs.samples), average: formatDuration(stats.mttr_secs.avg) }) : t('no incident resolved yet')}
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
        toast.success(t('Incident created'), inc?.title);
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
      title={t('Create manual incident')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!form.title.trim() || !form.system_id} onClick={() => m.mutate()}>
            {t('Create')}
          </Button>
        </>
      }
    >
      <div className="form-grid">
        <Field label={t('Title')} htmlFor="ni-title" required className="full" error={fieldErrors.title}>
          <Input id="ni-title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} autoFocus />
        </Field>
        <Field label={t('Severity')} htmlFor="ni-sev" required error={fieldErrors.severity}>
          <Select id="ni-sev" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} options={SEVERITIES.map((s) => ({ value: s, label: SEVERITY_LABEL[s] }))} />
        </Field>
        <Field label={t('Category')} htmlFor="ni-cat" hint={t('e.g. credential_access')} error={fieldErrors.category}>
          <Input id="ni-cat" mono value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} />
        </Field>
        <Field label={t('System')} htmlFor="ni-sys" required error={fieldErrors.system_id}>
          <SystemSelect id="ni-sys" required value={form.system_id} onChange={(v) => setForm({ ...form, system_id: v, agent_id: '' })} />
        </Field>
        <Field label={t('Agent')} htmlFor="ni-agent" error={fieldErrors.agent_id}>
          <AgentSelect id="ni-agent" allLabel={t('(none)')} systemId={form.system_id || undefined} value={form.agent_id} onChange={(v) => setForm({ ...form, agent_id: v })} />
        </Field>
        <Field label={t('Description')} htmlFor="ni-desc" className="full" error={fieldErrors.description}>
          <Textarea id="ni-desc" rows={4} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
      </div>
      {m.error ? <div className="inline-error" style={{ marginTop: 12 }}>{m.error.message}</div> : null}
    </Modal>
  );
}
