// Event explorer: one page with six views (Logs / Processes / Network / Files / Databases / Applications), each a
// filtered view over GET /events, /events/histogram and /events/top. The view tabs carry the shared filters.
//
// Reading order: one sentence saying what is in front of you (and what the filters mean), the "what happened"
// strip (activity over time + top values that filter the table), then the table. The open event is in the URL
// (`event=`): beside the list from the docking width of SplitView, in the stage 1 drawer below it.

import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { useInfiniteQuery, useQueries, useQuery } from '@tanstack/react-query';
import { useLocation } from 'react-router';
import { Activity, Pause, Play, RefreshCw, X } from 'lucide-react';
import { api, ApiError, asItems, totalOf, type QueryParams } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import { useAuth } from '../../auth/AuthContext';
import type { CursorPage, Detection, EventRow, ListResponse, TimeSeries, TopValue, WsFrame } from '../../api/types';
import { DataTable } from '../../components/DataTable';
import { AgentSelect, BUCKET_FOR_RANGE, MoreFilters, OsSelect, SeveritySelect, SystemSelect, TimeRangeSelect } from '../../components/filters';
import { PageGuideTrigger } from '../../components/PageGuide';
import { ErrorPanel } from '../../components/QueryState';
import { SplitView, useSplitDocked } from '../../components/SplitView';
import { Summary } from '../../components/Summary';
import { Button, Input, LinkTabs, Panel, PageHeader, SearchInput, Skeleton, Switch, Toolbar } from '../../components/ui';
import { formatNumber, humanize, isoToLocalInput, localInputToIso } from '../../lib/format';
import { useElementWidth } from '../../lib/useElementWidth';
import { useIsWide } from '../../lib/useMediaQuery';
import { useUrlState } from '../../lib/urlState';
import '../../styles/events.css';
import { useRealtimeFrames } from '../../realtime/RealtimeProvider';
import { ActionFilterInput } from './ActionFilterInput';
import { EventDetailBody } from './EventDetailBody';
import { EventDrawer } from './EventDrawer';
import { EventOverview, EventsGuide, ProcessTreeView, QuickQuestions, type FacetCard } from './EventBlocks';
import { columnBudget, displayColumns, DOCK_KEY_MIN, DOCK_MIN_WIDTH, KEY_MIN, tierForWidth, viewColumns, viewportTier, type ColumnBudget } from './eventColumns';
import { ExplorerEmpty } from './ExplorerEmpty';
import { useOpenEvent } from './useOpenEvent';
import {
  carryCommonFilters,
  filterChipText,
  mergeNewRows,
  newestTs,
  rangeMs,
  TOP_FIELD_FILTER,
  VIEW_CATEGORIES,
  VIEW_LABEL,
  VIEW_ORDER,
  VIEW_PATH,
  VIEW_TOP_FIELDS,
  type ExplorerView,
} from './eventFields';
import { actionLabel, eventText, moduleLabel } from './eventReadable';
import { detectionCounts, detectionsByEvent } from './eventRelated';
import { buildHeadline, histogramTotal } from './eventSummary';
import { flattenGroups, groupRepeats, plainRows, type DisplayRow } from './groupRepeats';
import { t } from '../../i18n';

const VIEW_SUBTITLE: Record<ExplorerView, string> = {
  logs: t('Authentication, accounts, services, scheduled tasks, registry, kernel, configuration, malware and agent events'),
  processes: t('Process starts and stops, privilege changes, script and shell execution'),
  network: t('Connections, listeners, DNS and firewall decisions'),
  files: t('File changes, permission changes and integrity violations'),
  databases: t('Database audit events: queries, permission and schema changes, admin operations'),
  applications: t('Availability, health checks, restarts and application errors'),
};

const FILTER_DEFAULTS = {
  system: '',
  agent: '',
  os: '',
  action: '',
  severity_min: '',
  user: '',
  host: '',
  process: '',
  ip: '',
  path: '',
  module: '',
  q: '',
  range: '24h',
  from: '',
  to: '',
  // view state, remembered in the URL like the filters (`event` is handled by useOpenEvent: it takes part in history)
  repeats: '1',
  layout: 'table',
};
type Filters = typeof FILTER_DEFAULTS;

/** The width budget of the table as custom properties (see events.css). */
function budgetStyle(b: ColumnBudget, keyMin: number): CSSProperties {
  return {
    '--ev-base': `${b.base}px`,
    '--ev-lg': `${b.lg}px`,
    '--ev-xl': `${b.xl}px`,
    '--ev-2xl': `${b.xxl}px`,
    '--ev-3xl': `${b.xxxl}px`,
    '--ev-key': `${keyMin}px`,
  } as CSSProperties;
}

const PAGE_SIZE = 100;
const LIVE_CAP = 2000;
const DETECTIONS_LIMIT = 200;
/** Page width (px) from which the detail pane is always present. */
const PERMANENT_PANE_WIDTH = 2200;

const TOP_LABEL: Record<string, string> = {
  process_name: t('Top processes'),
  dst_ip: t('Top destinations'),
  src_ip: t('Top sources'),
  file_path: t('Top paths'),
  actor_user: t('Top users'),
  action: t('Top actions'),
  module: t('Top modules'),
  host: t('Top hosts'),
};

function bucketForSpan(ms: number): string {
  if (ms <= 3_600_000) return '1m';
  if (ms <= 6 * 3_600_000) return '5m';
  if (ms <= 2 * 86_400_000) return '1h';
  if (ms <= 10 * 86_400_000) return '6h';
  return '1d';
}

type TopResponse = TopValue[] | { items: TopValue[] };

function topValueList(d: TopResponse | undefined): TopValue[] {
  const list = Array.isArray(d) ? d : Array.isArray(d?.items) ? d.items : [];
  return list.filter((x) => x.value !== null && x.value !== '');
}

function useTopValues(field: string, params: QueryParams, anchor: number, live: boolean) {
  return useQuery<TopResponse, ApiError>({
    queryKey: ['explorer', '/events/top', field, params, anchor],
    // No abort signal and a staleTime equal to the live refresh: a facet is requested once (an abort makes
    // React Query cancel and re-send the request whenever the last observer unmounts, e.g. StrictMode's double mount).
    queryFn: () => api.get('/events/top', { ...params, field, limit: 10 }),
    staleTime: 30_000,
    refetchInterval: live ? 30_000 : false,
  });
}

export default function EventExplorerPage({ view }: { view: string }) {
  const v: ExplorerView = (view in VIEW_CATEGORIES ? view : 'logs') as ExplorerView;
  const viewLabel = VIEW_LABEL[v];
  const location = useLocation();
  const { can } = useAuth();
  const category = VIEW_CATEGORIES[v];
  const [f, setF] = useUrlState<keyof Filters>(FILTER_DEFAULTS);
  const groupOn = f.repeats !== '0';
  const treeOn = v === 'processes' && f.layout === 'tree';

  // anchor "now" for relative ranges; refreshed explicitly, so query keys are stable
  const [anchor, setAnchor] = useState(() => Date.now());
  const refresh = useCallback(() => setAnchor(Date.now()), []);

  const fromIso = useMemo(() => {
    if (f.from) return f.from;
    const ms = rangeMs(f.range);
    return ms ? new Date(anchor - ms).toISOString() : undefined;
  }, [f.from, f.range, anchor]);
  const toIso = f.to || undefined;

  const listParams: QueryParams = useMemo(
    () => ({
      category,
      system_id: f.system,
      agent_id: f.agent,
      action: f.action,
      module: f.module,
      severity_min: f.severity_min,
      host: f.host,
      user: f.user,
      process: f.process,
      ip: f.ip,
      path: f.path,
      q: f.q,
      from: fromIso,
      to: toIso,
    }),
    [category, f.system, f.agent, f.action, f.module, f.severity_min, f.host, f.user, f.process, f.ip, f.path, f.q, fromIso, toIso],
  );

  const events = useInfiniteQuery<CursorPage<EventRow>, ApiError>({
    queryKey: ['explorer', '/events', listParams],
    queryFn: ({ pageParam, signal }) =>
      api.get<CursorPage<EventRow>>('/events', { ...listParams, limit: PAGE_SIZE, cursor: (pageParam as string | null) ?? undefined }, { signal }),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last?.next_cursor ?? undefined,
  });

  const [live, setLive] = useState(false);
  const [liveRows, setLiveRows] = useState<EventRow[]>([]);
  const [newIds, setNewIds] = useState<Set<string>>(new Set());
  const [liveError, setLiveError] = useState<string | null>(null);

  // reset the live buffer whenever the filter set changes
  const paramsKey = JSON.stringify(listParams);
  useEffect(() => {
    setLiveRows([]);
    setNewIds(new Set());
  }, [paramsKey]);

  const pageRows = useMemo(() => (events.data?.pages ?? []).flatMap((p) => (Array.isArray(p?.items) ? p.items : [])), [events.data]);
  const allRows = useMemo(() => {
    const merged = liveRows.length ? mergeNewRows(liveRows, pageRows, Number.MAX_SAFE_INTEGER).rows : pageRows;
    // the API has no `os` parameter: OS is filtered client-side
    return f.os ? merged.filter((r) => r.os === f.os) : merged;
  }, [liveRows, pageRows, f.os]);

  // live tail
  const inflight = useRef(false);
  const pending = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const rowsRef = useRef<EventRow[]>([]);
  rowsRef.current = liveRows.length ? mergeNewRows(liveRows, pageRows, Number.MAX_SAFE_INTEGER).rows : pageRows;
  const paramsRef = useRef(listParams);
  paramsRef.current = listParams;

  const pullNew = useCallback(async () => {
    if (inflight.current) {
      pending.current = true;
      return;
    }
    inflight.current = true;
    try {
      const since = newestTs(rowsRef.current) ?? paramsRef.current.from;
      const page = await api.get<CursorPage<EventRow>>('/events', { ...paramsRef.current, from: since as string | undefined, to: undefined, limit: 200 });
      const items = Array.isArray(page?.items) ? page.items : [];
      if (items.length) {
        const { added } = mergeNewRows(items, rowsRef.current, LIVE_CAP);
        if (added.length) {
          const addedSet = new Set(added);
          const fresh = mergeNewRows(items.filter((r) => addedSet.has(r.id)), [], LIVE_CAP).rows;
          setNewIds(addedSet);
          setLiveRows((cur) => [...fresh, ...cur.filter((r) => !addedSet.has(r.id))].slice(0, LIVE_CAP));
        }
      }
      setLiveError(null);
    } catch (e) {
      setLiveError(e instanceof Error ? e.message : String(e));
    } finally {
      inflight.current = false;
      if (pending.current) {
        pending.current = false;
        void pullNew();
      }
    }
  }, []);
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );

  useRealtimeFrames(
    (frame: WsFrame) => {
      if (frame.type !== 'events_ingested') return;
      const d = frame.data ?? {};
      if (f.system && d.system_id && d.system_id !== f.system) return;
      if (f.agent && d.agent_id && d.agent_id !== f.agent) return;
      if (timer.current) return;
      timer.current = setTimeout(() => {
        timer.current = null;
        void pullNew();
      }, 800);
    },
    live && !f.to,
  );

  // without the live tail the list never changes by itself: it only says that there is something newer
  const [newer, setNewer] = useState(false);
  useEffect(() => setNewer(false), [paramsKey, live]);
  useRealtimeFrames(
    (frame: WsFrame) => {
      if (frame.type !== 'events_ingested') return;
      const d = frame.data ?? {};
      if (f.system && d.system_id && d.system_id !== f.system) return;
      if (f.agent && d.agent_id && d.agent_id !== f.agent) return;
      setNewer(true);
    },
    !live && !f.to && !events.isPending,
  );
  const refreshAll = () => {
    setLiveRows([]);
    setNewIds(new Set());
    setNewer(false);
    if (f.from) void events.refetch();
    refresh();
  };

  // histogram & top-N: own query keys (not under '/events'), refreshed every 30 s while live
  const histRange = f.from ? undefined : f.range;
  const bucket = f.from ? bucketForSpan((toIso ? Date.parse(toIso) : anchor) - Date.parse(f.from)) : BUCKET_FOR_RANGE[f.range] ?? '1h';
  // /events/top and /events/histogram accept the same filters as /events (docs/api/REST.md), so the
  // strip and the histogram describe exactly the rows of the table.
  const filterParams: QueryParams = {
    category,
    system_id: f.system || undefined,
    agent_id: f.agent || undefined,
    os: f.os || undefined,
    action: f.action || undefined,
    module: f.module || undefined,
    severity_min: f.severity_min || undefined,
    host: f.host || undefined,
    user: f.user || undefined,
    process: f.process || undefined,
    ip: f.ip || undefined,
    path: f.path || undefined,
    q: f.q || undefined,
  };
  const aggParams: QueryParams = { ...filterParams, range: histRange, from: f.from || undefined, to: toIso };
  const histogram = useQuery<TimeSeries, ApiError>({
    queryKey: ['explorer', '/events/histogram', aggParams, bucket, anchor],
    queryFn: ({ signal }) => api.get<TimeSeries>('/events/histogram', { ...aggParams, bucket }, { signal }),
    refetchInterval: live ? 30_000 : false,
  });

  const topParams: QueryParams = { ...filterParams, range: f.from ? undefined : f.range, from: f.from || undefined, to: toIso };
  // suggestions for the action filter ignore the action filter itself (without one this is the "Top actions" cache entry)
  const topActions = useTopValues('action', { ...topParams, action: undefined }, anchor, live);
  const actionSuggestions = useMemo(() => topValueList(topActions.data).map((x) => String(x.value)), [topActions.data]);

  // chips for filters that are not editable in the primary row (facet picks and the hidden text filters)
  const activeChips = (['action', 'user', 'host', 'process', 'ip', 'path', 'module'] as const).filter((k) => f[k]);
  // filters that live in the "More filters" row
  const hiddenActive = [f.agent, f.os, f.action, f.user, f.host, f.from, f.to].filter(Boolean).length;
  // anything besides the time range that narrows the result
  const narrowing = [f.q, f.system, f.agent, f.os, f.severity_min, f.action, f.user, f.host, f.process, f.ip, f.path, f.module].some(Boolean);
  const clearFilters = useCallback(
    () =>
      setF({ q: '', system: '', agent: '', os: '', severity_min: '', action: '', user: '', host: '', process: '', ip: '', path: '', module: '', from: '', to: '' }),
    [setF],
  );
  // nothing stored for this view and nothing narrowing it: the strip would be empty
  const noEventsAtAll = !events.isPending && !events.isError && pageRows.length === 0 && liveRows.length === 0 && !narrowing;
  const viewTabs = VIEW_ORDER.map((k) => ({ to: `${VIEW_PATH[k]}${carryCommonFilters(location.search)}`, label: VIEW_LABEL[k] }));

  // the top-value cards of the strip: one request per field, each field once
  const facetFields = VIEW_TOP_FIELDS[v];
  const facetResults = useQueries({
    queries: facetFields.map((field) => ({
      queryKey: ['explorer', '/events/top', field, topParams, anchor],
      queryFn: () => api.get<TopResponse>('/events/top', { ...topParams, field, limit: 10 }),
      staleTime: 30_000,
      refetchInterval: live ? 30_000 : false,
      enabled: !noEventsAtAll,
    })),
  });
  const wideCards = useIsWide(2560);
  const cards: FacetCard[] = facetFields.map((field, i) => ({
    field,
    title: TOP_LABEL[field] ?? humanize(field),
    label: field === 'action' ? actionLabel : field === 'module' ? moduleLabel : undefined,
    query: facetResults[i] as unknown as FacetCard['query'],
    onPick: (value) => {
      const key = TOP_FIELD_FILTER[field] as keyof Filters | undefined;
      if (key) setF({ [key]: value });
    },
  }));

  // detections of the period: their event ids tell which rows a rule matched
  const detQuery = useApiQuery<ListResponse<Detection>>(
    can('incidents:read') ? '/detections' : null,
    { range: f.from ? undefined : f.range, from: f.from || undefined, to: toIso, system_id: f.system || undefined, agent_id: f.agent || undefined, suppressed: 'false', limit: DETECTIONS_LIMIT },
    { retry: false },
  );
  const detItems = detQuery.data ? asItems(detQuery.data) : undefined;
  const detTotal = detQuery.data ? totalOf(detQuery.data) : undefined;
  const byEvent = useMemo(() => (detItems ? detectionsByEvent(detItems) : undefined), [detItems]);
  const counts = useMemo(() => (byEvent ? detectionCounts(byEvent) : new Map<string, number>()), [byEvent]);
  const detNote = detItems && detTotal !== undefined && detTotal > detItems.length ? t('Only the newest {shown} of {total} detections of this period were checked.', { shown: detItems.length, total: formatNumber(detTotal) }) : null;

  // the sentence above the table
  const hostsList = facetFields.includes('host') ? topValueList(facetResults[facetFields.indexOf('host')]?.data as TopResponse | undefined) : [];
  const hostsKnown = facetFields.includes('host') && facetResults[facetFields.indexOf('host')]?.isSuccess === true;
  const actionCard = facetFields.indexOf('action');
  const topActionList = topValueList((f.action ? (actionCard >= 0 ? facetResults[actionCard]?.data : undefined) : topActions.data) as TopResponse | undefined);
  const total = histogramTotal(histogram.data);
  const headline = noEventsAtAll
    ? null
    : buildHeadline({
        view: v,
        filters: f,
        total,
        hostCount: hostsKnown ? hostsList.length : null,
        hostsCapped: hostsList.length >= 10,
        topAction: topActionList[0] ? { value: String(topActionList[0].value), count: topActionList[0].count } : null,
        detections: detTotal !== undefined ? { count: detTotal } : null,
      });

  // table rows: repeats folded (or not), the open groups unfolded
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const toggleGroup = useCallback(
    (id: string) =>
      setExpanded((cur) => {
        const next = new Set(cur);
        if (next.has(id)) next.delete(id);
        else next.add(id);
        return next;
      }),
    [],
  );
  const display: DisplayRow[] = useMemo(() => (groupOn ? flattenGroups(groupRepeats(allRows), expanded) : plainRows(allRows)), [groupOn, allRows, expanded]);
  const baseColumns = useMemo(() => viewColumns(v), [v]);
  const columns = useMemo(() => displayColumns(baseColumns, toggleGroup), [baseColumns, toggleGroup]);
  const budget = useMemo(() => columnBudget(baseColumns), [baseColumns]);

  // the open event: in the URL; beside the list when the page is wide enough, in the drawer otherwise
  const { id: selectedId, open: openEvent, close: closeDetail } = useOpenEvent();
  const selectedRow = useMemo(() => allRows.find((r) => r.id === selectedId) ?? null, [allRows, selectedId]);
  const splitRef = useRef<HTMLDivElement>(null);
  const open = selectedId !== '';
  const measured = useSplitDocked(splitRef, DOCK_MIN_WIDTH);
  // beside the list only from a 1920px viewport (below it the stage 1 drawer, exactly as before)
  const wideViewport = useIsWide(1920);
  const docked = measured === null ? null : measured && wideViewport;
  // from about 2200px of page width the pane is always there (a mail-client layout), empty until an event is picked
  const splitWidth = useElementWidth(splitRef);
  const permanent = docked === true && (splitWidth ?? 0) >= PERMANENT_PANE_WIDTH;
  const paneShown = docked === true && (open || permanent);
  const selectRow = useCallback((r: EventRow) => openEvent(r.id), [openEvent]);

  // beside the list the table is narrower than the viewport: show only the column tiers that still fit
  const tblRef = useRef<HTMLDivElement>(null);
  const tblWidth = useElementWidth(tblRef);
  const tier = paneShown && tblWidth ? tierForWidth(budget, tblWidth, viewportTier(typeof window === 'undefined' ? 0 : window.innerWidth), DOCK_KEY_MIN) : undefined;

  // arrow keys move the focus between rows (DataTable); beside the list the open event follows the focused row
  function onTableKeyDown(e: React.KeyboardEvent) {
    if (!paneShown || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
    queueMicrotask(() => {
      const tr = document.activeElement;
      if (!(tr instanceof HTMLElement) || tr.tagName !== 'TR') return;
      const id = Array.from(tr.classList).find((c) => c.startsWith('ev-row-'))?.slice(7);
      if (id && id !== selectedId) openEvent(id);
    });
  }

  const shownCount = display.length;
  const tableBody = events.isPending ? (
    <div style={{ padding: 12 }}>
      <Skeleton rows={10} />
    </div>
  ) : events.isError && pageRows.length === 0 ? (
    <ErrorPanel error={events.error} onRetry={() => void events.refetch()} />
  ) : treeOn ? (
    <ProcessTreeView rows={allRows} detections={counts} loading={false} />
  ) : (
    <DataTable
      columns={columns}
      rows={display}
      rowKey={(d) => d.row.id}
      onRowClick={(d) => selectRow(d.row)}
      activeKey={selectedId || null}
      rowClassName={(d) => [`ev-row-${d.row.id}`, newIds.has(d.row.id) ? 'row-new' : '', d.child ? 'ev-child' : ''].filter(Boolean).join(' ')}
      empty={
        <ExplorerEmpty
          view={v}
          range={f.range}
          customFrom={f.from}
          filtersActive={narrowing}
          osOnly={!!f.os && pageRows.length > 0}
          onClear={clearFilters}
        />
      }
      caption={t('{view} events', { view: viewLabel })}
      maxHeight="64vh"
    />
  );

  return (
    <div className="stack">
      <PageHeader
        title={t('Events')}
        subtitle={VIEW_SUBTITLE[v]}
        icon={<Activity size={20} />}
        actions={
          <>
            <PageGuideTrigger id="page-events" />
            {live ? <span className="live-pill">{t('Live')}</span> : null}
            <Button
              icon={live ? <Pause size={14} /> : <Play size={14} />}
              variant={live ? 'primary' : 'secondary'}
              onClick={() => setLive((l) => !l)}
              disabled={!!f.to}
              title={f.to ? t('Live tail is not available with a fixed end time') : t('Prepend new events as they arrive')}
            >
              {live ? t('Stop live tail') : t('Live tail')}
            </Button>
            <Button
              icon={<RefreshCw size={14} />}
              onClick={refreshAll}
            >
              {t('Refresh')}
            </Button>
          </>
        }
      />

      <LinkTabs tabs={viewTabs} ariaLabel={t('Event views')} />

      {headline ? (
        <Summary tone="neutral">
          <strong>{headline.lead}</strong>
          {headline.rest}
        </Summary>
      ) : null}

      <EventsGuide id="page-events" />

      <div className="events-controls">
      <QuickQuestions view={v} filters={f} />

      <Toolbar>
        <SearchInput
          value={f.q}
          onChange={(q) => setF({ q })}
          placeholder={v === 'processes' ? t('Search message, process name or command line…') : t('Search message, process name, command line, path…')}
        />
        <TimeRangeSelect value={f.from ? '' : f.range} onChange={(range) => setF({ range: range || '24h', from: '', to: '' })} />
        <SystemSelect value={f.system} onChange={(system) => setF({ system, agent: '' })} />
        <SeveritySelect value={f.severity_min} onChange={(severity_min) => setF({ severity_min })} />
        <MoreFilters activeCount={hiddenActive} onClear={clearFilters}>
          <AgentSelect value={f.agent} onChange={(agent) => setF({ agent })} systemId={f.system || undefined} />
          <OsSelect value={f.os} onChange={(os) => setF({ os })} />
          <ActionFilterInput value={f.action} onChange={(action) => setF({ action })} suggestions={actionSuggestions} />
          <SearchInput value={f.user} onChange={(user) => setF({ user })} placeholder={t('User')} ariaLabel={t('User')} />
          <SearchInput value={f.host} onChange={(host) => setF({ host })} placeholder={t('Host')} ariaLabel={t('Host')} />
          <label className="row small muted" style={{ gap: 4 }}>
            {t('From')}
            <Input
              type="datetime-local"
              aria-label={t('From')}
              value={isoToLocalInput(f.from)}
              onChange={(e) => setF({ from: localInputToIso(e.target.value) ?? '' })}
              style={{ width: 190 }}
            />
          </label>
          <label className="row small muted" style={{ gap: 4 }}>
            {t('To')}
            <Input
              type="datetime-local"
              aria-label={t('To')}
              value={isoToLocalInput(f.to)}
              onChange={(e) => {
                const to = localInputToIso(e.target.value) ?? '';
                setF({ to });
                if (to) setLive(false);
              }}
              style={{ width: 190 }}
            />
          </label>
        </MoreFilters>
        {f.from ? (
          <button type="button" className="chip" aria-pressed="true" onClick={() => setF({ from: '', to: '' })} title={t('Back to a relative time range')}>
            <span>{t('Custom time range')}</span>
            <X size={12} aria-hidden />
          </button>
        ) : null}
        {activeChips.map((k) => (
          <button key={k} type="button" className="chip" aria-pressed="true" onClick={() => setF({ [k]: '' })} title={t('Remove filter')}>
            <span>{filterChipText(k, f[k])}</span>
            <X size={12} aria-hidden />
          </button>
        ))}
      </Toolbar>
      </div>

      {noEventsAtAll ? null : (
        <EventOverview histogram={histogram} bucket={bucket} groupBy={v === 'logs' ? 'category' : 'severity'} label={t('{view} event volume', { view: viewLabel })} cards={cards} limit={wideCards ? 5 : 3} />
      )}

      <div ref={splitRef}>
        <SplitView
          open={open && docked === true}
          keepPaneFrom={PERMANENT_PANE_WIDTH}
          placeholder={
            <div className="events-pane-empty">
              <p className="events-empty-title">{t('Select an event to see it here.')}</p>
              <p className="events-empty-text">{t('Click a row, or use the arrow keys on a focused row. You get the sentence, the facts that matter, where a process came from and any detection that matched, with the raw fields underneath.')}</p>
            </div>
          }
          onClose={closeDetail}
          minWidth={DOCK_MIN_WIDTH}
          title={selectedRow ? eventText(selectedRow) : t('Event')}
          detail={
            open ? (
              <EventDetailBody eventId={selectedId} ts={selectedRow?.ts} row={selectedRow} rows={allRows} detections={byEvent ?? (detQuery.isError || !can('incidents:read') ? undefined : new Map())} detectionsNote={detNote} />
            ) : null
          }
        >
          <Panel
            title={shownCount ? t('Events · {count} shown', { count: formatNumber(allRows.length) }) : t('Events')}
            flush
            actions={
              <>
                {liveError ? <span className="small" style={{ color: 'var(--bad)' }}>{t('Live update failed: {reason}', { reason: liveError })}</span> : null}
                {v === 'processes' ? (
                  <div className="events-seg" role="group" aria-label={t('Show processes as')}>
                    <button type="button" aria-pressed={!treeOn} onClick={() => setF({ layout: 'table' })}>
                      {t('Table')}
                    </button>
                    <button type="button" aria-pressed={treeOn} onClick={() => setF({ layout: 'tree' })}>
                      {t('Tree')}
                    </button>
                  </div>
                ) : null}
                {treeOn ? null : (
                  <Switch checked={groupOn} onChange={(on) => setF({ repeats: on ? '1' : '0' })} label={t('Group repeats')} />
                )}
              </>
            }
          >
            {newer ? (
              <div className="events-newer" role="status">
                <span>{t('New events have arrived since this list was loaded. They may not all match this view.')}</span>
                <Button size="sm" icon={<RefreshCw size={13} />} onClick={refreshAll}>
                  {t('Show new events')}
                </Button>
              </div>
            ) : null}
            <div className="events-tbl" ref={tblRef} style={budgetStyle(budget, tier ? DOCK_KEY_MIN : KEY_MIN)} data-tier={tier} onKeyDown={onTableKeyDown}>
              {tableBody}
            </div>
            {events.isPending || (events.isError && pageRows.length === 0) ? null : (
              <div className="load-more">
                {events.hasNextPage ? (
                  <Button size="sm" loading={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()}>
                    {t('Load more')}
                  </Button>
                ) : pageRows.length ? (
                  <span className="muted small">{t('End of results.')}</span>
                ) : null}
                {events.isError && pageRows.length ? <span className="small" style={{ color: 'var(--bad)' }}>{events.error.message}</span> : null}
              </div>
            )}
          </Panel>
        </SplitView>
      </div>

      <EventDrawer
        open={open && docked === false}
        onOpenChange={(o) => !o && closeDetail()}
        eventId={selectedId || null}
        ts={selectedRow?.ts}
        fallbackRow={selectedRow}
      />
    </div>
  );
}
