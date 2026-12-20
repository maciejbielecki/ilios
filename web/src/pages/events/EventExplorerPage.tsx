// Event explorer: one page with six views (Logs / Processes / Network / Files /
// Databases / Applications), each a filtered view over GET /events,
// /events/histogram and /events/top. The view tabs carry the shared filters.

import { useCallback, useEffect, useId, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useLocation } from 'react-router';
import { Activity, ChevronRight, Pause, Play, RefreshCw, X } from 'lucide-react';
import { api, ApiError, type QueryParams } from '../../api/client';
import type { CursorPage, EventRow, TimeSeries, TopValue, WsFrame } from '../../api/types';
import { BarList, TimeSeriesChart } from '../../components/charts';
import { DataTable } from '../../components/DataTable';
import { AgentSelect, BUCKET_FOR_RANGE, MoreFilters, OsSelect, SeveritySelect, SystemSelect, TimeRangeSelect } from '../../components/filters';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { Button, Input, LinkTabs, Panel, PageHeader, SearchInput, Skeleton, Toolbar } from '../../components/ui';
import { formatNumber, humanize, isoToLocalInput, localInputToIso } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import '../../styles/events.css';
import { useRealtimeFrames } from '../../realtime/RealtimeProvider';
import { ActionFilterInput } from './ActionFilterInput';
import { EventDrawer } from './EventDrawer';
import { columnBudget, KEY_MIN, viewColumns, type ColumnBudget } from './eventColumns';
import { ExplorerEmpty } from './ExplorerEmpty';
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

const VIEW_SUBTITLE: Record<ExplorerView, string> = {
  logs: 'Authentication, accounts, services, scheduled tasks, registry, kernel, configuration, malware and agent events',
  processes: 'Process starts and stops, privilege changes, script and shell execution',
  network: 'Connections, listeners, DNS and firewall decisions',
  files: 'File changes, permission changes and integrity violations',
  databases: 'Database audit events: queries, permission and schema changes, admin operations',
  applications: 'Availability, health checks, restarts and application errors',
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
};
type Filters = typeof FILTER_DEFAULTS;

/** The width budget of the table as custom properties (see events.css). */
function budgetStyle(b: ColumnBudget): CSSProperties {
  return { '--ev-base': `${b.base}px`, '--ev-lg': `${b.lg}px`, '--ev-xl': `${b.xl}px`, '--ev-key': `${KEY_MIN}px` } as CSSProperties;
}

const PAGE_SIZE = 100;
const LIVE_CAP = 2000;

const TOP_LABEL: Record<string, string> = {
  process_name: 'Top processes',
  dst_ip: 'Top destinations',
  src_ip: 'Top sources',
  file_path: 'Top paths',
  actor_user: 'Top users',
  action: 'Top actions',
  module: 'Top modules',
  host: 'Top hosts',
};

// From this width the "Top …" facets sit beside the table; below it they are a collapsible section above it.
const WIDE_QUERY = '(min-width: 1900px)';
function subscribeWide(cb: () => void) {
  const mq = window.matchMedia?.(WIDE_QUERY);
  mq?.addEventListener?.('change', cb);
  return () => mq?.removeEventListener?.('change', cb);
}
// without matchMedia (tests) the wide layout applies
function useWideLayout(): boolean {
  return useSyncExternalStore(subscribeWide, () => window.matchMedia?.(WIDE_QUERY).matches ?? true, () => true);
}

const TOP_OPEN_KEY = 'ilios.events.topValuesOpen';
function readTopOpen(): boolean {
  try {
    return window.localStorage.getItem(TOP_OPEN_KEY) === '1';
  } catch {
    return false;
  }
}

/** Collapsible "Top values" section (closed by default; open state is remembered). Children are not mounted while closed. */
function TopValuesSection({ children }: { children: ReactNode }) {
  const id = useId();
  const [open, setOpen] = useState(readTopOpen);
  const toggle = () => {
    const next = !open;
    setOpen(next);
    try {
      window.localStorage.setItem(TOP_OPEN_KEY, next ? '1' : '0');
    } catch {
      /* storage unavailable: the state just is not remembered */
    }
  };
  return (
    <section className={`panel disclosure${open ? ' open' : ''}`} aria-label="Top values">
      <div className="disclosure-head">
        <button type="button" className="disclosure-toggle" aria-expanded={open} aria-controls={open ? `${id}-body` : undefined} onClick={toggle}>
          <ChevronRight size={14} className="disclosure-chevron" aria-hidden />
          <span className="disclosure-title">Top values</span>
        </button>
      </div>
      {open ? (
        <div className="panel-body events-rail-body" id={`${id}-body`}>
          {children}
        </div>
      ) : null}
    </section>
  );
}

// ---------------------------------------------------------------------------
// page
// ---------------------------------------------------------------------------

function bucketForSpan(ms: number): string {
  if (ms <= 3_600_000) return '1m';
  if (ms <= 6 * 3_600_000) return '5m';
  if (ms <= 2 * 86_400_000) return '1h';
  if (ms <= 10 * 86_400_000) return '6h';
  return '1d';
}

export default function EventExplorerPage({ view }: { view: string }) {
  const v: ExplorerView = (view in VIEW_CATEGORIES ? view : 'logs') as ExplorerView;
  const viewLabel = VIEW_LABEL[v];
  const location = useLocation();
  const category = VIEW_CATEGORIES[v];
  const [f, setF] = useUrlState<keyof Filters>(FILTER_DEFAULTS);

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

  // histogram & top-N: own query keys (not under '/events'), refreshed every 30 s while live
  const histRange = f.from ? undefined : f.range;
  const bucket = f.from ? bucketForSpan((toIso ? Date.parse(toIso) : anchor) - Date.parse(f.from)) : BUCKET_FOR_RANGE[f.range] ?? '1h';
  // /events/top and /events/histogram accept the same filters as /events (docs/api/REST.md), so the
  // side panels and the histogram describe exactly the rows of the table.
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

  const wide = useWideLayout();
  const [selected, setSelected] = useState<EventRow | null>(null);
  const columns = useMemo(() => viewColumns(v), [v]);
  const budget = useMemo(() => columnBudget(columns), [columns]);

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
  // nothing stored for this view and nothing narrowing it: the "Top …" panels would all be empty
  const noEventsAtAll = !events.isPending && !events.isError && pageRows.length === 0 && liveRows.length === 0 && !narrowing;
  const viewTabs = VIEW_ORDER.map((k) => ({ to: `${VIEW_PATH[k]}${carryCommonFilters(location.search)}`, label: VIEW_LABEL[k] }));

  const topPanels = VIEW_TOP_FIELDS[v].map((field) => (
    <TopPanel
      key={field}
      field={field}
      params={topParams}
      anchor={anchor}
      live={live}
      onPick={(value) => {
        const key = TOP_FIELD_FILTER[field] as keyof Filters | undefined;
        if (key) setF({ [key]: value });
      }}
    />
  ));

  return (
    <div className="stack">
      <PageHeader
        title="Events"
        subtitle={VIEW_SUBTITLE[v]}
        icon={<Activity size={20} />}
        actions={
          <>
            {live ? <span className="live-pill">Live</span> : null}
            <Button
              icon={live ? <Pause size={14} /> : <Play size={14} />}
              variant={live ? 'primary' : 'secondary'}
              onClick={() => setLive((l) => !l)}
              disabled={!!f.to}
              title={f.to ? 'Live tail is not available with a fixed end time' : 'Prepend new events as they arrive'}
            >
              {live ? 'Stop live tail' : 'Live tail'}
            </Button>
            <Button
              icon={<RefreshCw size={14} />}
              onClick={() => {
                setLiveRows([]);
                setNewIds(new Set());
                if (f.from) void events.refetch();
                refresh();
              }}
            >
              Refresh
            </Button>
          </>
        }
      />

      <LinkTabs tabs={viewTabs} ariaLabel="Event views" />

      <Toolbar>
        <SearchInput
          value={f.q}
          onChange={(q) => setF({ q })} placeholder={v === 'processes' ? 'Search message, process name or command line…' : 'Search message, process name, command line, path…'}
        />
        <TimeRangeSelect value={f.from ? '' : f.range} onChange={(range) => setF({ range: range || '24h', from: '', to: '' })} />
        <SystemSelect value={f.system} onChange={(system) => setF({ system, agent: '' })} />
        <SeveritySelect value={f.severity_min} onChange={(severity_min) => setF({ severity_min })} />
        <MoreFilters activeCount={hiddenActive} onClear={clearFilters}>
          <AgentSelect value={f.agent} onChange={(agent) => setF({ agent })} systemId={f.system || undefined} />
          <OsSelect value={f.os} onChange={(os) => setF({ os })} />
          <ActionFilterInput value={f.action} onChange={(action) => setF({ action })} suggestions={actionSuggestions} />
          <SearchInput value={f.user} onChange={(user) => setF({ user })} placeholder="User" ariaLabel="User" />
          <SearchInput value={f.host} onChange={(host) => setF({ host })} placeholder="Host" ariaLabel="Host" />
          <label className="row small muted" style={{ gap: 4 }}>
            From
            <Input
              type="datetime-local"
              aria-label="From"
              value={isoToLocalInput(f.from)}
              onChange={(e) => setF({ from: localInputToIso(e.target.value) ?? '' })}
              style={{ width: 190 }}
            />
          </label>
          <label className="row small muted" style={{ gap: 4 }}>
            To
            <Input
              type="datetime-local"
              aria-label="To"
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
          <button type="button" className="chip" aria-pressed="true" onClick={() => setF({ from: '', to: '' })} title="Back to a relative time range">
            <span>Custom time range</span>
            <X size={12} aria-hidden />
          </button>
        ) : null}
        {activeChips.map((k) => (
          <button key={k} type="button" className="chip" aria-pressed="true" onClick={() => setF({ [k]: '' })} title="Remove filter">
            <span>{filterChipText(k, f[k])}</span>
            <X size={12} aria-hidden />
          </button>
        ))}
      </Toolbar>

      <div className="events-split">
        <div className="stack" style={{ minWidth: 0 }}>
          <Panel title="Event volume" id="ev-hist">
            <QueryState query={histogram} compact skeletonRows={4}>
              {(d) => <TimeSeriesChart data={d} groupBy={v === 'logs' ? 'category' : 'severity'} height={170} label={`${viewLabel} event volume`} />}
            </QueryState>
          </Panel>

          {noEventsAtAll || wide ? null : <TopValuesSection>{topPanels}</TopValuesSection>}

          <Panel
            title={`Events${allRows.length ? ` · ${formatNumber(allRows.length)} shown` : ''}`}
            flush
            actions={liveError ? <span className="small" style={{ color: 'var(--bad)' }}>Live update failed: {liveError}</span> : null}
          >
            {events.isPending ? (
              <div style={{ padding: 12 }}>
                <Skeleton rows={10} />
              </div>
            ) : events.isError && pageRows.length === 0 ? (
              <ErrorPanel error={events.error} onRetry={() => void events.refetch()} />
            ) : (
              <>
                <div className="events-tbl" style={budgetStyle(budget)}>
                <DataTable
                  columns={columns}
                  rows={allRows}
                  rowKey={(r) => r.id}
                  onRowClick={setSelected}
                  activeKey={selected?.id ?? null}
                  rowClassName={(r) => (newIds.has(r.id) ? 'row-new' : undefined)}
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
                  caption={`${viewLabel} events`}
                  maxHeight="64vh"
                />
                </div>
                <div className="load-more">
                  {events.hasNextPage ? (
                    <Button size="sm" loading={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()}>
                      Load more
                    </Button>
                  ) : pageRows.length ? (
                    <span className="muted small">End of results.</span>
                  ) : null}
                  {events.isError && pageRows.length ? <span className="small" style={{ color: 'var(--bad)' }}>{events.error.message}</span> : null}
                </div>
              </>
            )}
          </Panel>
        </div>

        {noEventsAtAll || !wide ? null : (
          <div className="stack events-rail" role="group" aria-label="Top values">
            {topPanels}
          </div>
        )}
      </div>

      <EventDrawer
        open={selected !== null}
        onOpenChange={(o) => !o && setSelected(null)}
        eventId={selected?.id ?? null}
        ts={selected?.ts}
        fallbackRow={selected}
      />
    </div>
  );
}

type TopResponse = TopValue[] | { items: TopValue[] };

function topValueList(d: TopResponse | undefined): TopValue[] {
  const list = Array.isArray(d) ? d : Array.isArray(d?.items) ? d.items : [];
  return list.filter((x) => x.value !== null && x.value !== '');
}

function useTopValues(field: string, params: QueryParams, anchor: number, live: boolean) {
  return useQuery<TopResponse, ApiError>({
    queryKey: ['explorer', '/events/top', field, params, anchor],
    // No abort signal and a staleTime equal to the live refresh: a facet is requested once. Passing the
    // signal makes React Query cancel and re-send the request whenever the last observer unmounts
    // (StrictMode's double mount, opening the "Top values" section), i.e. every facet fired twice.
    queryFn: () => api.get('/events/top', { ...params, field, limit: 10 }),
    staleTime: 30_000,
    refetchInterval: live ? 30_000 : false,
  });
}

function TopPanel({
  field,
  params,
  anchor,
  live,
  onPick,
}: {
  field: string;
  params: QueryParams;
  anchor: number;
  live: boolean;
  onPick: (v: string) => void;
}) {
  const q = useTopValues(field, params, anchor, live);
  return (
    <Panel title={TOP_LABEL[field] ?? humanize(field)}>
      <QueryState query={q} compact skeletonRows={5}>
        {(d) => {
          const items = topValueList(d);
          return (
            <BarList
              mono
              empty="No values in this range."
              items={items.map((x) => ({
                key: String(x.value),
                label: String(x.value),
                title: `Filter by ${String(x.value)}`,
                value: x.count,
                onClick: () => onPick(String(x.value)),
              }))}
            />
          );
        }}
      </QueryState>
    </Panel>
  );
}
