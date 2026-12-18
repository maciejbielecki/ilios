// Category explorers (Network / Processes / Files / Databases / Applications /
// Logs): filtered views over GET /events, /events/histogram and /events/top.

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { AppWindow, Cpu, Database, FileSearch, Network, Pause, Play, RefreshCw, ScrollText, X } from 'lucide-react';
import { api, ApiError, type QueryParams } from '../../api/client';
import type { CursorPage, EventRow, TimeSeries, TopValue, WsFrame } from '../../api/types';
import { OsBadge, SeverityBadge } from '../../components/badges';
import { BarList, TimeSeriesChart } from '../../components/charts';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, BUCKET_FOR_RANGE, OsSelect, SeveritySelect, SystemSelect, TimeRangeSelect } from '../../components/filters';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { Badge, Button, Input, Panel, PageHeader, SearchInput, Skeleton, Toolbar } from '../../components/ui';
import { formatBytes, formatDateTime, formatNumber, humanize, isoString, isoToLocalInput, localInputToIso } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { useRealtimeFrames } from '../../realtime/RealtimeProvider';
import { EventDrawer } from './EventDrawer';
import {
  appCheckState,
  dbStatementClass,
  fieldValue,
  fileChange,
  mergeNewRows,
  newestTs,
  rangeMs,
  rowFile,
  rowNetwork,
  rowProcess,
  rowSeverity,
  rowUser,
  sourceLabel,
  TOP_FIELD_FILTER,
  VIEW_CATEGORIES,
  VIEW_TOP_FIELDS,
  type ExplorerView,
} from './eventFields';

const VIEW_META: Record<ExplorerView, { title: string; subtitle: string; icon: ReactNode }> = {
  network: { title: 'Network', subtitle: 'Connections, listeners, DNS and firewall decisions', icon: <Network size={20} /> },
  processes: { title: 'Processes', subtitle: 'Process starts and stops, privilege changes, script and shell execution', icon: <Cpu size={20} /> },
  files: { title: 'Files', subtitle: 'File changes, permission changes and integrity violations', icon: <FileSearch size={20} /> },
  databases: { title: 'Databases', subtitle: 'Database audit events: queries, permission and schema changes, admin operations', icon: <Database size={20} /> },
  applications: { title: 'Applications', subtitle: 'Availability, health checks, restarts and application errors', icon: <AppWindow size={20} /> },
  logs: {
    title: 'Logs',
    subtitle: 'Authentication, accounts, services, scheduled tasks, registry, kernel, configuration, malware and agent events',
    icon: <ScrollText size={20} />,
  },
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

// ---------------------------------------------------------------------------
// cells
// ---------------------------------------------------------------------------

function TimeCell({ ts }: { ts: string }) {
  return (
    <time className="mono nowrap" dateTime={isoString(ts)} title={isoString(ts)}>
      {formatDateTime(ts)}
    </time>
  );
}

function Endpoint({ ip, port }: { ip: string | null; port: number | null }) {
  if (!ip) return <span className="muted">—</span>;
  return (
    <span className="endpoint">
      {ip}
      {port != null ? <span className="port">:{port}</span> : null}
    </span>
  );
}

function dash(v: ReactNode) {
  return v === null || v === undefined || v === '' ? <span className="muted">—</span> : v;
}

function commonStart(): Column<EventRow>[] {
  return [
    { id: 'ts', header: 'Time', width: 158, cell: (r) => <TimeCell ts={r.ts} /> },
    { id: 'sev', header: 'Sev.', width: 84, cell: (r) => <SeverityBadge value={rowSeverity(r)} compact /> },
    {
      id: 'host',
      header: 'Host',
      width: 190,
      cell: (r) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          <OsBadge os={r.os} />
          <span className="mono truncate" title={r.host}>
            {r.host || '—'}
          </span>
        </span>
      ),
    },
  ];
}

const actionCol: Column<EventRow> = {
  id: 'action',
  header: 'Action',
  width: 150,
  hideBelow: 'sm',
  cell: (r) => <span className="mono small">{r.action}</span>,
};

function viewColumns(view: ExplorerView): Column<EventRow>[] {
  switch (view) {
    case 'processes':
      return [
        ...commonStart(),
        actionCol,
        {
          id: 'proc',
          header: 'Parent → process',
          cell: (r) => {
            const p = rowProcess(r);
            return (
              <span className="proc-chain" title={p.cmdline ?? undefined}>
                {p.parent ? (
                  <>
                    <span className="parent">
                      {p.parent}
                      {p.ppid != null ? `(${p.ppid})` : ''}
                    </span>
                    <span className="arrow">→</span>
                  </>
                ) : null}
                <span>{p.name ?? '—'}</span>
                {p.pid != null ? <span className="faint">({p.pid})</span> : null}
              </span>
            );
          },
        },
        { id: 'cmd', header: 'Command line', hideBelow: 'md', cell: (r) => dash(rowProcess(r).cmdline ? <span className="cmdline" title={rowProcess(r).cmdline ?? ''}>{rowProcess(r).cmdline}</span> : null) },
        { id: 'user', header: 'User', width: 130, hideBelow: 'sm', cell: (r) => dash(rowProcess(r).user ? <span className="mono small">{rowProcess(r).user}</span> : null) },
      ];
    case 'network':
      return [
        ...commonStart(),
        actionCol,
        {
          id: 'conn',
          header: 'Source → destination',
          cell: (r) => {
            const n = rowNetwork(r);
            return (
              <span className="row" style={{ flexWrap: 'nowrap', gap: 0 }}>
                <Endpoint ip={n.src} port={n.srcPort} />
                <span className="arrow">→</span>
                <Endpoint ip={n.dst} port={n.dstPort} />
              </span>
            );
          },
        },
        {
          id: 'proto',
          header: 'Proto / dir.',
          width: 110,
          hideBelow: 'sm',
          cell: (r) => {
            const n = rowNetwork(r);
            return dash(n.protocol || n.direction ? <span className="mono small">{[n.protocol, n.direction].filter(Boolean).join(' · ')}</span> : null);
          },
        },
        {
          id: 'remote',
          header: 'DNS / remote host',
          hideBelow: 'md',
          cell: (r) => {
            const n = rowNetwork(r);
            return dash(n.dns || n.dstHost ? <span className="mono small truncate">{n.dns ?? n.dstHost}</span> : null);
          },
        },
        { id: 'pname', header: 'Process', width: 140, hideBelow: 'md', cell: (r) => dash(rowProcess(r).name ? <span className="mono small">{rowProcess(r).name}</span> : null) },
      ];
    case 'files':
      return [
        ...commonStart(),
        {
          id: 'change',
          header: 'Change',
          width: 130,
          cell: (r) => <Badge tone={r.action === 'integrity_violation' ? 'bad' : r.action === 'file_delete' ? 'warn' : 'neutral'}>{fileChange(r.action)}</Badge>,
        },
        {
          id: 'path',
          header: 'Path',
          cell: (r) => {
            const f = rowFile(r);
            return (
              <span className="mono small truncate" title={f.oldPath ? `${f.oldPath} → ${f.path}` : f.path ?? ''}>
                {f.oldPath ? <span className="faint">{f.oldPath} → </span> : null}
                {f.path ?? '—'}
              </span>
            );
          },
        },
        {
          id: 'sha',
          header: 'SHA-256',
          width: 110,
          hideBelow: 'md',
          cell: (r) => {
            const s = rowFile(r).sha256;
            return dash(s ? <span className="mono small" title={s}>{s.slice(0, 12)}…</span> : null);
          },
        },
        { id: 'size', header: 'Size', width: 90, align: 'right', hideBelow: 'md', cell: (r) => dash(rowFile(r).size != null ? <span className="mono small">{formatBytes(rowFile(r).size)}</span> : null) },
        {
          id: 'owner',
          header: 'Owner / mode',
          width: 160,
          hideBelow: 'sm',
          cell: (r) => {
            const f = rowFile(r);
            const mode = f.mode ? (f.oldMode && f.oldMode !== f.mode ? `${f.oldMode}→${f.mode}` : f.mode) : null;
            return dash(f.owner || mode ? <span className="mono small">{[f.owner, mode].filter(Boolean).join(' · ')}</span> : null);
          },
        },
      ];
    case 'databases':
      return [
        ...commonStart(),
        { id: 'stmt', header: 'Statement class', width: 150, cell: (r) => <Badge tone={r.action === 'db_login_failed' ? 'bad' : 'info'}>{dbStatementClass(r)}</Badge> },
        { id: 'dbuser', header: 'DB user', width: 130, hideBelow: 'sm', cell: (r) => dash(rowUser(r) ? <span className="mono small">{rowUser(r)}</span> : null) },
        { id: 'db', header: 'Database', width: 130, hideBelow: 'md', cell: (r) => dash(fieldValue(r, 'database', 'db', 'db_name', 'schema') ? <span className="mono small">{fieldValue(r, 'database', 'db', 'db_name', 'schema')}</span> : null) },
        {
          id: 'text',
          header: 'Statement / message',
          cell: (r) => {
            const s = fieldValue(r, 'statement', 'query', 'sql') ?? r.message;
            return dash(s ? <span className="cmdline" title={s}>{s}</span> : null);
          },
        },
        { id: 'out', header: 'Outcome', width: 90, hideBelow: 'md', cell: (r) => <span className="small">{r.outcome}</span> },
      ];
    case 'applications':
      return [
        ...commonStart(),
        {
          id: 'state',
          header: 'Check state',
          width: 110,
          cell: (r) => {
            const s = appCheckState(r);
            const tone = s === 'ok' ? 'dot-good' : s === 'failed' || s === 'error' ? 'dot-bad' : s === 'restart' || s === 'degraded' ? 'dot-warn' : 'dot-off';
            return <span className={`state-dot ${tone}`}>{humanize(s)}</span>;
          },
        },
        actionCol,
        {
          id: 'svc',
          header: 'Application / check',
          width: 180,
          hideBelow: 'sm',
          cell: (r) => {
            const v = r.data?.service?.name ?? fieldValue(r, 'application', 'app', 'check', 'url', 'name');
            return dash(v ? <span className="mono small truncate">{v}</span> : null);
          },
        },
        { id: 'msg', header: 'Message', cell: (r) => <span className="truncate" title={r.message}>{r.message || '—'}</span> },
      ];
    case 'logs':
    default:
      return [
        ...commonStart(),
        { id: 'cat', header: 'Category', width: 120, hideBelow: 'sm', cell: (r) => <span className="small">{humanize(r.category)}</span> },
        actionCol,
        { id: 'src', header: 'Source', width: 170, hideBelow: 'md', cell: (r) => dash(sourceLabel(r) ? <span className="mono small truncate" title={sourceLabel(r) ?? ''}>{sourceLabel(r)}</span> : <span className="mono small">{r.module}</span>) },
        { id: 'user', header: 'User', width: 120, hideBelow: 'md', cell: (r) => dash(rowUser(r) ? <span className="mono small">{rowUser(r)}</span> : null) },
        { id: 'msg', header: 'Message', cell: (r) => <span className="truncate" title={r.message}>{r.message || '—'}</span> },
      ];
  }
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
  const meta = VIEW_META[v];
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
  const aggParams: QueryParams = { category, system_id: f.system, agent_id: f.agent, range: histRange, from: f.from || undefined, to: toIso };
  const histogram = useQuery<TimeSeries, ApiError>({
    queryKey: ['explorer', '/events/histogram', aggParams, bucket, anchor],
    queryFn: ({ signal }) => api.get<TimeSeries>('/events/histogram', { ...aggParams, bucket }, { signal }),
    refetchInterval: live ? 30_000 : false,
  });

  const [selected, setSelected] = useState<EventRow | null>(null);
  const columns = useMemo(() => viewColumns(v), [v]);

  const activeChips = (['process', 'ip', 'path', 'module'] as const).filter((k) => f[k]);

  return (
    <div className="stack">
      <PageHeader
        title={meta.title}
        subtitle={meta.subtitle}
        icon={meta.icon}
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

      <Toolbar>
        <SearchInput value={f.q} onChange={(q) => setF({ q })} placeholder="Search message, process, path…" />
        <SystemSelect value={f.system} onChange={(system) => setF({ system, agent: '' })} />
        <AgentSelect value={f.agent} onChange={(agent) => setF({ agent })} systemId={f.system || undefined} />
        <OsSelect value={f.os} onChange={(os) => setF({ os })} />
        <SeveritySelect value={f.severity_min} onChange={(severity_min) => setF({ severity_min })} />
        <TimeRangeSelect value={f.from ? '' : f.range} onChange={(range) => setF({ range: range || '24h', from: '', to: '' })} />
      </Toolbar>
      <Toolbar>
        <SearchInput value={f.action} onChange={(action) => setF({ action })} placeholder="Action(s), comma separated" ariaLabel="Action" className="mono" />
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
        {activeChips.map((k) => (
          <button key={k} type="button" className="chip" aria-pressed="true" onClick={() => setF({ [k]: '' })} title="Remove filter">
            <span className="mono">
              {k}={f[k]}
            </span>
            <X size={12} aria-hidden />
          </button>
        ))}
      </Toolbar>

      <div className="split">
        <div className="stack" style={{ minWidth: 0 }}>
          <Panel title="Event volume" id="ev-hist">
            <QueryState query={histogram} compact skeletonRows={4}>
              {(d) => <TimeSeriesChart data={d} groupBy={v === 'logs' ? 'category' : 'severity'} height={170} label={`${meta.title} event volume`} />}
            </QueryState>
          </Panel>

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
                <DataTable
                  columns={columns}
                  rows={allRows}
                  rowKey={(r) => r.id}
                  onRowClick={setSelected}
                  activeKey={selected?.id ?? null}
                  rowClassName={(r) => (newIds.has(r.id) ? 'row-new' : undefined)}
                  empty={f.os && pageRows.length ? 'No events for this OS in the loaded pages.' : 'No events match these filters in this time range.'}
                  caption={`${meta.title} events`}
                  maxHeight="64vh"
                />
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

        <div className="stack">
          {VIEW_TOP_FIELDS[v].map((field) => (
            <TopPanel
              key={field}
              field={field}
              params={{ category, system_id: f.system, range: f.from ? undefined : f.range, from: f.from || undefined, to: toIso }}
              anchor={anchor}
              live={live}
              onPick={(value) => {
                const key = TOP_FIELD_FILTER[field] as keyof Filters | undefined;
                if (key) setF({ [key]: value });
              }}
            />
          ))}
        </div>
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
  const q = useQuery<TopValue[] | { items: TopValue[] }, ApiError>({
    queryKey: ['explorer', '/events/top', field, params, anchor],
    queryFn: ({ signal }) => api.get('/events/top', { ...params, field, limit: 10 }, { signal }),
    refetchInterval: live ? 30_000 : false,
  });
  return (
    <Panel title={TOP_LABEL[field] ?? humanize(field)}>
      <QueryState query={q} compact skeletonRows={5}>
        {(d) => {
          const items = (Array.isArray(d) ? d : Array.isArray(d?.items) ? d.items : []).filter((x) => x.value !== null && x.value !== '');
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
