// Columns of the event table, one set per view, and the width budget that goes with them.
//
// The table uses `table-layout: fixed` (events.css): every column but the "key" one (message /
// command line / path / statement / connection) has a fixed width below, cell padding included
// (10px left + 10px right), and the key column takes whatever is left. `columnBudget` sums the
// fixed widths per breakpoint tier; the page hands them to the stylesheet as custom properties so
// the table's `min-width` is "fixed columns + KEY_MIN" and the key column can never get narrower.
//
// Breakpoint tiers (the `hideBelow` classes of DataTable): base = always visible (from 1280px),
// `lg` = from 1440px, `xl` = from 1600px, `2xl` = from 1920px, `3xl` = from 2560px. A column sits in a tier
// only if the key column still has KEY_MIN at the narrowest content width of that tier (see
// eventColumns.test.ts); the rest is in the detail. From 1920px the text is one step larger, so the Time
// column grows by WIDE_TIME_EXTRA there (events.css, `th:nth-child(1)`); `--ev-wide` carries it into the budget.
//
// While the detail is docked beside the table the table is narrower than the viewport: the page then measures
// the table and shows only the tiers that still leave KEY_MIN (`tierForWidth`, `data-tier` in events.css).

import type { ReactNode } from 'react';
import { XCircle } from 'lucide-react';
import type { EventRow } from '../../api/types';
import { OsBadge, SeverityBadge } from '../../components/badges';
import type { Column } from '../../components/DataTable';
import { Badge } from '../../components/ui';
import { formatBytes, formatDateTime, humanize, isoString } from '../../lib/format';
import { actionLabel, eventText } from './eventReadable';
import type { DisplayRow } from './groupRepeats';
import {
  appCheckState,
  dbStatementClass,
  fieldValue,
  fileChange,
  rowFile,
  rowNetwork,
  rowProcess,
  rowSeverity,
  rowUser,
  sourceLabel,
  type ExplorerView,
} from './eventFields';
import { t, tid } from '../../i18n';

/** The key column never gets narrower than this (px). */
export const KEY_MIN = 420;
/** Beside the docked detail the key column may shrink to this (the detail shows everything the row cannot). */
export const DOCK_KEY_MIN = 360;
/** Container width from which the detail is docked beside the list (SplitView `minWidth`), and only from a 1920px viewport. */
export const DOCK_MIN_WIDTH = 1600;

export type Tier = 'base' | 'lg' | 'xl' | '2xl' | '3xl';
export const TIERS: readonly Tier[] = ['base', 'lg', 'xl', '2xl', '3xl'];
/** Extra width the Time column gets from 1920px (13px mono text needs about 147px of content). */
export const WIDE_TIME_EXTRA = 14;
/** Room taken by the vertical scrollbar of a virtualised table. */
export const SCROLLBAR = 15;

export interface ColumnBudget {
  /** Fixed width of the columns that are always visible. */
  base: number;
  /** Extra fixed width from 1440px. */
  lg: number;
  /** Extra fixed width from 1600px. */
  xl: number;
  /** Extra fixed width from 1920px (without the Time column's growth, see WIDE_TIME_EXTRA). */
  xxl: number;
  /** Extra fixed width from 2560px. */
  xxxl: number;
}

function tierOf(c: Column<EventRow>): Tier {
  return c.hideBelow === 'lg' ? 'lg' : c.hideBelow === 'xl' ? 'xl' : c.hideBelow === '2xl' ? '2xl' : c.hideBelow === '3xl' ? '3xl' : 'base';
}

/** Sum of the fixed column widths per tier; the key column (no width) is not counted. */
export function columnBudget(columns: readonly Column<EventRow>[]): ColumnBudget {
  const b: ColumnBudget = { base: 0, lg: 0, xl: 0, xxl: 0, xxxl: 0 };
  for (const c of columns) {
    if (typeof c.width !== 'number') continue;
    const entry = tierOf(c);
    b[entry === '2xl' ? 'xxl' : entry === '3xl' ? 'xxxl' : entry] += c.width;
  }
  return b;
}

/** Fixed width of every column visible at `tier` (the Time column's growth included from 2xl up). */
export function fixedAt(b: ColumnBudget, tier: Tier): number {
  const i = TIERS.indexOf(tier);
  return b.base + (i >= 1 ? b.lg : 0) + (i >= 2 ? b.xl : 0) + (i >= 3 ? b.xxl + WIDE_TIME_EXTRA : 0) + (i >= 4 ? b.xxxl : 0);
}

/** The widest tier whose columns still leave KEY_MIN for the key column in a table `width` px wide (never wider than `max`). */
export function tierForWidth(b: ColumnBudget, width: number, max: Tier = '3xl', keyMin: number = KEY_MIN): Tier {
  let best: Tier = 'base';
  for (const entry of TIERS) {
    if (TIERS.indexOf(entry) > TIERS.indexOf(max)) break;
    if (width - fixedAt(b, entry) >= keyMin) best = entry;
  }
  return best;
}

/** Widest tier the viewport shows (the `hide-*` classes of app.css). */
export function viewportTier(vw: number): Tier {
  return vw >= 2560 ? '3xl' : vw >= 1920 ? '2xl' : vw >= 1600 ? 'xl' : vw >= 1440 ? 'lg' : 'base';
}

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

/** Secondary text cell: one line, cut with an ellipsis, the full value in `title`. */
function Cap({ value, mono = true }: { value: string | null | undefined; mono?: boolean }) {
  return dash(value ? <span className={`${mono ? 'mono ' : ''}small events-cell`} title={value}>{value}</span> : null);
}

const endpointText = (ip: string | null, port: number | null) => (ip ? `${ip}${port != null ? `:${port}` : ''}` : '—');

const timeCol: Column<EventRow> = { id: 'ts', header: t('When'), width: 158, nowrap: true, cell: (r) => <TimeCell ts={r.ts} /> };
// The severity as meter + code; the full word is the title and is spoken ("Severity: High"), see SeverityBadge.
const sevCol: Column<EventRow> = { id: 'sev', header: t('Sev.'), width: 84, nowrap: true, cell: (r) => <SeverityBadge value={rowSeverity(r)} compact /> };
// 176 = 20 padding + 28 OS icon + 6 gap + 120 host name (capped, ellipsis, full name in the title)
const hostCol: Column<EventRow> = {
  id: 'host',
  header: t('Where'),
  width: 176,
  cell: (r) => (
    <span className="events-hostcell">
      {r.agent_kind === 'device' ? <Badge>{t('Device')}</Badge> : <OsBadge os={r.os} />}
      <span className="mono events-host" title={r.host}>
        {r.host || '—'}
      </span>
    </span>
  ),
};
const commonStart = (): Column<EventRow>[] => [timeCol, sevCol, hostCol];

/** A failed action: an icon (and "Failed." for screen readers) in front of the sentence. */
function OutcomeMark({ outcome }: { outcome: string }) {
  if (outcome !== 'failure') return null;
  return (
    <span className="events-outcome" title={t('The action failed')}>
      <XCircle size={12} aria-hidden />
      <span className="sr-only">{t('Failed.')}{' '}</span>
    </span>
  );
}

/** The readable sentence of the event; the raw action id follows it, small, where there is no Action column. */
function Sentence({ r }: { r: EventRow }) {
  const text = eventText(r);
  return (
    <span className="truncate" title={`${text}\n${r.action}`}>
      <OutcomeMark outcome={r.outcome} />
      {text}
      <span className="events-raw mono">{r.action}</span>
    </span>
  );
}

/** Friendly action name; the raw id is the title. */
function ActionLabel({ r }: { r: EventRow }) {
  return (
    <span className="small events-cell" title={r.action}>
      {actionLabel(r.action)}
    </span>
  );
}

const actionCol = (tier: 'lg' | 'xl'): Column<EventRow> => ({
  id: 'action',
  header: t('What'),
  width: 140,
  hideBelow: tier,
  nowrap: true,
  cell: (r) => <ActionLabel r={r} />,
});

const moduleCol = (width: number): Column<EventRow> => ({ id: 'module', header: t('Reported by'), width, hideBelow: '2xl', cell: (r) => <Cap value={r.module} /> });
const outcomeCol: Column<EventRow> = {
  id: 'outcome',
  header: t('Outcome'),
  width: 90,
  hideBelow: '3xl',
  cell: (r) => <span className="small events-cell" title={r.outcome}>{r.outcome && r.outcome !== 'unknown' ? humanize(r.outcome) : '—'}</span>,
};

const integrityWord = (r: EventRow) => {
  const level = r.data?.process?.integrity;
  return level ? tid(`integrity.${level.toLowerCase()}`, level) : null;
};

export function viewColumns(view: ExplorerView): Column<EventRow>[] {
  switch (view) {
    case 'processes':
      return [
        ...commonStart(),
        {
          id: 'proc',
          header: t('Process'),
          width: 140,
          cell: (r) => {
            const p = rowProcess(r);
            const chain = p.parent ? `${p.parent}${p.ppid != null ? `(${p.ppid})` : ''} → ${p.name ?? '—'}${p.pid != null ? `(${p.pid})` : ''}` : undefined;
            return (
              <span className="proc-chain events-proc" title={[eventText(r), chain, p.cmdline].filter(Boolean).join('\n') || undefined}>
                <span>{p.name ?? '—'}</span>
                {p.pid != null ? <span className="faint">({p.pid})</span> : null}
              </span>
            );
          },
        },
        actionCol('lg'),
        {
          id: 'cmd',
          header: t('Command line'),
          className: 'events-grow',
          cell: (r) => {
            const c = rowProcess(r).cmdline;
            return c ? <span className="cmdline" title={`${eventText(r)}\n${c}`}>{c}</span> : <Sentence r={r} />;
          },
        },
        { id: 'user', header: t('User'), width: 110, hideBelow: 'xl', cell: (r) => <Cap value={rowProcess(r).user} /> },
        {
          id: 'parent',
          header: t('Started by'),
          width: 150,
          hideBelow: '2xl',
          cell: (r) => {
            const p = rowProcess(r);
            return <Cap value={p.parent ? `${p.parent}${p.ppid != null ? ` (${p.ppid})` : ''}` : p.ppid != null ? t('pid {pid}', { pid: p.ppid }) : null} />;
          },
        },
        {
          id: 'integrity',
          header: t('Integrity'),
          width: 100,
          hideBelow: '3xl',
          cell: (r) => <Cap value={[integrityWord(r), r.data?.process?.elevated ? t('elevated') : null].filter(Boolean).join(' · ')} />,
        },
        { id: 'exe', header: t('Executable'), width: 200, hideBelow: '3xl', cell: (r) => <Cap value={r.data?.process?.exe} /> },
      ];
    case 'network':
      return [
        ...commonStart(),
        actionCol('lg'),
        {
          id: 'conn',
          header: t('Source → destination'),
          className: 'events-grow',
          cell: (r) => {
            const n = rowNetwork(r);
            return (
              <span className="events-conn" title={`${eventText(r)}\n${endpointText(n.src, n.srcPort)} → ${endpointText(n.dst, n.dstPort)}`}>
                <Endpoint ip={n.src} port={n.srcPort} />
                <span className="arrow">→</span>
                <Endpoint ip={n.dst} port={n.dstPort} />
              </span>
            );
          },
        },
        {
          id: 'proto',
          header: t('Proto / dir.'),
          width: 110,
          hideBelow: 'xl',
          cell: (r) => {
            const n = rowNetwork(r);
            return <Cap value={[n.protocol, n.direction && tid(`direction.${n.direction}`, n.direction)].filter(Boolean).join(' · ')} />;
          },
        },
        {
          id: 'remote',
          header: t('DNS / remote host'),
          width: 190,
          hideBelow: 'xl',
          cell: (r) => {
            const n = rowNetwork(r);
            return <Cap value={n.dns ?? n.dstHost} />;
          },
        },
        {
          id: 'netproc',
          header: t('Process'),
          width: 150,
          hideBelow: '2xl',
          cell: (r) => {
            const p = rowProcess(r);
            return <Cap value={p.name ? `${p.name}${p.pid != null ? ` (${p.pid})` : ''}` : null} />;
          },
        },
        {
          id: 'bytes',
          header: t('Bytes out / in'),
          width: 140,
          hideBelow: '3xl',
          cell: (r) => {
            const n = r.data?.network;
            return <Cap value={n?.bytes_sent != null || n?.bytes_received != null ? `${formatBytes(n?.bytes_sent)} / ${formatBytes(n?.bytes_received)}` : null} />;
          },
        },
      ];
    case 'files':
      return [
        ...commonStart(),
        {
          id: 'change',
          header: t('Change'),
          width: 130,
          cell: (r) => {
            const label = fileChange(r.action);
            return (
              <Badge className="events-badge" title={`${eventText(r)}\n${r.action}`} tone={r.action === 'integrity_violation' ? 'bad' : r.action === 'file_delete' ? 'warn' : 'neutral'}>
                {label}
              </Badge>
            );
          },
        },
        {
          id: 'path',
          header: t('Path'),
          className: 'events-grow',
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
          width: 96,
          hideBelow: 'xl',
          cell: (r) => {
            const s = rowFile(r).sha256;
            return dash(s ? <span className="mono small events-cell" title={s}>{s.slice(0, 8)}…</span> : null);
          },
        },
        { id: 'size', header: t('Size'), width: 84, align: 'right', hideBelow: 'xl', cell: (r) => dash(rowFile(r).size != null ? <span className="mono small events-cell">{formatBytes(rowFile(r).size)}</span> : null) },
        {
          id: 'owner',
          header: t('Owner / mode'),
          width: 140,
          hideBelow: 'lg',
          cell: (r) => {
            const f = rowFile(r);
            const mode = f.mode ? (f.oldMode && f.oldMode !== f.mode ? `${f.oldMode}→${f.mode}` : f.mode) : null;
            return <Cap value={[f.owner, mode].filter(Boolean).join(' · ')} />;
          },
        },
        moduleCol(140),
        { id: 'fileproc', header: t('Changed by'), width: 150, hideBelow: '3xl', cell: (r) => <Cap value={r.data?.process?.name ?? r.process_name} /> },
      ];
    case 'databases':
      return [
        ...commonStart(),
        {
          id: 'stmt',
          header: t('Statement class'),
          width: 140,
          cell: (r) => {
            const label = dbStatementClass(r);
            return (
              <Badge className="events-badge" title={`${eventText(r)}\n${r.action}`} tone={r.action === 'db_login_failed' ? 'bad' : 'info'}>
                {label}
              </Badge>
            );
          },
        },
        { id: 'dbuser', header: t('DB user'), width: 110, hideBelow: 'lg', cell: (r) => <Cap value={rowUser(r)} /> },
        {
          id: 'text',
          header: t('Statement / message'),
          className: 'events-grow',
          cell: (r) => {
            const s = fieldValue(r, 'statement', 'query', 'sql') ?? r.message;
            return dash(s ? <span className="cmdline" title={s}>{s}</span> : null);
          },
        },
        { id: 'db', header: t('Database'), width: 110, hideBelow: 'xl', cell: (r) => <Cap value={fieldValue(r, 'database', 'db', 'db_name', 'schema')} /> },
        { id: 'out', header: t('Outcome'), width: 80, hideBelow: 'xl', cell: (r) => <span className="small events-cell" title={r.outcome}>{tid(`outcome.${r.outcome}`, r.outcome)}</span> },
        { id: 'engine', header: t('Engine'), width: 140, hideBelow: '2xl', cell: (r) => <Cap value={r.data?.source?.provider ?? r.module} /> },
        { id: 'client', header: t('Client'), width: 130, hideBelow: '3xl', cell: (r) => <Cap value={r.data?.auth?.src_ip ?? r.data?.network?.src_ip ?? r.src_ip} /> },
      ];
    case 'applications':
      return [
        ...commonStart(),
        {
          id: 'state',
          header: t('Check state'),
          width: 110,
          cell: (r) => {
            const s = appCheckState(r);
            const tone = s === 'ok' ? 'dot-good' : s === 'failed' || s === 'error' ? 'dot-bad' : s === 'restart' || s === 'degraded' ? 'dot-warn' : 'dot-off';
            return <span className={`state-dot ${tone}`}>{tid(`check.${s}`, humanize(s))}</span>;
          },
        },
        actionCol('lg'),
        { id: 'msg', header: t('What happened'), className: 'events-grow', cell: (r) => <Sentence r={r} /> },
        {
          id: 'svc',
          header: t('Application / check'),
          width: 170,
          hideBelow: 'xl',
          cell: (r) => <Cap value={r.data?.service?.name ?? fieldValue(r, 'application', 'app', 'check', 'url', 'name')} />,
        },
        moduleCol(140),
        outcomeCol,
      ];
    case 'logs':
    default:
      return [
        ...commonStart(),
        actionCol('lg'),
        { id: 'msg', header: t('What happened'), className: 'events-grow', cell: (r) => <Sentence r={r} /> },
        { id: 'src', header: t('Source'), width: 150, hideBelow: 'xl', cell: (r) => <Cap value={sourceLabel(r) ?? r.module} /> },
        { id: 'user', header: t('User'), width: 110, hideBelow: 'xl', cell: (r) => <Cap value={rowUser(r)} /> },
        moduleCol(150),
        outcomeCol,
        { id: 'category', header: t('Category'), width: 130, hideBelow: '3xl', cell: (r) => <Cap value={humanize(r.category)} mono={false} /> },
      ];
  }
}

/** The "×N" button in front of the key cell of a group's head row; the other members are indented. */
function KeyCell({ d, onToggle, children }: { d: DisplayRow; onToggle: (groupId: string) => void; children: ReactNode }) {
  return (
    <span className={`events-key${d.child ? ' is-child' : ''}`}>
      {d.count > 1 ? (
        <button
          type="button"
          className="events-repeat"
          aria-expanded={d.expanded}
          aria-label={
            d.expanded
              ? t('{count} identical events: hide the {older} older ones', { count: d.count, older: d.count - 1 })
              : t('{count} identical events: show the {older} older ones', { count: d.count, older: d.count - 1 })
          }
          title={d.expanded ? t('Collapse these repeats') : t('Same event {count} times within a minute of each other', { count: d.count })}
          onClick={(e) => {
            e.stopPropagation();
            onToggle(d.groupId);
          }}
          onKeyDown={(e) => e.stopPropagation()}
        >
          ×{d.count}
        </button>
      ) : null}
      <span className="events-key-text">{children}</span>
    </span>
  );
}

/** The columns of a view for a table of {@link DisplayRow}s: the key column carries the ×N button. */
export function displayColumns(cols: readonly Column<EventRow>[], onToggle: (groupId: string) => void): Column<DisplayRow>[] {
  return cols.map((c) => {
    const { cell, sortValue: _sort, ...rest } = c;
    void _sort;
    return {
      ...rest,
      cell: (d: DisplayRow) =>
        c.className === 'events-grow' ? (
          <KeyCell d={d} onToggle={onToggle}>
            {cell(d.row)}
          </KeyCell>
        ) : (
          cell(d.row)
        ),
    };
  });
}
