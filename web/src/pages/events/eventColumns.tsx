// Columns of the event table, one set per view, and the width budget that goes with them.
//
// The table uses `table-layout: fixed` (events.css): every column but the "key" one (message /
// command line / path / statement / connection) has a fixed width below, cell padding included
// (10px left + 10px right), and the key column takes whatever is left. `columnBudget` sums the
// fixed widths per breakpoint tier; the page hands them to the stylesheet as custom properties so
// the table's `min-width` is "fixed columns + KEY_MIN" and the key column can never get narrower.
//
// Breakpoint tiers (the `hideBelow` classes of DataTable): base = always visible (from 1280px),
// `lg` = from 1440px, `xl` = from 1600px. A column sits in a tier only if the key column still has
// KEY_MIN at the narrowest content width of that tier (see eventColumns.test.ts); the rest is in the drawer.

import type { ReactNode } from 'react';
import type { EventRow } from '../../api/types';
import { OsBadge, SeverityBadge } from '../../components/badges';
import type { Column } from '../../components/DataTable';
import { Badge } from '../../components/ui';
import { formatBytes, formatDateTime, humanize, isoString } from '../../lib/format';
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

/** The key column never gets narrower than this (px). */
export const KEY_MIN = 420;

type Tier = 'base' | 'lg' | 'xl';
export interface ColumnBudget {
  /** Fixed width of the columns that are always visible. */
  base: number;
  /** Extra fixed width from 1440px. */
  lg: number;
  /** Extra fixed width from 1600px. */
  xl: number;
}

function tierOf(c: Column<EventRow>): Tier {
  return c.hideBelow === 'lg' ? 'lg' : c.hideBelow === 'xl' ? 'xl' : 'base';
}

/** Sum of the fixed column widths per tier; the key column (no width) is not counted. */
export function columnBudget(columns: readonly Column<EventRow>[]): ColumnBudget {
  const b: ColumnBudget = { base: 0, lg: 0, xl: 0 };
  for (const c of columns) if (typeof c.width === 'number') b[tierOf(c)] += c.width;
  return b;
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

const timeCol: Column<EventRow> = { id: 'ts', header: 'Time', width: 158, nowrap: true, cell: (r) => <TimeCell ts={r.ts} /> };
const sevCol: Column<EventRow> = { id: 'sev', header: 'Sev.', width: 84, nowrap: true, cell: (r) => <SeverityBadge value={rowSeverity(r)} compact /> };
// 176 = 20 padding + 28 OS icon + 6 gap + 120 host name (capped, ellipsis, full name in the title)
const hostCol: Column<EventRow> = {
  id: 'host',
  header: 'Host',
  width: 176,
  cell: (r) => (
    <span className="events-hostcell">
      <OsBadge os={r.os} />
      <span className="mono events-host" title={r.host}>
        {r.host || '—'}
      </span>
    </span>
  ),
};
const commonStart = (): Column<EventRow>[] => [timeCol, sevCol, hostCol];

const actionCol = (tier: 'lg' | 'xl'): Column<EventRow> => ({
  id: 'action',
  header: 'Action',
  width: 140,
  hideBelow: tier,
  nowrap: true,
  cell: (r) => <Cap value={r.action} />,
});

export function viewColumns(view: ExplorerView): Column<EventRow>[] {
  switch (view) {
    case 'processes':
      return [
        ...commonStart(),
        {
          id: 'proc',
          header: 'Process',
          width: 140,
          cell: (r) => {
            const p = rowProcess(r);
            const chain = p.parent ? `${p.parent}${p.ppid != null ? `(${p.ppid})` : ''} → ${p.name ?? '—'}${p.pid != null ? `(${p.pid})` : ''}` : undefined;
            return (
              <span className="proc-chain events-proc" title={[chain, p.cmdline].filter(Boolean).join('\n') || undefined}>
                <span>{p.name ?? '—'}</span>
                {p.pid != null ? <span className="faint">({p.pid})</span> : null}
              </span>
            );
          },
        },
        actionCol('lg'),
        { id: 'cmd', header: 'Command line', className: 'events-grow', cell: (r) => dash(rowProcess(r).cmdline ? <span className="cmdline" title={rowProcess(r).cmdline ?? ''}>{rowProcess(r).cmdline}</span> : null) },
        { id: 'user', header: 'User', width: 110, hideBelow: 'xl', cell: (r) => <Cap value={rowProcess(r).user} /> },
      ];
    case 'network':
      return [
        ...commonStart(),
        actionCol('lg'),
        {
          id: 'conn',
          header: 'Source → destination',
          className: 'events-grow',
          cell: (r) => {
            const n = rowNetwork(r);
            return (
              <span className="events-conn" title={`${endpointText(n.src, n.srcPort)} → ${endpointText(n.dst, n.dstPort)}`}>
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
          hideBelow: 'xl',
          cell: (r) => {
            const n = rowNetwork(r);
            return <Cap value={[n.protocol, n.direction].filter(Boolean).join(' · ')} />;
          },
        },
        {
          id: 'remote',
          header: 'DNS / remote host',
          width: 190,
          hideBelow: 'xl',
          cell: (r) => {
            const n = rowNetwork(r);
            return <Cap value={n.dns ?? n.dstHost} />;
          },
        },
      ];
    case 'files':
      return [
        ...commonStart(),
        {
          id: 'change',
          header: 'Change',
          width: 130,
          cell: (r) => {
            const label = fileChange(r.action);
            return (
              <Badge className="events-badge" title={label} tone={r.action === 'integrity_violation' ? 'bad' : r.action === 'file_delete' ? 'warn' : 'neutral'}>
                {label}
              </Badge>
            );
          },
        },
        {
          id: 'path',
          header: 'Path',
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
        { id: 'size', header: 'Size', width: 84, align: 'right', hideBelow: 'xl', cell: (r) => dash(rowFile(r).size != null ? <span className="mono small events-cell">{formatBytes(rowFile(r).size)}</span> : null) },
        {
          id: 'owner',
          header: 'Owner / mode',
          width: 140,
          hideBelow: 'lg',
          cell: (r) => {
            const f = rowFile(r);
            const mode = f.mode ? (f.oldMode && f.oldMode !== f.mode ? `${f.oldMode}→${f.mode}` : f.mode) : null;
            return <Cap value={[f.owner, mode].filter(Boolean).join(' · ')} />;
          },
        },
      ];
    case 'databases':
      return [
        ...commonStart(),
        {
          id: 'stmt',
          header: 'Statement class',
          width: 140,
          cell: (r) => {
            const label = dbStatementClass(r);
            return (
              <Badge className="events-badge" title={label} tone={r.action === 'db_login_failed' ? 'bad' : 'info'}>
                {label}
              </Badge>
            );
          },
        },
        { id: 'dbuser', header: 'DB user', width: 110, hideBelow: 'lg', cell: (r) => <Cap value={rowUser(r)} /> },
        {
          id: 'text',
          header: 'Statement / message',
          className: 'events-grow',
          cell: (r) => {
            const s = fieldValue(r, 'statement', 'query', 'sql') ?? r.message;
            return dash(s ? <span className="cmdline" title={s}>{s}</span> : null);
          },
        },
        { id: 'db', header: 'Database', width: 110, hideBelow: 'xl', cell: (r) => <Cap value={fieldValue(r, 'database', 'db', 'db_name', 'schema')} /> },
        { id: 'out', header: 'Outcome', width: 80, hideBelow: 'xl', cell: (r) => <span className="small events-cell" title={r.outcome}>{r.outcome}</span> },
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
        actionCol('lg'),
        { id: 'msg', header: 'Message', className: 'events-grow', cell: (r) => <span className="truncate" title={r.message}>{r.message || '—'}</span> },
        {
          id: 'svc',
          header: 'Application / check',
          width: 170,
          hideBelow: 'xl',
          cell: (r) => <Cap value={r.data?.service?.name ?? fieldValue(r, 'application', 'app', 'check', 'url', 'name')} />,
        },
      ];
    case 'logs':
    default:
      return [
        ...commonStart(),
        actionCol('lg'),
        { id: 'msg', header: 'Message', className: 'events-grow', cell: (r) => <span className="truncate" title={r.message}>{r.message || '—'}</span> },
        { id: 'src', header: 'Source', width: 150, hideBelow: 'xl', cell: (r) => <Cap value={sourceLabel(r) ?? r.module} /> },
        { id: 'user', header: 'User', width: 110, hideBelow: 'xl', cell: (r) => <Cap value={rowUser(r)} /> },
      ];
  }
}
