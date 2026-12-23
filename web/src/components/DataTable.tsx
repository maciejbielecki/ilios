// Dense, keyboard-navigable table. Client-side sorting via `sortValue`, or
// server-side sorting when `sort`/`onSortChange` are given. Large row sets are
// virtualized (spacer rows keep native table semantics).

import { useEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { cx } from './ui';
import { useMediaQuery } from '../lib/useMediaQuery';
import { t } from '../i18n';

export interface Column<T> {
  id: string;
  header: ReactNode;
  cell: (row: T) => ReactNode;
  /** Enables client-side sorting on this column. */
  sortValue?: (row: T) => string | number | null | undefined;
  /** Enables server-side sorting with this key (used with `onSortChange`). */
  sortKey?: string;
  width?: number | string;
  align?: 'left' | 'right' | 'center';
  className?: string;
  /**
   * Hide below this viewport width class: 'sm' (phone), 'md' (tablet), 'lg' (< 1440px), 'xl' (< 1600px),
   * '2xl' (< 1920px: the column appears only from 1920 px) or '3xl' (< 2560px: only from 2560 px).
   */
  hideBelow?: 'sm' | 'md' | 'lg' | 'xl' | '2xl' | '3xl';
  /** Cell content never wraps. */
  nowrap?: boolean;
  /**
   * The column is never wider than this many px (cell border box, padding included) at any table width. Content
   * longer than that is cut with an ellipsis (`nowrap`) or wraps, even inside an unbreakable string; the full text is
   * the cell's `title` on hover. Auto table layout ignores `max-width` on cells, so the cap is carried by a box
   * inside the cell (`.cell-box`, in the header too): its intrinsic width is what the column takes.
   * A table with a capped column (or with only capped / px-width columns) is shrink-to-fit: `width: auto;
   * max-width: 100%`, as wide as its columns need, never wider than its wrapper, left-aligned. Nobody is handed
   * excess width, so a column is as wide as its content (up to its cap), uncapped ones too. A page's
   * `className: 'cell-grow'` is ignored there: use `grow`.
   * A px `width` is a floor as well: that column is never squeezed below it (the wrapper scrolls instead).
   */
  maxWidth?: number;
  /**
   * The one column that takes all the width the others leave (the table is then 100% wide, up to the table-level
   * `maxWidth`). Its text is cut with an ellipsis (`.truncate` inside works); its own `maxWidth` is ignored. The
   * other columns are content-sized (capped ones up to their cap) and do not move. At most one per table (the
   * first wins).
   */
  grow?: boolean;
}

export interface SortState {
  key: string;
  dir: 'asc' | 'desc';
}

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  activeKey?: string | null;
  sort?: SortState | null;
  onSortChange?: (s: SortState) => void;
  defaultSort?: SortState;
  empty?: ReactNode;
  /** Virtualize above this many rows (default 150). */
  virtualizeAbove?: number;
  maxHeight?: number | string;
  rowClassName?: (row: T) => string | undefined;
  caption?: string;
  dense?: boolean;
  /** Client-side pagination: rows per page. */
  pageSize?: number;
  /**
   * On a phone each row becomes a block with its cells below each other, named by the column header, instead of a
   * table that has to be scrolled sideways to reach the buttons at its end. For short lists with actions.
   */
  stackOnPhone?: boolean;
  /** The table (and its sticky header) never grows beyond this many px and stays at the left of its wrapper. */
  maxWidth?: number;
  /** `data-testid` of the `<table>`; its header cells get `<testId>-col-<column id>`. Every th/td has `data-col`. */
  testId?: string;
}

const ROW_HEIGHT = 34;

/** Viewport queries under which `hide-<size>` hides a column (the same as the `.hide-*` rules in app.css). */
const HIDDEN_QUERY = {
  sm: '(max-width: 560px)',
  md: '(max-width: 860px)',
  lg: '(max-width: 1439px)',
  xl: '(max-width: 1599px)',
  '2xl': '(max-width: 1919px)',
  '3xl': '(max-width: 2559px)',
} as const;

/** The px of a numeric or `NNpx` width; `undefined` for anything else ('20%', 'auto'). */
const fixedPx = (w: Column<unknown>['width']): number | undefined =>
  typeof w === 'number' ? w : typeof w === 'string' && /^\d+(\.\d+)?px$/.test(w) ? parseFloat(w) : undefined;
const isFixed = (w: Column<unknown>['width']) => fixedPx(w) !== undefined;

/** The box inside a cell that carries a column's cap (and floor) and truncates. */
function CellBox<T>({ col, children, th, hug, grow }: { col: Column<T>; children: ReactNode; th?: boolean; hug?: boolean; grow?: boolean }) {
  const min = fixedPx(col.width);
  const cap = grow ? undefined : col.maxWidth;
  // `hug`: in a table with a growing column every other column keeps the width of its content
  if (cap === undefined && min === undefined && !hug) return <>{children}</>;
  const style = { '--col-max': cap !== undefined ? `${cap}px` : undefined, '--col-min': min !== undefined ? `${min}px` : undefined } as CSSProperties;
  return (
    <div className={cx('cell-box', (col.nowrap || th) && 'nowrap', th && 'th-box', (cap !== undefined || hug) && 'is-capped')} style={style}>
      {children}
    </div>
  );
}

const INTERACTIVE = 'a[href], button, input, select, textarea, label, summary, [role="button"], [role="switch"], [role="checkbox"], [contenteditable="true"]';

/**
 * True when an event of a clickable row belongs to a control inside it (a link, a button, a checkbox), or came
 * through a React portal (a dialog opened from a cell). The row must not act on those as well.
 */
export function fromNestedControl(e: { target: EventTarget; currentTarget: HTMLElement }): boolean {
  const target = e.target;
  if (!(target instanceof Element) || target === e.currentTarget) return false;
  if (!e.currentTarget.contains(target)) return true;
  const control = target.closest(INTERACTIVE);
  return control !== null && control !== e.currentTarget && e.currentTarget.contains(control);
}

/** On hover: if the text of a capped cell is cut, show all of it as the tooltip. */
function titleIfCut(e: React.MouseEvent<HTMLTableCellElement>) {
  const td = e.currentTarget;
  const box = td.querySelector<HTMLElement>('.cell-box') ?? td;
  const inner = box.firstElementChild as HTMLElement | null;
  const cut = box.scrollWidth > box.clientWidth + 1 || (inner !== null && inner.scrollWidth > inner.clientWidth + 1);
  if (cut) td.title = td.textContent ?? '';
  else td.removeAttribute('title');
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  activeKey,
  sort,
  onSortChange,
  defaultSort,
  empty,
  virtualizeAbove = 150,
  maxHeight = '70vh',
  rowClassName,
  caption,
  dense,
  pageSize,
  stackOnPhone,
  maxWidth,
  testId,
}: DataTableProps<T>) {
  const [localSort, setLocalSort] = useState<SortState | null>(defaultSort ?? null);
  const server = onSortChange !== undefined;
  const activeSort = server ? sort ?? null : localSort;

  const sorted = useMemo(() => {
    if (server || !localSort) return rows;
    const col = columns.find((c) => c.id === localSort.key);
    if (!col?.sortValue) return rows;
    const sv = col.sortValue;
    const out = [...rows];
    out.sort((a, b) => {
      const x = sv(a);
      const y = sv(b);
      if (x === y) return 0;
      if (x === null || x === undefined) return 1;
      if (y === null || y === undefined) return -1;
      const r = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
      return localSort.dir === 'asc' ? r : -r;
    });
    return out;
  }, [rows, columns, localSort, server]);

  const [page, setPage] = useState(0);
  const size = pageSize ?? 0;
  const paged = size > 0 && sorted.length > size;
  const lastPage = paged ? Math.ceil(sorted.length / size) - 1 : 0;
  const currentPage = Math.min(page, lastPage);
  useEffect(() => {
    if (page !== currentPage) setPage(currentPage);
  }, [page, currentPage]);
  const shown = useMemo(
    () => (paged ? sorted.slice(currentPage * size, (currentPage + 1) * size) : sorted),
    [paged, sorted, currentPage, size],
  );

  // columns that are hidden at this viewport do not count for "every column is capped or fixed"
  const hiddenAt = {
    sm: useMediaQuery(HIDDEN_QUERY.sm),
    md: useMediaQuery(HIDDEN_QUERY.md),
    lg: useMediaQuery(HIDDEN_QUERY.lg),
    xl: useMediaQuery(HIDDEN_QUERY.xl),
    '2xl': useMediaQuery(HIDDEN_QUERY['2xl']),
    '3xl': useMediaQuery(HIDDEN_QUERY['3xl']),
  };
  const visibleCols = columns.filter((c) => !c.hideBelow || !hiddenAt[c.hideBelow]);
  const fit = visibleCols.length > 0 && visibleCols.every((c) => c.maxWidth !== undefined || isFixed(c.width));
  const growCol = visibleCols.find((c) => c.grow);
  const shrink = !growCol && (fit || visibleCols.some((c) => c.maxWidth !== undefined));

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = shown.length > virtualizeAbove;
  const virtualizer = useVirtualizer({
    count: shown.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12,
    enabled: virtual,
  });

  function toggleSort(c: Column<T>) {
    const key = server ? c.sortKey : c.sortValue ? c.id : undefined;
    if (!key) return;
    const next: SortState =
      activeSort?.key === key ? { key, dir: activeSort.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'desc' };
    if (server) onSortChange?.(next);
    else setLocalSort(next);
  }

  function onRowKey(e: KeyboardEvent<HTMLTableRowElement>, row: T) {
    // Enter on a link inside the row follows the link, Space on a switch flips it: neither opens the row.
    // The arrows still move between rows from a link or a button, but not out of a field or a dialog.
    if (fromNestedControl(e) && (e.key === 'Enter' || e.key === ' ' || !e.currentTarget.contains(e.target as Node) || (e.target as Element).matches('input, select, textarea'))) return;
    if ((e.key === 'Enter' || e.key === ' ') && onRowClick) {
      e.preventDefault();
      onRowClick(row);
    } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const tr = e.currentTarget;
      const sib = (e.key === 'ArrowDown' ? tr.nextElementSibling : tr.previousElementSibling) as HTMLElement | null;
      if (sib && sib.tabIndex >= 0) sib.focus();
    }
  }

  const items = virtual ? virtualizer.getVirtualItems() : null;
  const padTop = items && items.length ? items[0]!.start : 0;
  const padBottom = items && items.length ? virtualizer.getTotalSize() - items[items.length - 1]!.end : 0;
  const visibleRows: { row: T; index: number }[] = items
    ? items.map((vi) => ({ row: shown[vi.index] as T, index: vi.index }))
    : shown.map((row, index) => ({ row, index }));

  const table = (
    <div className={cx('table-wrap', dense && 'dense')} ref={scrollRef} style={{ maxHeight: virtual ? maxHeight : undefined }}>
      <table
        className={cx('table', fit && 'table-fit', shrink && 'table-shrink', growCol && 'table-grow', stackOnPhone && 'table-stack', maxWidth !== undefined && 'has-table-max')}
        style={maxWidth !== undefined ? ({ '--table-max': `${maxWidth}px` } as CSSProperties) : undefined}
        data-testid={testId}
        // `display: block` would take the table semantics away
        role={stackOnPhone ? 'table' : undefined}
      >
        {caption ? <caption className="sr-only">{caption}</caption> : null}
        <thead>
          <tr>
            {columns.map((c) => {
              const key = server ? c.sortKey : c.sortValue ? c.id : undefined;
              const isSorted = key && activeSort?.key === key;
              return (
                <th
                  key={c.id}
                  style={{ width: c === growCol ? '100%' : c.width, maxWidth: c.maxWidth, textAlign: c.align }}
                  className={cx(c === growCol && 'is-grow', c.hideBelow && `hide-${c.hideBelow}`)}
                  data-col={c.id}
                  data-testid={testId ? `${testId}-col-${c.id}` : undefined}
                  aria-sort={isSorted ? (activeSort?.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                >
                  <CellBox col={c} th hug={!!growCol && c !== growCol} grow={c === growCol}>
                    {key ? (
                      <button type="button" className="th-sort" onClick={() => toggleSort(c)}>
                        {c.header}
                        {isSorted ? (
                          activeSort?.dir === 'asc' ? <ArrowUp size={12} aria-hidden /> : <ArrowDown size={12} aria-hidden />
                        ) : (
                          <ArrowUpDown size={12} className="faint" aria-hidden />
                        )}
                      </button>
                    ) : (
                      c.header
                    )}
                  </CellBox>
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {padTop > 0 ? <SpacerRow columns={columns} height={padTop} /> : null}
          {visibleRows.map(({ row }) => {
            const k = rowKey(row);
            return (
              <tr
                key={k}
                role={stackOnPhone ? 'row' : undefined}
                className={cx(onRowClick && 'clickable', activeKey === k && 'active', rowClassName?.(row))}
                tabIndex={onRowClick ? 0 : undefined}
                onClick={onRowClick ? (e) => (fromNestedControl(e) ? undefined : onRowClick(row)) : undefined}
                onKeyDown={(e) => onRowKey(e, row)}
              >
                {columns.map((c) => (
                  <td
                    key={c.id}
                    style={{ textAlign: c.align, maxWidth: c.maxWidth }}
                    className={cx(c.className, c.nowrap && 'nowrap', c.maxWidth !== undefined && 'has-max', c === growCol && 'is-grow', c.hideBelow && `hide-${c.hideBelow}`)}
                    data-col={c.id}
                    role={stackOnPhone ? 'cell' : undefined}
                    data-label={stackOnPhone && typeof c.header === 'string' && c.header !== '' ? c.header : undefined}
                    onMouseEnter={c.maxWidth !== undefined ? titleIfCut : undefined}
                  >
                    <CellBox col={c} hug={!!growCol && c !== growCol} grow={c === growCol}>
                      {c.cell(row)}
                    </CellBox>
                  </td>
                ))}
              </tr>
            );
          })}
          {padBottom > 0 ? <SpacerRow columns={columns} height={padBottom} /> : null}
        </tbody>
      </table>
      {sorted.length === 0 ? <EmptyState>{empty ?? t('No entries.')}</EmptyState> : null}
    </div>
  );

  if (!paged) return table;
  return (
    <>
      {table}
      <Pager total={sorted.length} limit={size} offset={currentPage * size} onOffset={(o) => setPage(Math.floor(o / size))} />
    </>
  );
}

/**
 * Virtualisation spacer: one empty cell per column carrying the column's responsive class, never a
 * `colSpan` (a span counts columns that CSS hides, which adds phantom columns under `table-layout: fixed`).
 */
export function SpacerRow<T>({ columns, height }: { columns: readonly Column<T>[]; height: number }) {
  return (
    <tr aria-hidden className="table-spacer" style={{ height }}>
      {columns.map((c) => (
        <td key={c.id} className={cx('spacer-cell', c.hideBelow && `hide-${c.hideBelow}`)} />
      ))}
    </tr>
  );
}

/**
 * Empty state: a normal-flow block directly after the `<table>` (which keeps its header and an empty
 * `<tbody>`), inside the scrolling wrapper. It is `position: sticky; left: 0; width: 100%` so it spans the
 * wrapper's visible width and stays put when a wide table scrolls horizontally, and its height is its
 * content's: nothing is absolutely positioned, spanned or given a fixed height, so it cannot be clipped.
 */
function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="table-empty" role="status">
      {children}
    </div>
  );
}

/** Offset pagination footer for `{items,total,limit,offset}` collections. */
export function Pager({
  total,
  limit,
  offset,
  onOffset,
}: {
  total: number;
  limit: number;
  offset: number;
  onOffset: (o: number) => void;
}) {
  if (total <= limit && offset === 0) return null;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(total, offset + limit);
  return (
    <nav className="pager" aria-label={t('Pagination')}>
      <span className="muted">
        {t('{from}–{to} of {total}', { from, to, total })}
      </span>
      <button type="button" className="btn btn-ghost btn-sm" disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - limit))}>
        {t('Previous')}
      </button>
      <button type="button" className="btn btn-ghost btn-sm" disabled={to >= total} onClick={() => onOffset(offset + limit)}>
        {t('Next')}
      </button>
    </nav>
  );
}
