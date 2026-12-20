// Dense, keyboard-navigable table. Client-side sorting via `sortValue`, or
// server-side sorting when `sort`/`onSortChange` are given. Large row sets are
// virtualized (spacer rows keep native table semantics).

import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { cx } from './ui';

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
  /** Hide below this viewport width class: 'sm' (phone), 'md' (tablet), 'lg' (< 1440px) or 'xl' (< 1600px). */
  hideBelow?: 'sm' | 'md' | 'lg' | 'xl';
  /** Cell content never wraps. */
  nowrap?: boolean;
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
}

const ROW_HEIGHT = 34;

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
      <table className="table">
        {caption ? <caption className="sr-only">{caption}</caption> : null}
        <thead>
          <tr>
            {columns.map((c) => {
              const key = server ? c.sortKey : c.sortValue ? c.id : undefined;
              const isSorted = key && activeSort?.key === key;
              return (
                <th
                  key={c.id}
                  style={{ width: c.width, textAlign: c.align }}
                  className={cx(c.hideBelow && `hide-${c.hideBelow}`)}
                  aria-sort={isSorted ? (activeSort?.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                >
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
                className={cx(onRowClick && 'clickable', activeKey === k && 'active', rowClassName?.(row))}
                tabIndex={onRowClick ? 0 : undefined}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                onKeyDown={(e) => onRowKey(e, row)}
              >
                {columns.map((c) => (
                  <td key={c.id} style={{ textAlign: c.align }} className={cx(c.className, c.nowrap && 'nowrap', c.hideBelow && `hide-${c.hideBelow}`)}>
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            );
          })}
          {padBottom > 0 ? <SpacerRow columns={columns} height={padBottom} /> : null}
        </tbody>
      </table>
      {sorted.length === 0 ? <EmptyState>{empty ?? 'No entries.'}</EmptyState> : null}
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
    <nav className="pager" aria-label="Pagination">
      <span className="muted">
        {from}–{to} of {total}
      </span>
      <button type="button" className="btn btn-ghost btn-sm" disabled={offset === 0} onClick={() => onOffset(Math.max(0, offset - limit))}>
        Previous
      </button>
      <button type="button" className="btn btn-ghost btn-sm" disabled={to >= total} onClick={() => onOffset(offset + limit)}>
        Next
      </button>
    </nav>
  );
}
