// Dense, keyboard-navigable table. Client-side sorting via `sortValue`, or
// server-side sorting when `sort`/`onSortChange` are given. Large row sets are
// virtualized (spacer rows keep native table semantics).

import { useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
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
  /** Hide below this viewport width class: 'md' (tablet) or 'sm' (phone). */
  hideBelow?: 'sm' | 'md';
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

  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = sorted.length > virtualizeAbove;
  const virtualizer = useVirtualizer({
    count: sorted.length,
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
    ? items.map((vi) => ({ row: sorted[vi.index] as T, index: vi.index }))
    : sorted.map((row, index) => ({ row, index }));

  return (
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
          {sorted.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="table-empty">
                {empty ?? 'No entries.'}
              </td>
            </tr>
          ) : null}
          {padTop > 0 ? (
            <tr aria-hidden style={{ height: padTop }}>
              <td colSpan={columns.length} />
            </tr>
          ) : null}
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
                  <td key={c.id} style={{ textAlign: c.align }} className={cx(c.className, c.hideBelow && `hide-${c.hideBelow}`)}>
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            );
          })}
          {padBottom > 0 ? (
            <tr aria-hidden style={{ height: padBottom }}>
              <td colSpan={columns.length} />
            </tr>
          ) : null}
        </tbody>
      </table>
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
