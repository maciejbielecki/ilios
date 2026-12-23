// Actions on several rows: the checkbox column, the bar that appears with a selection, and the dialog that asks
// first and then reports on every row by itself. The API has no bulk endpoints: one request per row is sent.

import { useState, type ReactNode } from 'react';
import { CheckCircle2, CircleAlert } from 'lucide-react';
import { useQueryClient } from '@tanstack/react-query';
import { errorMessage } from '../api/client';
import type { Column } from './DataTable';
import { Button, Modal } from './ui';
import { t, tn } from '../i18n';

export interface Selection {
  has: (id: string) => boolean;
  toggle: (id: string, on: boolean) => void;
  setAll: (ids: readonly string[], on: boolean) => void;
  clear: () => void;
}

/** Ticked rows. Read it through the rows on screen (`rows.filter(sel.has)`): a row that left the list is not acted on. */
export function useSelection(): Selection {
  const [ids, setIds] = useState<ReadonlySet<string>>(new Set());
  return {
    has: (id) => ids.has(id),
    toggle: (id, on) =>
      setIds((s) => {
        const n = new Set(s);
        if (on) n.add(id);
        else n.delete(id);
        return n;
      }),
    setAll: (list, on) => setIds(on ? new Set(list) : new Set()),
    clear: () => setIds(new Set()),
  };
}

export function selectionColumn<T>({ rows, sel, id, label, all }: { rows: readonly T[]; sel: Selection; id: (r: T) => string; label: (r: T) => string; all: string }): Column<T> {
  const chosen = rows.filter((r) => sel.has(id(r))).length;
  return {
    id: 'select',
    width: 40,
    header: (
      <input
        type="checkbox"
        className="row-check"
        aria-label={all}
        checked={rows.length > 0 && chosen === rows.length}
        ref={(el) => {
          if (el) el.indeterminate = chosen > 0 && chosen < rows.length;
        }}
        onChange={(e) => sel.setAll(rows.map(id), e.target.checked)}
      />
    ),
    cell: (r) => <input type="checkbox" className="row-check" aria-label={label(r)} checked={sel.has(id(r))} onChange={(e) => sel.toggle(id(r), e.target.checked)} />,
  };
}

export function SelectionBar({ count, onClear, children }: { count: number; onClear: () => void; children: ReactNode }) {
  if (count === 0) return null;
  return (
    <div className="selection-bar" role="region" aria-label={t('Actions for the selected rows')}>
      <strong>{t('Selected: {count}', { count })}</strong>
      {children}
      <Button size="sm" variant="ghost" onClick={onClear}>
        {t('Clear selection')}
      </Button>
    </div>
  );
}

export interface BulkItem {
  id: string;
  label: string;
}
export type BulkResult = BulkItem & { error: string | null };

const AT_ONCE = 4;

/** Runs `run` for every item, a few at a time; a failure is recorded and does not stop the others. */
export async function runBulk(items: readonly BulkItem[], run: (id: string) => Promise<unknown>, onResult: (r: BulkResult) => void): Promise<void> {
  const queue = [...items];
  const worker = async () => {
    for (let it = queue.shift(); it; it = queue.shift()) {
      try {
        await run(it.id);
        onResult({ ...it, error: null });
      } catch (e) {
        onResult({ ...it, error: errorMessage(e) });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(AT_ONCE, items.length) }, worker));
}

export function BulkDialog({
  title,
  items,
  children,
  confirmLabel,
  danger,
  ready = true,
  run,
  invalidate,
  onClose,
}: {
  title: string;
  items: readonly BulkItem[];
  /** What will happen, and the fields it needs. */
  children: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  ready?: boolean;
  run: (id: string) => Promise<unknown>;
  invalidate: string[];
  /** `done` = something was attempted. */
  onClose: (done: boolean) => void;
}) {
  const qc = useQueryClient();
  // the selection as it was when the dialog opened: the list may change below it
  const [targets] = useState(items);
  const [state, setState] = useState<'ask' | 'running' | 'done'>('ask');
  const [results, setResults] = useState<BulkResult[]>([]);
  const failed = results.filter((r) => r.error !== null);

  /** Everything, or once more what failed. */
  async function start(what: readonly BulkItem[]) {
    setState('running');
    setResults((x) => x.filter((r) => r.error === null));
    await runBulk(what, run, (r) => setResults((x) => [...x, r]));
    setState('done');
    for (const p of invalidate) void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith(p) });
  }

  return (
    <Modal
      open
      onOpenChange={(o) => !o && state !== 'running' && onClose(state === 'done')}
      title={title}
      footer={
        state === 'done' ? (
          <>
            {failed.length ? <Button onClick={() => void start(failed)}>{t('Try the failed ones again')}</Button> : null}
            <Button variant="primary" onClick={() => onClose(true)}>
              {t('Close')}
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" disabled={state === 'running'} onClick={() => onClose(false)}>
              {t('Cancel')}
            </Button>
            <Button variant={danger ? 'danger' : 'primary'} loading={state === 'running'} disabled={!ready} onClick={() => void start(targets)}>
              {confirmLabel}
            </Button>
          </>
        )
      }
    >
      {state === 'ask' ? (
        <div className="stack-sm">
          {children}
          <ul className="bulk-list" aria-label={t('Selected')}>
            {targets.map((entry) => (
              <li key={entry.id}>{entry.label}</li>
            ))}
          </ul>
        </div>
      ) : (
        <div className="stack-sm">
          <p role="status" style={{ margin: 0 }}>
            {state === 'running' ? t('Working: {n} of {total}.', { n: results.length, total: targets.length }) : failed.length === 0 ? tn(targets.length, 'All {n} are done.', 'All {n} are done.') : t('Done: {done}. Failed: {failed}.', { done: results.length - failed.length, failed: failed.length })}
          </p>
          <ul className="bulk-list" aria-label={t('Results')}>
            {results.map((r) => (
              <li key={r.id} className={r.error ? 'is-failed' : 'is-done'}>
                {r.error ? <CircleAlert size={14} aria-label={t('Failed')} /> : <CheckCircle2 size={14} aria-label={t('Done')} />}
                <span>
                  {r.label}
                  {r.error ? <span className="small">: {r.error}</span> : null}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Modal>
  );
}
