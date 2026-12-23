// SplitView: a master list with its detail beside it on wide containers, in a Drawer on narrow ones.
//
//   const [open, setOpen] = useState<string | null>(null);
//   <SplitView open={open !== null} onClose={() => setOpen(null)} title="Event 4021" detail={<EventDetail id={open} />}>
//     <DataTable rows={rows} rowKey={(r) => r.id} onRowClick={(r) => setOpen(r.id)} activeKey={open} columns={…} />
//   </SplitView>
//
// Mode follows the width of the SplitView's own box (not the viewport): at least `minWidth` (default 1500 px)
// → docked (and it stays docked until the width is below `minWidth - 24`, like `useNarrow`'s margin: opening the
// pane, or a scrollbar appearing, takes a few px from the master and must not flip the mode back and forth): a right-hand pane (40 % of the width, clamped 520–960 px) with its own scroll, sticky under the
// top bar, a title bar and a close button; focus stays where it was (in the list) and the pane is a labelled
// `complementary` region. Narrower → the same `detail` in the existing `Drawer` (focus handled by it).
// While `open` is false the master uses the full width. Esc inside the pane closes it.
//
// Opening: when the pane opens (or its string `title` changes) and its top is below a third of the viewport (a page
// guide above pushed the list down), the split is scrolled so that its top sits under the top bar: smooth unless
// the user prefers reduced motion; the focus is never moved. The scroll is repeated for about a second while the
// page keeps growing (the detail loads): `scrollIntoViewWhenStable`, also exported from here, stops at once when
// the user scrolls, presses a key or clicks.
//
// While docked and open the split is at least as tall as the room under the top bar (`has-open-pane`), so even a
// 4-row list can be scrolled until the pane is at the top.
//
// A pane that is always there (a wide screen has room, an empty column is a waste): `placeholder` + `keepPaneFrom`
//   <SplitView open={sel !== null} onClose={() => setSel(null)} title="Event 4021" detail={<EventDetail id={sel} />}
//              placeholder={<p className="muted">Select an event to see its details.</p>} keepPaneFrom={2200}>
// From a container width of 2200 px (hysteresis: down to 2176) the pane column is rendered even when `open` is
// false; it then shows `placeholder` (no title bar, no close button, no Escape handling, labelled "Details"). Open,
// it is the normal pane with the close button, and closing returns to the placeholder. Below `keepPaneFrom` (or
// without `placeholder`) nothing changes: the pane exists only while open. (Passing `open` always true with a
// placeholder as `detail` also works, but then the close button and Escape call `onClose`.)
//
// A page that needs to know the mode: `children` may be a function `(docked) => node`, or call
// `useSplitDocked(ref)` with a ref to the SplitView's container (or `useSplitDocked(1500)` to measure the main
// content area, which is the SplitView's width on a page that uses it full width).

import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { X } from 'lucide-react';
import { useElementWidth } from '../lib/useElementWidth';
import { scrollIntoViewWhenStable } from '../lib/scrollIntoViewWhenStable';

export { scrollIntoViewWhenStable } from '../lib/scrollIntoViewWhenStable';
import { Drawer, IconButton, cx } from './ui';
import { t } from '../i18n';

export const SPLIT_MIN_WIDTH = 1500;
/** Docks from `minWidth`, undocks below `minWidth - SPLIT_HYSTERESIS`. */
export const SPLIT_HYSTERESIS = 24;

/** `null` until measured; then docked from `minWidth` and, once docked, until the width is below `minWidth - hysteresis`. */
export function useDockedWidth(width: number | null, minWidth: number, hysteresis = SPLIT_HYSTERESIS): boolean | null {
  const [docked, setDocked] = useState(false);
  const next = width === null ? null : docked ? width >= minWidth - hysteresis : width >= minWidth;
  // derived while rendering (no frame with the wrong mode), as in useNarrow
  if (next !== null && next !== docked) setDocked(next);
  return next;
}

export interface SplitViewProps {
  open: boolean;
  onClose: () => void;
  /** Title of the detail (pane title bar / drawer title). */
  title: ReactNode;
  /** The detail content (rendered in the pane or in the drawer, never both). */
  detail: ReactNode;
  /** Master content, or a function receiving whether the pane is docked. */
  children: ReactNode | ((docked: boolean) => ReactNode);
  /** Container width (px) from which the pane is docked (default 1500). */
  minWidth?: number;
  /** Shown in the pane while nothing is open, from `keepPaneFrom`. */
  placeholder?: ReactNode;
  /** Container width (px) from which the pane column is always there (needs `placeholder`). Default: never. */
  keepPaneFrom?: number;
  /** Extra buttons in the title bar (before the close button). */
  actions?: ReactNode;
  className?: string;
}

/** Whether a SplitView-sized container is wide enough to dock. `null` until measured. */
export function useSplitDocked(target: RefObject<HTMLElement | null> | number = SPLIT_MIN_WIDTH, minWidth = SPLIT_MIN_WIDTH): boolean | null {
  const ownRef = useRef<HTMLElement | null>(null);
  const isRef = typeof target !== 'number';
  const threshold = isRef ? minWidth : target;
  // number form: measure the main content area (`<main id="main">`, the page's box). Declared before
  // `useElementWidth` so the element is known when its layout effect runs.
  useLayoutEffect(() => {
    if (!isRef) ownRef.current = document.getElementById('main');
  }, [isRef]);
  const width = useElementWidth(isRef ? target : ownRef);
  return useDockedWidth(width, threshold);
}

export function SplitView({ open, onClose, title, detail, children, minWidth = SPLIT_MIN_WIDTH, placeholder, keepPaneFrom, actions, className }: SplitViewProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const paneRef = useRef<HTMLElement>(null);
  const lastOutside = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const width = useElementWidth(rootRef);
  const dockedOrNull = useDockedWidth(width, minWidth);
  const docked = dockedOrNull === true;
  const ready = dockedOrNull !== null;
  const keepOrNull = useDockedWidth(width, keepPaneFrom ?? Number.POSITIVE_INFINITY);
  const pinned = docked && keepOrNull === true && placeholder !== undefined && keepPaneFrom !== undefined;
  const showPane = docked && (open || pinned);
  const titleKey = typeof title === 'string' ? title : null;

  // bring a pane that opens far below the fold into view (never moves the focus). The page is usually not
  // finished yet (the detail loads, the document grows), so the scroll is repeated while things move.
  useEffect(() => {
    if (!open || !docked) return;
    const pane = paneRef.current;
    const root = rootRef.current;
    if (!pane || !root) return;
    if (pane.getBoundingClientRect().top <= window.innerHeight / 3) return;
    return scrollIntoViewWhenStable(root, { block: 'start' });
  }, [open, docked, titleKey]);

  function close() {
    onClose();
    const back = lastOutside.current;
    // the pane unmounts with the focus inside it: put the focus back in the list
    queueMicrotask(() => {
      if (back?.isConnected) back.focus();
      else document.querySelector<HTMLElement>('main, [role="main"]')?.focus();
    });
  }

  return (
    <div
      ref={rootRef}
      className={cx('split-view', showPane && 'has-pane', docked && open && 'has-open-pane', className)}
      onFocusCapture={(e) => {
        const entry = e.target as HTMLElement;
        if (rootRef.current?.contains(entry) && !paneRef.current?.contains(entry)) lastOutside.current = entry;
      }}
    >
      <div className="split-master">{typeof children === 'function' ? children(docked) : children}</div>
      {ready && docked && !open && pinned ? (
        <aside className="split-pane is-placeholder" role="complementary" aria-label={t('Details')}>
          <div className="split-pane-body">{placeholder}</div>
        </aside>
      ) : null}
      {ready && docked && open ? (
        <aside
          ref={paneRef}
          className="split-pane"
          role="complementary"
          aria-labelledby={titleId}
          onKeyDown={(e) => {
            if (e.key === 'Escape' && !e.defaultPrevented) {
              e.stopPropagation();
              close();
            }
          }}
        >
          <div className="split-pane-head">
            <h2 className="split-pane-title" id={titleId}>
              {title}
            </h2>
            <div className="split-pane-actions">
              {actions}
              <IconButton label={t('Close details')} onClick={close}>
                <X size={16} />
              </IconButton>
            </div>
          </div>
          <div className="split-pane-body">{detail}</div>
        </aside>
      ) : null}
      {ready && !docked ? (
        <Drawer open={open} onOpenChange={(o) => (o ? undefined : onClose())} title={title} actions={actions}>
          {detail}
        </Drawer>
      ) : null}
    </div>
  );
}
