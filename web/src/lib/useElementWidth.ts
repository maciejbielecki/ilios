// Container-width hooks: components that sit in panes of very different widths (a diagram in a 360 px
// column, in a docked split pane, full width) size themselves by their own box, never by the viewport.
//
//   const ref = useRef<HTMLDivElement>(null);
//   const width = useElementWidth(ref);                    // null until measured, then the content-box width
//   const narrow = useNarrow(ref, 560);                     // hysteresis: flips to wide at 560 + 24
//   const [setRef, w] = useMeasuredWidth();                 // callback-ref variant: <div ref={setRef}>
//
// Measured with a ResizeObserver (a one-off measurement without one, e.g. jsdom, where the width is 0).
// The first measurement is taken in a layout effect, i.e. before the first paint.

import { useCallback, useLayoutEffect, useRef, useState, type RefObject } from 'react';

/** Width in px of the element's box (border box without the scrollbar is not needed: `clientWidth` less padding). */
export function measureWidth(el: HTMLElement): number {
  const cs = typeof getComputedStyle === 'function' ? getComputedStyle(el) : null;
  const pad = cs ? (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0) : 0;
  const w = el.clientWidth || el.getBoundingClientRect().width;
  return Math.max(0, Math.round(w - pad));
}

/** Starts measuring `el` (now, and with a ResizeObserver); returns the stop function. */
function observe(el: HTMLElement, setWidth: (w: number) => void): () => void {
  const update = () => setWidth(measureWidth(el));
  update();
  if (typeof ResizeObserver === 'undefined') return () => undefined;
  const ro = new ResizeObserver(update);
  ro.observe(el);
  return () => ro.disconnect();
}

/**
 * The element's content width (px), `null` until it has been measured (and again while the ref is empty).
 * Updates live, and follows the element: if `ref.current` appears after the first render (a list inside a
 * loading wrapper) or is replaced by another element, the observer moves to it. That is checked on every commit
 * with one reference comparison.
 */
export function useElementWidth(ref: RefObject<HTMLElement | null>): number | null {
  const [width, setWidth] = useState<number | null>(null);
  const attached = useRef<{ el: HTMLElement | null; stop: (() => void) | null }>({ el: null, stop: null });
  const report = useCallback((w: number | null) => setWidth((prev) => (prev === w ? prev : w)), []);
  // no dependency list on purpose: a ref's element can change without any state or prop of this hook changing
  useLayoutEffect(() => {
    const el = ref.current;
    const cur = attached.current;
    if (el === cur.el) return;
    cur.stop?.();
    cur.el = el;
    cur.stop = el ? observe(el, report) : null;
    if (!el) report(null);
  });
  useLayoutEffect(
    () => () => {
      attached.current.stop?.();
      attached.current = { el: null, stop: null };
    },
    [],
  );
  return width;
}

/**
 * Callback-ref variant: `const [ref, width] = useMeasuredWidth(); <div ref={ref}>`. It re-measures whenever React
 * attaches the ref to a different element (or detaches it), so it needs no commit-time check.
 */
export function useMeasuredWidth<T extends HTMLElement = HTMLElement>(): [(el: T | null) => void, number | null] {
  const [el, setEl] = useState<T | null>(null);
  const [width, setWidth] = useState<number | null>(null);
  useLayoutEffect(() => {
    if (!el) {
      setWidth((prev) => (prev === null ? prev : null));
      return;
    }
    return observe(el, (w) => setWidth((prev) => (prev === w ? prev : w)));
  }, [el]);
  return [setEl, width];
}

/**
 * True while the element is narrower than `threshold` px. Switching back to "wide" needs `threshold + hysteresis`
 * px: the narrow layout is usually taller, which can add a page scrollbar and so take a few px from the width;
 * without a margin the layout could flip back and forth around the threshold. Unmeasured → `false` (wide).
 */
export function useNarrow(ref: RefObject<HTMLElement | null>, threshold: number, hysteresis = 24): boolean {
  const width = useElementWidth(ref);
  const [narrow, setNarrow] = useState(false);
  // derived during render (no extra paint with the wrong layout): the documented "adjust state while rendering" pattern
  const next = width === null ? false : narrow ? width < threshold + hysteresis : width < threshold;
  if (next !== narrow) setNarrow(next);
  return next;
}
