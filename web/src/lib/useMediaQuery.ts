// Live media-query hooks (`matchMedia`), safe where `matchMedia` is missing (SSR, jsdom): they report `fallback`.
//
//   const wide = useIsWide(1920);                         // viewport >= 1920 px
//   const reduced = useMediaQuery('(prefers-reduced-motion: reduce)');
//   const dark = useMediaQuery('(prefers-color-scheme: dark)', false);
//
// Both are viewport queries. For the width of a *pane* (a panel, the split view) use `useElementWidth`
// from `./useElementWidth`: a pane's width is not the viewport's.

import { useCallback, useSyncExternalStore } from 'react';

function getMql(query: string): MediaQueryList | null {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return null;
  return window.matchMedia(query);
}

/** Whether `query` matches now, re-rendering when it changes. `fallback` applies on the server and without `matchMedia`. */
export function useMediaQuery(query: string, fallback = false): boolean {
  const subscribe = useCallback(
    (notify: () => void) => {
      const mql = getMql(query);
      if (!mql) return () => undefined;
      if (typeof mql.addEventListener === 'function') {
        mql.addEventListener('change', notify);
        return () => mql.removeEventListener('change', notify);
      }
      // Safari < 14
      mql.addListener(notify);
      return () => mql.removeListener(notify);
    },
    [query],
  );
  const getSnapshot = useCallback(() => getMql(query)?.matches ?? fallback, [query, fallback]);
  return useSyncExternalStore(subscribe, getSnapshot, () => fallback);
}

/** Viewport at least `minPx` wide (`(min-width: …px)`). */
export function useIsWide(minPx: number, fallback = false): boolean {
  return useMediaQuery(`(min-width: ${minPx}px)`, fallback);
}
