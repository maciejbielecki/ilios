// Filters live in the URL query string so views can be bookmarked/shared.

import { useCallback, useEffect, useMemo, useRef } from 'react';
import { useSearchParams } from 'react-router';

export type UrlState<K extends string> = Record<K, string>;

// The last query string written by any useUrlState instance. react-router applies a location change
// in a transition, so a second update made before the page re-rendered would otherwise start from
// the stale render-time params and overwrite the first one (agent filter lost when the severity is
// changed right after). `from` is the search the writer started from: while the render still shows
// `from`, the write has not landed yet and the next update must build on `next` instead.
let pendingWrite: { from: string; next: string; at: number } | null = null;
const PENDING_MS = 500;

/** Test hook: forget the shared pending write. */
export function resetUrlStatePending(): void {
  pendingWrite = null;
}

/**
 * Read/write a fixed set of query-string keys. Missing keys fall back to
 * `defaults`; values equal to their default are removed from the URL.
 */
export function useUrlState<K extends string>(defaults: Record<K, string>): [UrlState<K>, (patch: Partial<Record<K, string | null | undefined>>) => void] {
  const [sp, setSp] = useSearchParams();
  const keys = Object.keys(defaults) as K[];
  const state = useMemo(() => {
    const out = {} as Record<K, string>;
    for (const k of keys) out[k] = sp.get(k) ?? defaults[k];
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sp]);
  // always the params of the latest render (the callback below must stay stable)
  const rendered = useRef(sp);
  rendered.current = sp;
  // the write has landed: nothing is pending any more
  if (pendingWrite && sp.toString() === pendingWrite.next) pendingWrite = null;
  // a page that goes away takes its unlanded write with it
  useEffect(() => () => void (pendingWrite = null), []);
  const setSpRef = useRef(setSp);
  setSpRef.current = setSp;
  const update = useCallback(
    (patch: Partial<Record<K, string | null | undefined>>) => {
      const shown = rendered.current.toString();
      const now = Date.now();
      const base = pendingWrite && now - pendingWrite.at < PENDING_MS && pendingWrite.from === shown ? pendingWrite.next : shown;
      const next = new URLSearchParams(base);
      for (const [k, v] of Object.entries(patch) as [K, string | null | undefined][]) {
        if (v === null || v === undefined || v === '' || v === defaults[k]) next.delete(k);
        else next.set(k, v);
      }
      pendingWrite = { from: shown, next: next.toString(), at: now };
      setSpRef.current(next, { replace: true });
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  return [state, update];
}
