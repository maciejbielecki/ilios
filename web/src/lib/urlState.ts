// Filters live in the URL query string so views can be bookmarked/shared.

import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router';

export type UrlState<K extends string> = Record<K, string>;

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
  const update = useCallback(
    (patch: Partial<Record<K, string | null | undefined>>) => {
      setSp(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(patch) as [K, string | null | undefined][]) {
            if (v === null || v === undefined || v === '' || v === defaults[k]) next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: true },
      );
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [setSp],
  );
  return [state, update];
}
