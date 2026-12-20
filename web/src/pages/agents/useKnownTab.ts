import { useEffect } from 'react';

/**
 * An unknown `?tab=` value falls back to the first tab and the URL is rewritten (replace, not push), so the page
 * never shows a tab list with nothing selected. Returns the tab to show.
 */
export function useKnownTab(value: string, known: readonly string[], set: (tab: string) => void): string {
  const ok = known.includes(value);
  const first = known[0] as string;
  useEffect(() => {
    if (!ok) set(first);
  }, [ok, first, set]);
  return ok ? value : first;
}
