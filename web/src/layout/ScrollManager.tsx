// Scroll handling for the data router. The page scrolls in the window (the sidebar is sticky), so
// this works on `window`:
//  * PUSH / REPLACE to a different pathname: back to the top;
//  * POP (Back / Forward): the offset the user had at that history entry;
//  * the same pathname with a different query string or hash (filters, `?tab=`): untouched.
// Pages are lazy-loaded, so a restore retries for a moment until the page is tall enough.

import { useEffect, useLayoutEffect, useRef } from 'react';
import { useLocation, useNavigationType } from 'react-router';

const RESTORE_FRAMES = 40;

function restoreTo(y: number): () => void {
  let frame = 0;
  let raf = 0;
  const step = () => {
    window.scrollTo(0, y);
    frame += 1;
    if (Math.abs(window.scrollY - y) > 1 && frame < RESTORE_FRAMES) raf = requestAnimationFrame(step);
  };
  step();
  return () => cancelAnimationFrame(raf);
}

export function ScrollManager() {
  const loc = useLocation();
  const type = useNavigationType();
  const offsets = useRef(new Map<string, number>());
  const lastPath = useRef<string | null>(null);

  useEffect(() => {
    if ('scrollRestoration' in window.history) window.history.scrollRestoration = 'manual';
  }, []);

  // remember the offset of the current history entry; the swap happens in a layout effect so a
  // scroll event caused by the next page's (shorter) content cannot overwrite the previous entry
  useLayoutEffect(() => {
    const key = loc.key;
    const onScroll = () => offsets.current.set(key, window.scrollY);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, [loc.key]);

  useLayoutEffect(() => {
    const previous = lastPath.current;
    lastPath.current = loc.pathname;
    if (previous === null) return; // first render: the browser / initial state decides
    if (type === 'POP') {
      const y = offsets.current.get(loc.key);
      if (y !== undefined) return restoreTo(y);
      if (previous !== loc.pathname) window.scrollTo(0, 0);
      return;
    }
    if (previous !== loc.pathname) window.scrollTo(0, 0);
  }, [loc.key, loc.pathname, type]);

  return null;
}
