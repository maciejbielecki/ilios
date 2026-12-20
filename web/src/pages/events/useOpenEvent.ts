// The open event lives in the URL (`?event=<id>`) and takes part in browser history like a page would:
//  - opening one from "nothing open" PUSHES an entry, so Back closes it;
//  - switching to another event (row click, arrow keys) REPLACES that entry, so Back does not walk through every row;
//  - closing (button, Escape) goes Back when the entry was pushed by opening, otherwise just drops the parameter
//    with a replace: no dead entry is left behind either way.
// `useUrlState` always replaces, so this parameter is handled with the router's own API; the other filters keep
// going through `useUrlState` (it preserves keys it does not know).

import { useCallback, useRef } from 'react';
import { useLocation, useNavigate } from 'react-router';

const PARAM = 'event';

interface PushedState {
  evPushed?: string;
}

export function useOpenEvent(): { id: string; open: (id: string) => void; close: () => void } {
  const location = useLocation();
  const navigate = useNavigate();
  const loc = useRef(location);
  loc.current = location;
  const id = new URLSearchParams(location.search).get(PARAM) ?? '';

  const open = useCallback(
    (next: string) => {
      const cur = loc.current;
      const sp = new URLSearchParams(cur.search);
      const had = sp.get(PARAM);
      if (had === next) return;
      sp.set(PARAM, next);
      const search = `?${sp.toString()}`;
      if (had) navigate({ pathname: cur.pathname, search, hash: cur.hash }, { replace: true, state: cur.state });
      else navigate({ pathname: cur.pathname, search, hash: cur.hash }, { state: { ...(cur.state as object | null), evPushed: next } satisfies PushedState });
    },
    [navigate],
  );

  const close = useCallback(() => {
    const cur = loc.current;
    const sp = new URLSearchParams(cur.search);
    if (!sp.get(PARAM)) return;
    if ((cur.state as PushedState | null)?.evPushed) {
      navigate(-1);
      return;
    }
    sp.delete(PARAM);
    const search = sp.toString();
    navigate({ pathname: cur.pathname, search: search ? `?${search}` : '', hash: cur.hash }, { replace: true });
  }, [navigate]);

  return { id, open, close };
}
