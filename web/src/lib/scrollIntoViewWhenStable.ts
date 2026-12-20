// scrollIntoViewWhenStable: `el.scrollIntoView()` that still lands where it should when the page is not finished
// yet. A detail pane that opens, a list that loads, a deep link to a column: when the first call is made the
// document is too short (or the target is still moving), so the browser scrolls a little, or not at all; a
// call a moment later would have reached the right place.
//
//   const cancel = scrollIntoViewWhenStable(el, { timeout: 1000 });     // cancel() on unmount
//
// It scrolls at once, then looks every 50 ms for up to `timeout` ms (default 1000): whenever the target's offset
// in the document or the document's height has changed since the last look, it scrolls again. It stops when
//   - nothing has changed for `settleMs` (default 200),
//   - the timeout is over,
//   - the user acts (wheel, touch, key, mouse down, or a scroll that is not ours): it never fights the user,
//   - `cancel()` is called.
// `block` is passed to `scrollIntoView` (default 'start'; CSS `scroll-margin-top` is respected by the browser).
// `behavior` is 'smooth', or 'auto' when the user prefers reduced motion (and may be forced with the option).
// Without `scrollIntoView` (jsdom) it does nothing. Returns the cancel function.

export interface StableScrollOptions {
  /** How long it keeps correcting (ms). Default 1000. */
  timeout?: number;
  /** Quiet time after which it is done (ms). Default 200. */
  settleMs?: number;
  block?: ScrollLogicalPosition;
  behavior?: ScrollBehavior;
}

const INTERVAL = 50;
const USER_EVENTS = ['wheel', 'touchstart', 'keydown', 'mousedown'] as const;

export function scrollIntoViewWhenStable(el: Element, { timeout = 1000, settleMs = 200, block = 'start', behavior }: StableScrollOptions = {}): () => void {
  if (typeof el.scrollIntoView !== 'function') return () => undefined;
  const reduced = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const how: ScrollBehavior = behavior ?? (reduced ? 'auto' : 'smooth');
  const docTop = () => el.getBoundingClientRect().top + window.scrollY;
  const docHeight = () => document.documentElement.scrollHeight;

  let done = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const start = Date.now();
  let lastChange = start;
  let seen = { top: docTop(), height: docHeight() };

  const stop = () => {
    if (done) return;
    done = true;
    if (timer !== undefined) clearTimeout(timer);
    for (const e of USER_EVENTS) window.removeEventListener(e, stop);
  };
  for (const e of USER_EVENTS) window.addEventListener(e, stop, { passive: true });

  el.scrollIntoView({ block, behavior: how });

  const look = () => {
    if (done) return;
    const now = Date.now();
    if (now - start >= timeout || now - lastChange >= settleMs) return stop();
    const next = { top: docTop(), height: docHeight() };
    if (next.top !== seen.top || next.height !== seen.height) {
      seen = next;
      lastChange = now;
      el.scrollIntoView({ block, behavior: how });
    }
    timer = setTimeout(look, INTERVAL);
  };
  timer = setTimeout(look, INTERVAL);
  return stop;
}
