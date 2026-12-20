import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { scrollIntoViewWhenStable } from './scrollIntoViewWhenStable';

let top = 900; // the target's offset in the document
let height = 1200; // the document's height
let scrollIntoView: ReturnType<typeof vi.fn>;
let el: HTMLElement;

beforeEach(() => {
  vi.useFakeTimers();
  top = 900;
  height = 1200;
  el = document.createElement('div');
  scrollIntoView = vi.fn();
  el.scrollIntoView = scrollIntoView as unknown as typeof el.scrollIntoView;
  el.getBoundingClientRect = () => ({ top, bottom: top + 10, left: 0, right: 0, width: 0, height: 10, x: 0, y: top, toJSON: () => ({}) }) as DOMRect;
  vi.spyOn(document.documentElement, 'scrollHeight', 'get').mockImplementation(() => height);
  vi.stubGlobal('scrollY', 0);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('scrollIntoViewWhenStable', () => {
  it('scrolls at once, smoothly, to the start', () => {
    scrollIntoViewWhenStable(el);
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    expect(scrollIntoView).toHaveBeenCalledWith({ block: 'start', behavior: 'smooth' });
  });

  it('uses behavior auto under reduced motion, or the option', () => {
    vi.stubGlobal('matchMedia', (q: string) => ({ matches: q.includes('reduce'), media: q }));
    scrollIntoViewWhenStable(el);
    expect(scrollIntoView).toHaveBeenLastCalledWith({ block: 'start', behavior: 'auto' });
    scrollIntoViewWhenStable(el, { behavior: 'smooth', block: 'center' });
    expect(scrollIntoView).toHaveBeenLastCalledWith({ block: 'center', behavior: 'smooth' });
  });

  it('scrolls again while the document grows (the detail loads), then stops once it is quiet', () => {
    scrollIntoViewWhenStable(el);
    vi.advanceTimersByTime(100);
    expect(scrollIntoView).toHaveBeenCalledTimes(1); // nothing moved yet
    height = 2400; // content arrived
    vi.advanceTimersByTime(50);
    expect(scrollIntoView).toHaveBeenCalledTimes(2);
    top = 1000; // the target itself moved
    vi.advanceTimersByTime(50);
    expect(scrollIntoView).toHaveBeenCalledTimes(3);
    vi.advanceTimersByTime(300); // quiet for settleMs: done
    const n = scrollIntoView.mock.calls.length;
    height = 5000;
    vi.advanceTimersByTime(500);
    expect(scrollIntoView).toHaveBeenCalledTimes(n);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('gives up after the timeout even if the page keeps moving', () => {
    scrollIntoViewWhenStable(el, { timeout: 300 });
    for (let i = 0; i < 20; i++) {
      height += 10;
      vi.advanceTimersByTime(50);
    }
    const n = scrollIntoView.mock.calls.length;
    expect(n).toBeLessThanOrEqual(8); // 1 + at most 300 / 50
    height += 100;
    vi.advanceTimersByTime(500);
    expect(scrollIntoView).toHaveBeenCalledTimes(n);
  });

  it.each(['wheel', 'keydown', 'touchstart', 'mousedown'])('stops at once on the user\'s %s and never fights them', (type) => {
    scrollIntoViewWhenStable(el);
    window.dispatchEvent(new Event(type));
    height = 3000;
    vi.advanceTimersByTime(500);
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('can be cancelled, and removes its listeners', () => {
    const remove = vi.spyOn(window, 'removeEventListener');
    const cancel = scrollIntoViewWhenStable(el);
    cancel();
    height = 3000;
    vi.advanceTimersByTime(500);
    expect(scrollIntoView).toHaveBeenCalledTimes(1);
    expect(remove).toHaveBeenCalledWith('wheel', expect.any(Function));
    cancel(); // idempotent
  });

  it('does nothing where there is no scrollIntoView', () => {
    const bare = document.createElement('div');
    (bare as { scrollIntoView?: unknown }).scrollIntoView = undefined;
    expect(() => scrollIntoViewWhenStable(bare)()).not.toThrow();
  });
});
