// jsdom has no layout: this installs a controllable width (`clientWidth`) and a `ResizeObserver` that tests can
// fire, so components that size themselves by their own container can be driven at any width.
//
//   const layout = installLayout(1200);
//   render(<Thing />);
//   layout.setWidth(400);          // fires every observer inside act()
//   layout.restore();              // afterEach

import { act } from '@testing-library/react';
import { vi } from 'vitest';

export interface LayoutHandle {
  setWidth: (px: number) => void;
  restore: () => void;
  /** Number of live observers (to check cleanup). */
  observers: () => number;
}

export function installLayout(initialWidth: number): LayoutHandle {
  let width = initialWidth;
  const live = new Set<{ cb: ResizeObserverCallback }>();
  class FakeRO {
    private rec = { cb: undefined as unknown as ResizeObserverCallback };
    constructor(cb: ResizeObserverCallback) {
      this.rec.cb = cb;
      live.add(this.rec);
    }
    observe() {}
    unobserve() {}
    disconnect() {
      live.delete(this.rec);
    }
  }
  vi.stubGlobal('ResizeObserver', FakeRO);
  const desc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'clientWidth');
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => width });
  return {
    setWidth(px) {
      width = px;
      act(() => {
        [...live].forEach((r) => r.cb([], {} as ResizeObserver));
      });
    },
    restore() {
      vi.unstubAllGlobals();
      if (desc) Object.defineProperty(HTMLElement.prototype, 'clientWidth', desc);
      else delete (HTMLElement.prototype as unknown as Record<string, unknown>).clientWidth;
    },
    observers: () => live.size,
  };
}
