import { afterEach, describe, expect, it, vi } from 'vitest';
import { getThemePref, initTheme, setThemePref } from './theme';

/** A matchMedia whose preference the test can flip, firing `change` like the browser does. */
function fakeMedia(initialDark: boolean) {
  let dark = initialDark;
  const handlers = new Set<() => void>();
  vi.stubGlobal('matchMedia', (q: string) => ({
    get matches() { return dark; },
    media: q,
    addEventListener: (_: string, h: () => void) => handlers.add(h),
    removeEventListener: (_: string, h: () => void) => handlers.delete(h),
  }));
  return { set(v: boolean) { dark = v; handlers.forEach((h) => h()); }, count: () => handlers.size };
}

describe('theme "system" follows the OS live', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  it('re-applies data-theme when prefers-color-scheme changes while the mode is system', () => {
    const os = fakeMedia(false);
    initTheme();
    expect(getThemePref()).toBe('system');
    expect(document.documentElement.dataset.theme).toBe('light');
    os.set(true);
    expect(document.documentElement.dataset.theme).toBe('dark');
    os.set(false);
    expect(document.documentElement.dataset.theme).toBe('light');
  });

  it('ignores OS changes once light or dark is chosen explicitly', () => {
    const os = fakeMedia(false);
    initTheme();
    setThemePref('light');
    os.set(true);
    expect(document.documentElement.dataset.theme).toBe('light');
    setThemePref('system');
    expect(document.documentElement.dataset.theme).toBe('dark');
  });
});
