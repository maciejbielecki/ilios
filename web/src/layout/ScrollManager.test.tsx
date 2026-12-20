import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, render } from '@testing-library/react';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { ScrollManager } from './ScrollManager';

let y = 0;
let scrollTo: ReturnType<typeof vi.fn>;

beforeEach(() => {
  y = 0;
  scrollTo = vi.fn((_x: number, ny: number) => {
    y = ny;
  });
  vi.stubGlobal('scrollTo', scrollTo);
  Object.defineProperty(window, 'scrollY', { configurable: true, get: () => y });
});
afterEach(() => vi.unstubAllGlobals());

function setup() {
  const router = createMemoryRouter([{ path: '*', element: <ScrollManager /> }], { initialEntries: ['/events'] });
  render(<RouterProvider router={router} />);
  return router;
}
const scrollPage = (to: number) => {
  y = to;
  window.dispatchEvent(new Event('scroll'));
};

describe('ScrollManager', () => {
  it('resets to the top when navigating to a different page', async () => {
    const router = setup();
    scrollPage(800);
    await act(() => router.navigate('/rules'));
    expect(scrollTo).toHaveBeenLastCalledWith(0, 0);
    expect(y).toBe(0);
  });

  it('does not reset when only the query string changes', async () => {
    const router = setup();
    scrollPage(800);
    await act(() => router.navigate('/events?severity=high'));
    await act(() => router.navigate('/events?tab=x', { replace: true }));
    expect(scrollTo).not.toHaveBeenCalled();
    expect(y).toBe(800);
  });

  it('restores the earlier offset on Back and Forward', async () => {
    const router = setup();
    scrollPage(800);
    await act(() => router.navigate('/rules'));
    scrollPage(120);
    await act(() => router.navigate(-1));
    expect(y).toBe(800);
    await act(() => router.navigate(1));
    expect(y).toBe(120);
  });

  it('does not restore on a new visit to a page seen before', async () => {
    const router = setup();
    scrollPage(800);
    await act(() => router.navigate('/rules'));
    await act(() => router.navigate('/events'));
    expect(y).toBe(0);
  });
});
