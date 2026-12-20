import { act, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { useIsWide, useMediaQuery } from './useMediaQuery';

/** A matchMedia whose result the test can flip, firing `change` like the browser does. */
function stubMedia(initial: Record<string, boolean>) {
  const state = { ...initial };
  const lists = new Map<string, Set<() => void>>();
  const added = vi.fn();
  const removed = vi.fn();
  vi.stubGlobal('matchMedia', (q: string) => ({
    get matches() {
      return state[q] ?? false;
    },
    media: q,
    addEventListener: (_: string, cb: () => void) => {
      added(q);
      lists.set(q, (lists.get(q) ?? new Set()).add(cb));
    },
    removeEventListener: (_: string, cb: () => void) => {
      removed(q);
      lists.get(q)?.delete(cb);
    },
  }));
  return {
    set(q: string, v: boolean) {
      state[q] = v;
      act(() => lists.get(q)?.forEach((cb) => cb()));
    },
    added,
    removed,
  };
}

function Probe({ q }: { q: string }) {
  return <span>{useMediaQuery(q) ? 'yes' : 'no'}</span>;
}
function WideProbe({ px, fallback }: { px: number; fallback?: boolean }) {
  return <span>{useIsWide(px, fallback) ? 'wide' : 'narrow'}</span>;
}

afterEach(() => vi.unstubAllGlobals());

describe('useMediaQuery', () => {
  it('reports the current match and follows changes live', () => {
    const m = stubMedia({ '(min-width: 1920px)': false });
    render(<Probe q="(min-width: 1920px)" />);
    expect(screen.getByText('no')).toBeInTheDocument();
    m.set('(min-width: 1920px)', true);
    expect(screen.getByText('yes')).toBeInTheDocument();
  });

  it('stops listening on unmount', () => {
    const m = stubMedia({ '(min-width: 1920px)': true });
    const { unmount } = render(<Probe q="(min-width: 1920px)" />);
    expect(m.added).toHaveBeenCalledTimes(1);
    unmount();
    expect(m.removed).toHaveBeenCalledTimes(1);
  });

  it('uses the fallback where matchMedia does not exist (SSR, jsdom)', () => {
    vi.stubGlobal('matchMedia', undefined);
    render(<WideProbe px={1920} />);
    expect(screen.getByText('narrow')).toBeInTheDocument();
    render(<WideProbe px={1920} fallback />);
    expect(screen.getByText('wide')).toBeInTheDocument();
  });

  it('useIsWide asks for a min-width query', () => {
    stubMedia({ '(min-width: 2560px)': true });
    render(<WideProbe px={2560} />);
    expect(screen.getByText('wide')).toBeInTheDocument();
  });

  it('re-subscribes when the query changes', () => {
    const m = stubMedia({ a: true, b: false });
    const { rerender } = render(<Probe q="a" />);
    expect(screen.getByText('yes')).toBeInTheDocument();
    rerender(<Probe q="b" />);
    expect(screen.getByText('no')).toBeInTheDocument();
    expect(m.removed).toHaveBeenCalledWith('a');
  });
});
