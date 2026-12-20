import { describe, expect, it } from 'vitest';
import { chartHeight, readTokenPx } from './charts';

describe('chartHeight', () => {
  it.each([
    ['below 1920 it is the stage 1 height at any width', 220, 1500, false, 220],
    ['unmeasured width', 220, null, true, 220],
    ['narrow chart on a wide screen', 220, 530, true, 220],
    ['800 px wide at 1920', 220, 800, true, 250],
    ['1500 px strip grows to a readable ratio', 220, 1500, true, 469],
    ['growth is capped at 2.2x', 220, 4000, true, 484],
  ])('%s', (_n, base, width, wide, want) => {
    expect(chartHeight(base, width, wide)).toBe(want);
  });
  it('falls back when the type token is not defined (jsdom)', () => {
    expect(readTokenPx('--fs-xs', 11)).toBe(11);
  });
});
