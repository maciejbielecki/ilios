import { describe, expect, it } from 'vitest';
import { columnBudget, KEY_MIN, viewColumns } from './eventColumns';
import { VIEW_ORDER } from './eventFields';

// Content width of the events table wrapper for a viewport: viewport − 15px scrollbar − 232px sidebar,
// at most 1720px (`.content` max-width), − 44px page padding − 2px panel border, and from 1900px
// also − 300px facet rail − 14px gap.
function wrapperWidth(viewport: number): number {
  const page = Math.min(viewport - 15 - 232, 1720);
  return page - 44 - 2 - (viewport >= 1900 ? 314 : 0);
}

describe('event table width budget', () => {
  it.each(VIEW_ORDER)('%s: the key column keeps at least 420px at every viewport from 1280px', (view) => {
    const cols = viewColumns(view);
    const b = columnBudget(cols);
    // exactly one flexible (key) column, everything else has a fixed width
    expect(cols.filter((c) => c.width === undefined)).toHaveLength(1);
    expect(cols.find((c) => c.width === undefined)?.className).toBe('events-grow');
    for (let vw = 1280; vw <= 2600; vw += 1) {
      const fixed = b.base + (vw >= 1440 ? b.lg : 0) + (vw >= 1600 ? b.xl : 0);
      expect(wrapperWidth(vw) - fixed, `${view} @${vw}`).toBeGreaterThanOrEqual(KEY_MIN);
    }
  });

  it('only uses the lg / xl tiers (shown from 1440px / 1600px)', () => {
    for (const view of VIEW_ORDER) {
      for (const c of viewColumns(view)) expect([undefined, 'lg', 'xl']).toContain(c.hideBelow);
    }
  });

  it('gives the Host column a real cap of 120px', () => {
    const host = viewColumns('logs').find((c) => c.id === 'host');
    expect(host?.width).toBe(176); // 20 padding + 28 OS icon + 6 gap + 120 host name
  });
});
