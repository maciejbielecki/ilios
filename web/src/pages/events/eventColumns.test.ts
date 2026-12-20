import { describe, expect, it } from 'vitest';
import { columnBudget, displayColumns, DOCK_KEY_MIN, DOCK_MIN_WIDTH, fixedAt, KEY_MIN, tierForWidth, viewColumns, viewportTier, WIDE_TIME_EXTRA } from './eventColumns';
import { VIEW_ORDER } from './eventFields';

// Width of the page content for a viewport: viewport − 15px scrollbar − 232px sidebar − the horizontal padding of
// `.content` (22px each side; 28px from 1920px; 36px from 2560px). `.content` has no cap any more (stage 2).
function pageWidth(viewport: number): number {
  const pad = viewport >= 2560 ? 36 : viewport >= 1920 ? 28 : 22;
  return viewport - 15 - 232 - 2 * pad;
}
// the table wrapper: the page minus the 2px panel border
const wrapperWidth = (viewport: number) => pageWidth(viewport) - 2;

// SplitView: from DOCK_MIN_WIDTH (and a 1920px viewport) the pane is clamp(520px, 40%, 960px) plus a 14px gap
function dockedTable(viewport: number): number {
  const w = pageWidth(viewport);
  const pane = Math.min(960, Math.max(520, 0.4 * w));
  return w - 14 - pane - 2;
}

describe('event table width budget', () => {
  it.each(VIEW_ORDER)('%s: the key column keeps at least 420px at every viewport from 1280px to 3500px', (view) => {
    const cols = viewColumns(view);
    const b = columnBudget(cols);
    // exactly one flexible (key) column, everything else has a fixed width
    expect(cols.filter((c) => c.width === undefined)).toHaveLength(1);
    expect(cols.find((c) => c.width === undefined)?.className).toBe('events-grow');
    for (let vw = 1280; vw <= 3500; vw += 1) {
      const fixed = fixedAt(b, viewportTier(vw));
      expect(wrapperWidth(vw) - fixed, `${view} @${vw}`).toBeGreaterThanOrEqual(KEY_MIN);
    }
  });

  it.each(VIEW_ORDER)('%s: beside the docked detail the widest fitting tier still leaves %ipx for the key column', (view) => {
    const b = columnBudget(viewColumns(view));
    for (let vw = 1920; vw <= 3500; vw += 1) {
      if (pageWidth(vw) < DOCK_MIN_WIDTH) continue;
      const table = dockedTable(vw);
      const tier = tierForWidth(b, table, viewportTier(vw), DOCK_KEY_MIN);
      // minus the 15px scrollbar of a virtualised table
      expect(table - 15 - fixedAt(b, tier), `${view} @${vw} (${tier})`).toBeGreaterThanOrEqual(DOCK_KEY_MIN - 20);
    }
  });

  it('shows more tiers as the screen grows: 1920 and 2560 with and without the detail', () => {
    const b = columnBudget(viewColumns('logs'));
    // logs: base 418, lg 140, xl 260, 2xl 150, 3xl 220 (+14 Time growth from 1920)
    expect(fixedAt(b, 'xl')).toBe(818);
    expect(fixedAt(b, '2xl')).toBe(818 + 150 + WIDE_TIME_EXTRA);
    expect(fixedAt(b, '3xl')).toBe(818 + 150 + 220 + WIDE_TIME_EXTRA);
    expect(wrapperWidth(1920) - fixedAt(b, '2xl')).toBe(1615 - 982); // 633 for the message
    expect(wrapperWidth(2560) - fixedAt(b, '3xl')).toBe(2239 - 1202); // 1037
    expect(wrapperWidth(3440) - fixedAt(b, '3xl')).toBe(3119 - 1202); // 1917
    expect(tierForWidth(b, dockedTable(1920), '2xl', DOCK_KEY_MIN)).toBe('lg');
    expect(tierForWidth(b, dockedTable(2560), '3xl', DOCK_KEY_MIN)).toBe('xl');
    expect(tierForWidth(b, dockedTable(3440), '3xl', DOCK_KEY_MIN)).toBe('3xl');
  });

  it('only uses the documented tiers', () => {
    for (const view of VIEW_ORDER) {
      for (const c of viewColumns(view)) expect([undefined, 'lg', 'xl', '2xl', '3xl']).toContain(c.hideBelow);
    }
  });

  it('gives the Host column a real cap of 120px', () => {
    const host = viewColumns('logs').find((c) => c.id === 'host');
    expect(host?.width).toBe(176); // 20 padding + 28 OS icon + 6 gap + 120 host name
  });

  it('keeps the column budgets of stage 1 below 1920px (the new columns are 2xl / 3xl only)', () => {
    const base = Object.fromEntries(VIEW_ORDER.map((v) => [v, columnBudget(viewColumns(v))]));
    for (const v of VIEW_ORDER) expect([base[v]?.base, base[v]?.lg, base[v]?.xl], v).toEqual(
      {
        logs: [418, 140, 260],
        processes: [558, 140, 110],
        network: [418, 140, 300],
        files: [548, 140, 180],
        databases: [558, 110, 190],
        applications: [528, 140, 170],
      }[v],
    );
  });

  it('puts the ×N button in the key column only', () => {
    const cols = displayColumns(viewColumns('logs'), () => {});
    expect(cols.map((c) => c.id)).toEqual(viewColumns('logs').map((c) => c.id));
  });
});
