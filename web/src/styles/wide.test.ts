// @vitest-environment node
import { describe, expect, it } from 'vitest';

// The test config runs with `css: false`, so the stylesheets are read as text (see contrast.test.ts).
const fsModule = 'node:fs';
const { readFileSync } = (await import(/* @vite-ignore */ fsModule)) as { readFileSync: (url: URL, enc: 'utf8') => string };
const read = (f: string) => readFileSync(new URL(`./${f}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const app = read('app.css');
const diagram = read('diagram.css');

/** Body of the first rule whose selector is exactly `selector`. */
function rule(css: string, selector: string): string {
  const i = css.indexOf(`\n${selector} {`);
  expect(i, `rule ${selector}`).toBeGreaterThan(-1);
  return css.slice(css.indexOf('{', i) + 1, css.indexOf('\n}', i));
}

describe('wide-screen layout (app.css)', () => {
  it('has no cap on .content', () => {
    expect(rule(app, '.content')).not.toMatch(/max-width/);
    expect(app).not.toContain('1720px');
  });

  it('keeps the stage 1 padding and grows it only from 1920 and 2560 px', () => {
    expect(rule(app, '.content')).toContain('padding: 18px 22px 40px');
    expect(app).toMatch(/@media \(min-width: 1920px\) \{[^@]*\.content \{\s*padding-left: 28px;\s*padding-right: 28px;/);
    expect(app).toMatch(/@media \(min-width: 2560px\) \{\s*\.content \{\s*padding-left: 36px;\s*padding-right: 36px;/);
  });

  it('raises the type tokens one step from 1920 px, another from 2560 px, and nowhere else', () => {
    expect(rule(app, ':root')).toMatch(/--fs: 13px;[\s\S]*--fs-sm: 12px;[\s\S]*--fs-xs: 11px;/);
    expect(app).toMatch(/@media \(min-width: 1920px\) \{\s*:root \{\s*--fs: 14px;\s*--fs-sm: 13px;\s*--fs-xs: 12px;/);
    expect(app).toMatch(/@media \(min-width: 2560px\) \{[^@]*:root \{\s*--fs: 15px;\s*--fs-sm: 14px;\s*--fs-xs: 13px;/);
    // the three tokens are declared exactly three times in all: base, 1920, 2560
    expect([...app.matchAll(/^\s*--fs: \d+px;/gm)]).toHaveLength(3);
    expect([...app.matchAll(/^\s*--fs-sm: \d+px;/gm)]).toHaveLength(3);
    expect([...app.matchAll(/^\s*--fs-xs: \d+px;/gm)]).toHaveLength(3);
  });

  it('widens the sidebar to 260 px from 2560 px, keeps the collapsed rail and uses the variable everywhere', () => {
    expect(rule(app, ':root')).toContain('--sidebar-w: 232px;');
    expect(rule(app, ':root')).toContain('--sidebar-w-collapsed: 56px;');
    expect(app).toMatch(/@media \(min-width: 2560px\) \{[^@]*:root \{[^}]*--sidebar-w: 260px;/);
    expect([...app.matchAll(/--sidebar-w:\s*\d+px/g)]).toHaveLength(2);
    expect([...app.matchAll(/--sidebar-w-collapsed:\s*\d+px/g)]).toHaveLength(1);
    // nothing in the stylesheet hard-codes the old width: the shell grid and the drawer read the variable
    expect([...app.matchAll(/\b232px/g)]).toHaveLength(1); // only the :root declaration
    expect(rule(app, '.shell')).toContain('var(--sidebar-w) minmax(0, 1fr)');
    expect(rule(app, '.shell.nav-collapsed')).toContain('var(--sidebar-w-collapsed) minmax(0, 1fr)');
  });

  it('expresses every 10-13 px font size through the tokens', () => {
    const hard = [...app.matchAll(/font-size:\s*(1[0-3](?:\.\d+)?px)/g)].map((m) => m[1]);
    expect(hard).toEqual([]);
  });

  it('adds the 2xl / 3xl hide classes below their breakpoints', () => {
    expect(app).toMatch(/@media \(max-width: 1919px\) \{\s*\.hide-2xl \{\s*display: none;/);
    expect(app).toMatch(/@media \(max-width: 2559px\) \{\s*\.hide-3xl \{\s*display: none;/);
    expect(app).toMatch(/@media \(max-width: 1599px\) \{\s*\.hide-xl/);
    expect(app).toMatch(/@media \(max-width: 1439px\) \{\s*\.hide-lg/);
  });

  it('keeps the stage 1 grid utilities', () => {
    expect(rule(app, '.grid-2')).toContain('repeat(2, minmax(0, 1fr))');
    expect(rule(app, '.split')).toContain('minmax(0, 1fr) 320px');
    expect(rule(app, '.split-wide')).toContain('minmax(0, 1fr) 380px');
  });

  it('defines span utilities for base, 2xl and 3xl, 1..12', () => {
    for (let n = 1; n <= 12; n++) {
      expect(app).toContain(`.col-${n} { --span: ${n}; }`);
      expect(app).toContain(`.col-2xl-${n} { --span-2xl: ${n}; }`);
      expect(app).toContain(`.col-3xl-${n} { --span-3xl: ${n}; }`);
    }
    expect(app).toContain('span var(--span-3xl, var(--span-2xl, var(--span, 12)))');
  });

  it('builds the fluid grid on --min with a 320 px default', () => {
    expect(rule(app, '.grid-fluid')).toContain('repeat(auto-fill, minmax(min(var(--min, 320px), 100%), 1fr))');
  });

  it('centres the reading column and places the aside from 1440 px', () => {
    expect(rule(app, '.page-reading')).toMatch(/minmax\(0, 1080px\)/);
    expect(rule(app, '.page-reading')).toMatch(/justify-content: center/);
    expect(app).toMatch(/@media \(min-width: 1440px\) \{\s*\.page-reading\.has-aside \{\s*grid-template-columns: minmax\(0, 1080px\) 380px;/);
    expect(app).toContain('top: calc(var(--topbar-h) + 14px)');
  });
});

describe('diagram.css', () => {
  it('sizes by container only: no viewport media queries other than reduced motion', () => {
    const queries = [...diagram.matchAll(/@media\s*([^{]+)\{/g)].map((m) => m[1]!.trim());
    expect(queries).toEqual(['(prefers-reduced-motion: no-preference)']);
  });

  it('has no hard-coded font sizes below 14 px and no raw colours', () => {
    expect([...diagram.matchAll(/font-size:\s*(1[0-3](?:\.\d+)?px)/g)]).toEqual([]);
    expect([...diagram.matchAll(/#[0-9a-fA-F]{3,8}\b/g)]).toEqual([]);
    expect([...diagram.matchAll(/\brgb\(|\bhsl\(/g)]).toEqual([]);
  });

  it('keeps sticky elements unstretched (align-items: start on their grids)', () => {
    expect(rule(diagram, '.split-view')).toMatch(/align-items: start/);
    expect(rule(diagram, '.split-pane')).toMatch(/position: sticky/);
  });
});

describe('diagram.css: wide-screen caps and fixes', () => {
  it('caps a pipeline node at 240 px, a column at 360 px and a vertical node at 420 px, in one place', () => {
    const flow = rule(diagram, '.flow');
    expect(flow).toContain('--flow-node-max: 240px');
    expect(flow).toContain('--flow-col-max: 360px');
    expect(flow).toContain('--flow-vertical-max: 420px');
    expect(rule(diagram, '.flow-pipeline > .flow-item')).toMatch(/flex: 1 1 0;[\s\S]*max-width: var\(--flow-node-max\)/);
    expect(rule(diagram, '.flow-pipeline.is-vertical > .flow-item')).toContain('max-width: var(--flow-vertical-max)');
  });

  it('shares the pipeline width between equal nodes: no padding on the last item, a gap per edge', () => {
    expect(diagram).not.toMatch(/\.flow-item:last-child \{\s*padding-right: var\(--arrow-w\)/);
    expect(diagram).not.toContain('--arrow-w');
    expect(rule(diagram, '.flow-pipeline > .flow-item')).toContain('--gap: 28px');
    expect(rule(diagram, '.flow-pipeline > .flow-item.has-arrow-label')).toContain('--gap: 76px');
    expect(rule(diagram, '.flow-pipeline > .flow-item')).toContain('margin-right: var(--gap)');
    expect(rule(diagram, '.flow-pipeline > .flow-item:last-child')).toContain('margin-right: 0');
    // the arrow lives in that margin: it takes no share of the node's width
    expect(rule(diagram, '.flow-arrow')).toMatch(/position: absolute;[\s\S]*left: 100%;[\s\S]*width: var\(--gap\)/);
  });

  it('centres a compact strip, or left-aligns it on request', () => {
    expect(rule(diagram, '.flow-pipeline')).toContain('justify-content: center');
    expect(rule(diagram, '.flow.is-start .flow-pipeline')).toContain('justify-content: flex-start');
    expect(rule(diagram, '.flow-cols')).toContain('justify-content: center');
    expect(rule(diagram, '.flow.is-start .flow-cols')).toContain('justify-content: flex-start');
  });

  it('lets the column gap grow from the 9 % of before, to at most 220 px, before the columns are centred', () => {
    const gap = rule(diagram, '.flow-cols').match(/column-gap: ([^;]+);/)![1]!;
    expect(gap).toBe('clamp(36px, max(9%, calc((100% - var(--cols, 3) * var(--flow-col-max)) / var(--gaps, 2))), 220px)');
    // the arithmetic of that expression, 3 columns of 360:
    const gapAt = (w: number, n: number) => Math.min(220, Math.max(36, Math.max(0.09 * w, (w - n * 360) / Math.max(1, n - 1))));
    expect(gapAt(1500, 3)).toBe(210); // fills 1500 exactly: 3 * 360 + 2 * 210
    expect(3 * 360 + 2 * gapAt(1500, 3)).toBe(1500);
    expect(gapAt(1920, 3)).toBe(220);
    expect(gapAt(3000, 3)).toBe(220);
    expect(gapAt(3000, 3) * 2 + 3 * 360).toBe(1520); // then centred: 740 px on each side
    expect(gapAt(700, 3)).toBeCloseTo(63, 0); // narrow containers keep the 9 % of before
  });

  it('keeps an action link under a vertical node as wide as its text', () => {
    expect(rule(diagram, '.flow-action')).toContain('align-self: flex-start');
  });

  it('makes a highlighted muted edge fully opaque and mutes the line only, not the label', () => {
    expect(diagram).not.toMatch(/\.flow-edge\.is-muted \{\s*opacity/);
    expect(rule(diagram, '.flow-edge.is-muted path')).toMatch(/opacity: 0\.8/);
    expect(rule(diagram, '.flow-edge.is-muted.is-hot path')).toContain('opacity: 1');
    expect(rule(diagram, '.flow-arrow.is-muted svg')).toMatch(/opacity: 0\.8/);
  });

  it('caps a lifecycle step at 240 px and left-aligns the strip', () => {
    expect(rule(diagram, '.lc')).toContain('--lc-step-max: 240px');
    expect(rule(diagram, '.lc-strip')).toContain('max-width: calc(var(--lc-n, 1) * var(--lc-step-max))');
    expect(rule(diagram, '.lc.is-center .lc-strip')).toContain('margin-inline: auto');
    expect(rule(diagram, '.lc-strip')).not.toContain('margin');
  });

  it('puts the lifecycle caret on the current marker: i / n of the strip, plus half a marker', () => {
    const left = rule(diagram, '.lc-strip > .lc-next::before').match(/left: ([^;]+);/)![1]!;
    expect(left).toBe('calc(var(--lc-i, 0) / var(--lc-n, 1) * (100% + 2px) + 5px)');
    // 5 steps in a 1200 px strip (240 each), current = index 2: marker centre at 2 * 240 + 11 = 491 from the strip's left.
    // left is relative to the block's padding box (100% = 1198) and the square is 10 px wide: centre = left + 5 + 1 (border).
    const W = 1200;
    const centre = (2 / 5) * (W - 2 + 2) + 5 + 5 + 1;
    expect(centre).toBe(491);
  });

  it('fills the current marker (a hollow ring is an upcoming one)', () => {
    expect(rule(diagram, '.lc-marker.is-current')).toMatch(/background: var\(--accent-text\)/);
    expect(rule(diagram, '.lc-marker')).toMatch(/background: var\(--panel\)/);
  });

  it('cuts tree labels to one line and starts connectors at the chevron centre and bottom edge', () => {
    const label = rule(diagram, '.tree-label');
    expect(label).toMatch(/white-space: nowrap/);
    expect(label).toMatch(/text-overflow: ellipsis/);
    expect(label).not.toMatch(/overflow-wrap/);
    expect(rule(diagram, '.tree-meta')).toMatch(/text-overflow: ellipsis/);
    // chevron box 20 px: centre 10; a 1 px line at 9.5 px is centred on it
    expect(rule(diagram, '.tree-chev')).toContain('width: var(--tree-chev-w)');
    expect(rule(diagram, '.tree')).toContain('--tree-chev-w: 20px');
    expect(diagram).toMatch(/\.tree-elbow::before \{[^}]*left: 9\.5px;/);
    expect(rule(diagram, '.tree-elbow::after')).toContain('left: 9.5px');
    // the first child's line reaches up to the parent's chevron bottom: (14 - 28) / 2 = -7 px into the parent row
    expect(rule(diagram, '.tree-elbow.first::before')).toContain('top: calc((var(--tree-icon) - var(--tree-row-h)) / 2)');
    expect(rule(diagram, '.tree')).toContain('--tree-row-h: 28px');
    expect(rule(diagram, '.tree')).toContain('--tree-icon: 14px');
    // a leaf: the elbow continues under the empty chevron box, 4 px short of the label
    expect(rule(diagram, '.tree-elbow + .tree-chev:not(.has-kids)::before')).toContain('width: calc(var(--tree-chev-w) - 4px)');
  });

  it('keeps "Got it" under the text, and caps text at the measure with the actions beside it', () => {
    expect(rule(diagram, '.page-guide-foot')).toContain('justify-content: flex-start');
    expect(rule(diagram, '.page-guide-steps')).toContain('max-width: calc(var(--measure) * 1.6)');
    expect(rule(diagram, '.page-guide-body > p')).toContain('max-width: var(--measure)');
    const text = rule(diagram, '.summary-text');
    expect(text).toContain('max-width: var(--measure)');
    expect(text).toContain('flex: 0 1 auto'); // intrinsic width: a short sentence leaves no gap before the actions
    expect(rule(diagram, '.summary-body')).toMatch(/flex-wrap: wrap/);
    expect(rule(diagram, '.summary')).toMatch(/align-items: flex-start/);
    expect(diagram).not.toMatch(/\b1[0-9]0ch\b/);
  });

  it('compact pipeline: 20 px arrows, no icon, status glyph on the corner, two-line sublabel, no mid-word breaks', () => {
    expect(rule(diagram, '.flow-pipeline.is-compact > .flow-item,\n.flow-pipeline.is-compact > .flow-item.has-arrow-label')).toContain('--gap: 20px');
    expect(rule(diagram, '.flow-pipeline.is-compact .flow-node-icon')).toContain('display: none');
    expect(rule(diagram, '.flow-pipeline.is-compact .flow-node-sub')).toContain('-webkit-line-clamp: 2');
    for (const sel of ['.flow-node', '.flow-node-label']) {
      expect(rule(diagram, sel)).toContain('overflow-wrap: normal');
      expect(rule(diagram, sel)).toContain('hyphens: none');
    }
    expect(rule(diagram, '.flow-node-label')).toContain('text-overflow: ellipsis');
    expect(diagram).not.toMatch(/overflow-wrap: anywhere;\s*\}\s*a\.flow-node/);
    // 7 stages, container 820 px: 7 nodes of (820 - 6 * 20) / 7 = 100 px
    expect((820 - 6 * 20) / 7).toBe(100);
  });

  it('compact pipeline keeps the status glyph inside the node box (it used to stick out past the last node)', () => {
    const g = rule(diagram, '.flow-pipeline.is-compact .flow-node-head .tone-glyph');
    expect(g).toMatch(/top: 3px;\s*right: 3px;/);
    expect(g).not.toMatch(/-\d+px/);
    expect(rule(diagram, '.flow-pipeline.is-compact .flow-node:has(.tone-glyph)')).toContain('padding-top: 22px');
    // 22 px reserved above the label: the 16 px glyph at 3 px from the top ends at 19 px
    expect(3 + 16).toBeLessThanOrEqual(22);
  });

  it('failed lifecycle block: a solid error border (>= 3:1) and error text on its tint (>= 4.5:1)', () => {
    const r = rule(diagram, '.lc-next.is-failed');
    expect(r).toContain('border-color: var(--bad)');
    expect(r).toContain('color: var(--bad)');
    expect(r).toContain('background: var(--bad-soft)');
    expect(rule(diagram, '.lc-strip > .lc-next.is-failed::before')).toContain('border-color: var(--bad)');
  });
});

// ------------------------------------------------------------------ non-text contrast (WCAG 1.4.11: 3:1)

const tokensOf = (selector: string): Record<string, string> => {
  const start = app.indexOf(selector);
  const body = app.slice(app.indexOf('{', start) + 1, app.indexOf('\n}', start));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1]!] = m[2]!;
  return out;
};
const channel = (v: number) => {
  const c = v / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
};
const lum = (hex: string) => {
  const n = parseInt(hex.slice(1), 16);
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
};
const ratio = (a: string, b: string) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
};
/** `fg` at `alpha` over `bg` (what opacity: alpha / color-mix(fg alpha%, bg) paint). */
const blend = (fg: string, alpha: number, bg: string) => {
  const f = parseInt(fg.slice(1), 16);
  const b = parseInt(bg.slice(1), 16);
  const mix = (shift: number) => Math.round(((f >> shift) & 255) * alpha + ((b >> shift) & 255) * (1 - alpha));
  return `#${((mix(16) << 16) | (mix(8) << 8) | mix(0)).toString(16).padStart(6, '0')}`;
};
const themes = { light: tokensOf(":root[data-theme='light']"), dark: tokensOf(":root[data-theme='dark']") };
const SURFACES = ['panel', 'panel-2', 'bg'] as const;
const NON_TEXT = 3;
const opacityOf = (selector: string) => Number(rule(diagram, selector).match(/opacity: ([\d.]+)/)![1]);

describe('non-text contrast of the diagram parts (>= 3:1 on panel, panel-2 and bg, both themes)', () => {
  const each = (fn: (t: Record<string, string>, surface: string, name: string) => void) => {
    for (const [name, t] of Object.entries(themes)) for (const s of SURFACES) fn(t, t[s]!, `${name}/${s}`);
  };

  it('reads the tokens it needs', () => {
    for (const t of Object.values(themes)) for (const k of ['panel', 'panel-2', 'bg', 'text-3', 'accent-text', 'good', 'warn', 'bad']) expect(t[k], k).toMatch(/^#/);
  });

  it('lifecycle: the upcoming connector and marker ring use --text-3', () => {
    expect(rule(diagram, '.lc-step::after')).toContain('background: var(--text-3)');
    expect(rule(diagram, '.lc-marker')).toContain('border: 2px solid var(--text-3)');
    each((t, surface, where) => expect(ratio(t['text-3']!, surface), `text-3 on ${where}`).toBeGreaterThanOrEqual(NON_TEXT));
  });

  it('lifecycle: done / current / failed rings and the current fill', () => {
    expect(rule(diagram, '.lc-marker.is-current')).toContain('border-color: var(--accent-text)');
    expect(rule(diagram, '.lc-marker.is-done')).toContain('border-color: var(--good)');
    expect(rule(diagram, '.lc-marker.is-failed')).toContain('border-color: var(--bad)');
    each((t, surface, where) => {
      for (const k of ['accent-text', 'good', 'bad']) expect(ratio(t[k]!, surface), `${k} on ${where}`).toBeGreaterThanOrEqual(NON_TEXT);
    });
    for (const [name, t] of Object.entries(themes)) {
      // the number inside the filled current / done / failed marker is text: 4.5:1
      for (const k of ['accent-text', 'good', 'bad']) expect(ratio(t['panel']!, t[k]!), `number on ${k} (${name})`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('flow edges and arrows: every tone colour at its real opacity (muted 0.8, and never below 0.7)', () => {
    const muted = opacityOf('.flow-edge.is-muted path');
    expect(muted).toBeGreaterThanOrEqual(0.7);
    expect(opacityOf('.flow-arrow.is-muted svg')).toBeGreaterThanOrEqual(0.7);
    expect(opacityOf('.flow-arrow.is-muted svg')).toBe(muted);
    // tone -> colour token, as in the tone rules at the top of diagram.css (neutral and off both use text-3)
    for (const token of ['text-3', 'good', 'warn', 'bad']) {
      each((t, surface, where) => {
        expect(ratio(blend(t[token]!, 1, surface), surface), `${token} on ${where}`).toBeGreaterThanOrEqual(NON_TEXT);
        expect(ratio(blend(t[token]!, muted, surface), surface), `${token} at ${muted} on ${where}`).toBeGreaterThanOrEqual(NON_TEXT);
      });
    }
    expect(rule(diagram, ':is(.flow-edge, .flow-arrow, .flow-marker).tone-neutral')).toContain('--tone: var(--text-3)');
  });

  it('failed lifecycle block: --bad as border on every surface and as text on --bad-soft', () => {
    each((t, surface, where) => expect(ratio(t['bad']!, surface), `bad border on ${where}`).toBeGreaterThanOrEqual(NON_TEXT));
    for (const [name, t] of Object.entries(themes)) {
      expect(ratio(t['bad']!, t['bad-soft']!), `bad text on bad-soft (${name})`).toBeGreaterThanOrEqual(4.5);
      expect(ratio(t['bad']!, t['bad-soft']!), `bad border against its fill (${name})`).toBeGreaterThanOrEqual(NON_TEXT);
    }
  });

  it('tree connector lines: 85 % text-3 over the panel', () => {
    const m = rule(diagram, '.tree').match(/--tree-line: color-mix\(in srgb, var\(--text-3\) (\d+)%, var\(--panel\)\);/);
    expect(m, 'tree line colour').not.toBeNull();
    const pct = Number(m![1]) / 100;
    expect(pct).toBeGreaterThanOrEqual(0.85);
    for (const [name, t] of Object.entries(themes)) {
      const line = blend(t['text-3']!, pct, t['panel']!);
      for (const s of [...SURFACES, 'row-hover', 'row-active'])
        expect(ratio(line, t[s]!), `tree line on ${name}/${s}`).toBeGreaterThanOrEqual(NON_TEXT);
    }
  });
});

describe('text measure, field caps and scroll margins (app.css)', () => {
  it('defines the measure and field tokens in :root', () => {
    const root = rule(app, ':root');
    expect(root).toContain('--measure: 68ch');
    expect(root).toContain('--field-max: 480px');
    expect(root).toContain('--field-max-text: 720px');
  });

  it('caps the page subtitle and the prose of a reading page at the measure, not diagrams or tables', () => {
    expect(rule(app, '.page-subtitle')).toContain('max-width: var(--measure)');
    expect(app).toMatch(/:where\(\.page-reading \.page-main :is\(p, li\):not\(:is\(\.flow, \.lc, \.tree, \.table-wrap, \.summary, \.page-guide-steps\) \*\)\) \{\s*max-width: var\(--measure\);/);
  });

  it('caps inputs and selects at 480 px and textareas at 720 px inside .field, with an opt-out', () => {
    expect(rule(app, '.field:not(.is-wide) > .input:not(.textarea)')).toContain('max-width: var(--field-max)');
    expect(rule(app, '.field:not(.is-wide) > .textarea')).toContain('max-width: var(--field-max-text)');
    // only direct children of .field: no rule caps `.input` anywhere else
    expect([...app.matchAll(/--field-max(?:-text)?\)/g)]).toHaveLength(2);
  });

  it('caps hint, help and caption text at the measure with zero specificity, not in table cells or toolbars', () => {
    expect(app).toContain(':where(.field-hint, p.small.muted, p.muted.small, .lc-caption, .flow + p):not(:is(td, th, .table, .toolbar) *) {\n  max-width: var(--measure);');
  });

  it('sizes the selects of a page header to their content', () => {
    expect(rule(app, '.page-actions .select')).toMatch(/width: auto;\s*min-width: 140px/);
  });

  it('keeps headings and anchors clear of the sticky top bar', () => {
    expect(rule(app, '.content :is(h1, h2, h3, h4, h5, h6, [id])')).toContain('scroll-margin-top: calc(var(--topbar-h) + 16px)');
    expect(rule(app, '.content')).not.toMatch(/scroll-margin/);
    expect(rule(diagram, '.split-view')).toContain('scroll-margin-top: calc(var(--topbar-h) + 14px)');
  });

  it('carries a column cap on a box inside the cell (auto layout ignores max-width on cells)', () => {
    const box = rule(app, '.table .cell-box');
    expect(box).toContain('max-width: calc(var(--col-max, 100000px) - var(--cell-px))');
    expect(box).toContain('min-width: calc(var(--col-min, 0px) - var(--cell-px))');
    expect(box).toMatch(/overflow: hidden;\s*text-overflow: ellipsis/);
    expect(rule(app, '.table .cell-box.is-capped')).toContain('width: max-content');
    expect(rule(app, '.table .cell-box.nowrap')).toContain('white-space: nowrap');
    expect(rule(app, '.table .cell-box:not(.nowrap)')).toContain('overflow-wrap: break-word');
    expect(rule(app, '.table')).toContain('--cell-px: 20px');
  });

  it('shrinks a table with caps to its content, deterministically: doubled classes beat any page `.table` width rule', () => {
    expect(rule(app, '.table.table-shrink.table-shrink')).toMatch(/width: auto;\s*max-width: 100%/);
    // a page `cell-grow` (width: 100%) must not stretch it
    expect(rule(app, '.table.table-shrink td.cell-grow:not(.is-grow)')).toMatch(/width: auto;[\s\S]*max-width: none;[\s\S]*min-width: 0/);
    expect(rule(app, '.table.has-table-max.has-table-max')).toContain('max-width: min(var(--table-max), 100%)');
    // specificity: three classes beat the two of `.events-tbl .table` / `.policies-tbl .table`
    expect('.table.table-shrink.table-shrink'.split('.').length - 1).toBeGreaterThan('.events-tbl .table'.split('.').length - 1);
  });

  it('a grow column: only it moves', () => {
    expect(rule(app, '.table.table-grow.table-grow')).toContain('width: 100%');
    expect(rule(app, '.table.table-grow td.is-grow')).toMatch(/width: 100%;\s*max-width: 0;/);
  });

  it('gives a split with an open pane the height to be scrolled to the top', () => {
    expect(rule(diagram, '.split-view.has-open-pane')).toContain('min-height: calc(100vh - var(--topbar-h) - 14px)');
  });
});
