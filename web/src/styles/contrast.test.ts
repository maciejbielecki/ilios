// @vitest-environment node
import { describe, expect, it } from 'vitest';

// The test config runs with `css: false`, which empties CSS imports, so the stylesheet is read as text.
// (A computed specifier keeps the tsconfig, which has no Node types, out of it.)
const fsModule = 'node:fs';
const { readFileSync } = (await import(/* @vite-ignore */ fsModule)) as { readFileSync: (url: URL, enc: 'utf8') => string };
const css = readFileSync(new URL('./app.css', import.meta.url), 'utf8');

/** Custom properties declared by the rule whose selector contains `selector`. */
function tokens(selector: string): Record<string, string> {
  const start = css.indexOf(selector);
  const body = css.slice(css.indexOf('{', start) + 1, css.indexOf('\n}', start));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)) out[m[1]!] = m[2]!;
  return out;
}

const channel = (v: number) => {
  const c = v / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
};
function luminance(hex: string): number {
  const n = parseInt(hex.slice(1), 16);
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
}
function ratio(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const light = tokens(":root[data-theme='light']");
const dark = tokens(":root[data-theme='dark']");
const AA = 4.5;

/** Alpha-blend `fg` (hex) at `alpha` over the opaque `bg` (hex). */
function blend(fg: string, alpha: number, bg: string): string {
  const f = parseInt(fg.slice(1), 16);
  const b = parseInt(bg.slice(1), 16);
  const mix = (shift: number) => Math.round(((f >> shift) & 255) * alpha + ((b >> shift) & 255) * (1 - alpha));
  return `#${((mix(16) << 16) | (mix(8) << 8) | mix(0)).toString(16).padStart(6, '0')}`;
}

describe('colour tokens meet WCAG AA (4.5:1) for text', () => {
  it('light: severity text on its own tint and on the white panel', () => {
    for (const s of ['info', 'low', 'medium', 'high']) {
      expect(ratio(light[`sev-${s}`]!, light[`sev-${s}-bg`]!), `sev-${s}`).toBeGreaterThanOrEqual(AA);
      expect(ratio(light[`sev-${s}`]!, light.panel!), `sev-${s} on panel`).toBeGreaterThanOrEqual(AA);
    }
    expect(ratio(light['sev-critical-fg']!, light['sev-critical-bg']!)).toBeGreaterThanOrEqual(AA);
  });

  it('light: badge text and the accent text token', () => {
    for (const t of ['good', 'warn', 'bad', 'info']) {
      expect(ratio(light[t]!, light[`${t}-soft`]!), t).toBeGreaterThanOrEqual(AA);
    }
    expect(ratio(light['accent-text']!, light['accent-soft']!)).toBeGreaterThanOrEqual(AA);
  });

  it('both themes: faint text (text-3) on every surface', () => {
    for (const theme of [light, dark]) {
      for (const surface of ['panel', 'panel-2', 'panel-3', 'bg', 'muted-soft']) {
        expect(ratio(theme['text-3']!, theme[surface]!), surface).toBeGreaterThanOrEqual(AA);
      }
    }
  });

  it('dark: semantic text on its tint', () => {
    for (const t of ['good', 'warn', 'bad', 'info']) expect(ratio(dark[t]!, dark[`${t}-soft`]!), t).toBeGreaterThanOrEqual(AA);
    for (const s of ['info', 'low', 'medium', 'high']) expect(ratio(dark[`sev-${s}`]!, dark[`sev-${s}-bg`]!), s).toBeGreaterThanOrEqual(AA);
  });

  it('both themes: OS badge text on its real (alpha-blended) tint, on every surface, with margin', () => {
    // the alpha values must match the stylesheet
    expect(css).toMatch(/\.os-windows \{[^}]*var\(--os-windows-tint\) 10%/);
    expect(css).toMatch(/\.os-linux \{[^}]*var\(--os-linux-tint\) 12%/);
    for (const [name, theme] of [['light', light], ['dark', dark]] as const) {
      for (const surface of ['panel', 'panel-2', 'panel-3', 'bg']) {
        const win = ratio(theme['os-windows']!, blend(theme['os-windows-tint']!, 0.1, theme[surface]!));
        const lin = ratio(theme['os-linux']!, blend(theme['os-linux-tint']!, 0.12, theme[surface]!));
        expect(win, `${name} Windows on ${surface}`).toBeGreaterThanOrEqual(4.7);
        expect(lin, `${name} Linux on ${surface}`).toBeGreaterThanOrEqual(4.7);
      }
    }
  });

  it('severities stay distinguishable in the light theme (distinct hue or lightness)', () => {
    const vals = ['info', 'low', 'medium', 'high', 'critical'].map((s) => light[`sev-${s}`]!);
    expect(new Set(vals).size).toBe(5);
  });
});
