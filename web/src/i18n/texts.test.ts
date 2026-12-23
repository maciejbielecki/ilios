// The safety nets of the translation: nothing is missing, nothing is left over, nothing is shown untranslated.

import { describe, expect, it } from 'vitest';
import { AREAS, sentences } from './pl';
import { scanConsole, scanSource } from './scan';

const scan = scanConsole();
const marks = (s: string) => [...new Set(s.match(/\{\w+\}|<\/?\w+\/?>/g) ?? [])].sort().join(' ');
const entries = Object.entries(AREAS).flatMap(([area, dict]) => Object.entries(dict).map(([key, value]) => ({ area, key, value })));
const where = (u: { file: string; line: number }) => `${u.file}:${u.line}`;

describe('Polish texts', () => {
  it('exist for every text of the console', () => {
    const known = new Set(entries.map((e) => e.key));
    const missing = new Map(scan.uses.filter((u) => !known.has(u.key)).reverse().map((u) => [u.key, where(u)])); // the first place of each
    expect([...missing].map(([key, at]) => `${at}  ${key}`)).toEqual([]);
  });

  it('are used, each of them, and stand in one place only', () => {
    const used = new Set(scan.uses.map((u) => u.key));
    expect(entries.filter((e) => !used.has(e.key)).map((e) => `${e.area}: ${e.key}`)).toEqual([]);
    const seen = new Map<string, string>();
    const twice = entries.filter((e) => {
      const before = seen.get(e.key);
      seen.set(e.key, e.area);
      return before !== undefined;
    });
    expect(twice.map((e) => `${e.area}: ${e.key}`)).toEqual([]);
  });

  it('have the placeholders and marks of the English text, and three forms for a count', () => {
    const plural = new Set(scan.uses.filter((u) => u.plural).map((u) => u.key));
    const wrong = entries.filter(({ key, value }) => {
      if (plural.has(key) !== Array.isArray(value)) return true;
      const forms = Array.isArray(value) ? (value as readonly string[]) : [value as string];
      if (Array.isArray(value) && forms.length !== 3) return true;
      // the last of "one|other" and the text after a context
      const english = plural.has(key) ? key.slice(key.indexOf('|') + 1) : key;
      return forms.some((f) => !f.trim() || marks(f) !== marks(english));
    });
    expect(wrong.map((e) => `${e.area}: ${e.key} -> ${JSON.stringify(e.value)}`)).toEqual([]);
  });

  it('for sentences of the server keep the placeholders as well', () => {
    expect(Object.entries(sentences).filter(([en, pl]) => !pl.trim() || marks(en) !== marks(pl))).toEqual([]);
  });
});

describe('the source', () => {
  it('shows no text that was not given to t()', () => {
    expect(scan.findings.map((f) => `${where(f)}  ${f.text}`)).toEqual([]);
  });

  it('gives t() the text itself, so that this test can read it', () => {
    expect(scan.dynamic.map((f) => `${where(f)}  ${f.text}`)).toEqual([]);
  });

  it('is read correctly by the scan', () => {
    const r = scanSource('x.tsx', `const a = <p title="Hidden here">Plain text {t('Known {n}', { n })}<T text="A <b>b</b>." /></p>; const b = tn(n, '{n} a', '{n} b'); const c = tc('button', 'Open'); const d = x === 'Not shown' ? \`\${n} left over\` : t(name);`);
    expect(r.uses.map((u) => u.key)).toEqual(['Known {n}', 'A <b>b</b>.', '{n} a|{n} b', 'button|Open']);
    expect(r.findings.map((f) => f.text)).toEqual(['Hidden here', 'Plain text', '… left over']);
    expect(r.dynamic.map((f) => f.text)).toEqual(['t(name)']);
  });
});
