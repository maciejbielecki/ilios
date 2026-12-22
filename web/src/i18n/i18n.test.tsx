import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { chooseLanguage, language, listAnd, listOr, locale, preferredLanguage, startLanguage, t, tc, tid, tn, tServer } from '.';
import { T, TN } from './T';

const browser = (...languages: string[]) => vi.spyOn(navigator, 'languages', 'get').mockReturnValue(languages);

beforeEach(() => localStorage.clear());
afterEach(() => vi.restoreAllMocks());
afterAll(() => startLanguage('en'));

describe('which language', () => {
  it('follows the browser on the first visit: its first language that the console speaks', () => {
    browser('de-DE', 'pl-PL', 'en-US');
    expect(preferredLanguage()).toBe('pl');
    browser('en-GB', 'pl');
    expect(preferredLanguage()).toBe('en');
    browser('de-DE', 'fr');
    expect(preferredLanguage()).toBe('en');
  });

  it('a choice is remembered and wins over the browser', () => {
    browser('en-US');
    const reload = vi.fn();
    chooseLanguage('pl', reload);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(preferredLanguage()).toBe('pl');
    localStorage.setItem('ilios.language', 'xx');
    expect(preferredLanguage()).toBe('en');
  });

  it('choosing the language that is already shown does nothing', () => {
    const reload = vi.fn();
    chooseLanguage(language(), reload);
    expect(reload).not.toHaveBeenCalled();
  });

  it('marks the document for screen readers and the browser', async () => {
    await startLanguage('pl');
    expect(document.documentElement.lang).toBe('pl');
    await startLanguage('en');
    expect(document.documentElement.lang).toBe('en');
  });
});

describe('English', () => {
  beforeEach(() => startLanguage('en'));

  it('shows the text of the source', () => {
    expect(t('Hello {name}', { name: 'Ana' })).toBe('Hello Ana');
    expect(tc('button', 'Open')).toBe('Open');
    expect([0, 1, 2].map((n) => tn(n, '{n} agent', '{n} agents'))).toEqual(['0 agents', '1 agent', '2 agents']);
    expect(tn(null, '{n} agent', '{n} agents')).toBe('— agents');
    expect(listAnd(['a', 'b', 'c'])).toBe('a, b and c');
    expect(listOr(['a', 'b'])).toBe('a or b');
  });
});

describe('Polish', () => {
  beforeEach(() => startLanguage('pl'));

  it('translates, and shows English where a translation is missing', () => {
    expect(t('Save')).toBe('Zapisz');
    expect(t('A text nobody translated, {name}', { name: 'Ana' })).toBe('A text nobody translated, Ana');
    // no accident with what every object has
    expect(t('constructor')).toBe('constructor');
    expect(tid('toString', 'english')).toBe('english');
  });

  it('uses the form that belongs to the count', () => {
    const days = (n: number | null) => tn(n, '{n} day', '{n} days');
    expect([1, 2, 5, 12, 22, 25, 101].map(days)).toEqual(['1 dzień', '2 dni', '5 dni', '12 dni', '22 dni', '25 dni', '101 dni']);
    const parts = (n: number | null) => tn(n, '{n} part of ILIOS needs your attention.', '{n} parts of ILIOS need your attention.');
    expect([1, 2, 5, 12, 22, 0].map(parts)).toEqual([
      '1 część ILIOS wymaga uwagi.',
      '2 części ILIOS wymagają uwagi.',
      '5 części ILIOS wymaga uwagi.',
      '12 części ILIOS wymaga uwagi.',
      '22 części ILIOS wymagają uwagi.',
      '0 części ILIOS wymaga uwagi.',
    ]);
    expect(parts(null)).toMatch(/^— /);
  });

  it('names ids and sentences of the server, and keeps what it does not know', () => {
    expect(tid('role.admin', 'admin')).toBe('Administrator');
    expect(tid('role.astronaut', 'astronaut')).toBe('astronaut');
    expect(tServer('invalid username or password')).toBe('niepoprawna nazwa użytkownika lub hasło');
    expect(tServer('missing permission rules:write')).toBe('brak uprawnienia rules:write');
    expect(tServer('something new (a.b)')).toBe('something new (a.b)');
  });

  it('writes numbers, sizes, times and lists the Polish way', async () => {
    // the formats are made when the module is loaded, after the language is known
    vi.resetModules();
    await (await import('.')).startLanguage('pl');
    const { formatBytes, formatDuration, formatNumber } = await import('../lib/format');
    expect(locale()).toBe('pl-PL');
    expect(formatNumber(12345.5)).toMatch(/^12\s345,5$/);
    expect(formatBytes(1536)).toBe('1,5 KiB');
    expect(formatDuration(3_660)).toBe('1 godz. 1 min');
    expect(listAnd(['a', 'b', 'c'])).toBe('a, b i c');
    expect(listOr(['a', 'b'])).toBe('a lub b');
  });

  it('keeps links and bold parts inside the sentence', () => {
    render(
      <p data-testid="p">
        <T text="ILIOS {version} · AGPL-3.0-or-later · <a>Source code</a>" values={{ version: '1.0' }} tags={{ a: (c) => <a href="/src">{c}</a> }} />
      </p>,
    );
    expect(screen.getByRole('link', { name: 'Kod źródłowy' })).toHaveAttribute('href', '/src');
    expect(screen.getByTestId('p')).toHaveTextContent('ILIOS 1.0 · AGPL-3.0-or-later · Kod źródłowy');
  });

  it('TN chooses the form and keeps the bold part', () => {
    render(
      <p data-testid="p">
        <TN
          n={3}
          one="<b>{waiting} waiting for approval</b>, {n} manual task to complete."
          other="<b>{waiting} waiting for approval</b>, {n} manual tasks to complete."
          values={{ waiting: 1 }}
          tags={{ b: (c) => <strong>{c}</strong> }}
        />
      </p>,
    );
    expect(screen.getByTestId('p')).toHaveTextContent('Czeka na zatwierdzenie: 1, a 3 zadania ręczne na wykonanie.');
    expect(screen.getByText('Czeka na zatwierdzenie: 1').tagName).toBe('STRONG');
  });
});
