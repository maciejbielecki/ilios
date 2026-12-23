// The two languages of the console. English stays in the source and is the key of its translation:
//
//   t('Close incident')                                  a text
//   t('Rule {name} is on.', { name })                    with values
//   tn(n, '{n} agent', '{n} agents')                     a count: Polish has three forms
//   tc('button', 'Open')                                 one English word, two Polish ones
//   <T text="Read <a>the guide</a>." tags={...} />       links and bold parts (`T.tsx`)
//
// The language is decided once, before any page module is loaded (`main.tsx`), and stays the same
// until the page is reloaded. That is why `t` is a plain function: it works in tables at the top of a
// file as well as in components. A text without a translation is shown in English.
// docs/development/TRANSLATION.md has the rules and the glossary.

export type Language = 'en' | 'pl';

export const LANGUAGES: { id: Language; name: string }[] = [
  { id: 'en', name: 'English' },
  { id: 'pl', name: 'Polski' },
];

/** A Polish text, or the three forms for a count: 1 (jeden), 2–4 (kilka), 5 and more (wiele). */
export type Entry = string | readonly [one: string, few: string, many: string];
export type Dictionary = Record<string, Entry>;
export type Values = Record<string, string | number>;

const KEY = 'ilios.language';

let current: Language = 'en';
let texts: Dictionary = {};
let codes: Dictionary = {};
let sentences: [RegExp, string, string[]][] = [];

export function language(): Language {
  return current;
}

/** The locale for dates, numbers and sorting. English keeps the regional habits of an English browser. */
export function locale(): string {
  if (current === 'pl') return 'pl-PL';
  return browserLanguages().find((l) => /^en\b/i.test(l)) ?? 'en-GB';
}

function browserLanguages(): readonly string[] {
  if (typeof navigator === 'undefined') return [];
  return navigator.languages?.length ? navigator.languages : [navigator.language ?? ''];
}

/** What the person chose here before, otherwise the first language of the browser that the console speaks. */
export function preferredLanguage(): Language {
  try {
    const chosen = localStorage.getItem(KEY);
    if (chosen === 'en' || chosen === 'pl') return chosen;
  } catch {
    // no storage: follow the browser
  }
  const known = browserLanguages().map((l) => l.slice(0, 2).toLowerCase()).find((l) => l === 'en' || l === 'pl');
  return known === 'pl' ? 'pl' : 'en';
}

/** Loads the language and marks the document with it. Call it before any module that shows text is loaded. */
export async function startLanguage(wanted: Language = preferredLanguage()): Promise<void> {
  if (wanted === 'pl') {
    try {
      const pl = await import('./pl');
      texts = pl.texts;
      codes = pl.codes;
      sentences = Object.entries(pl.sentences as Record<string, string>).map(([en, translated]) => pattern(en, translated));
      current = 'pl';
    } catch {
      // the file could not be loaded: the console works in English
      current = 'en';
    }
  } else {
    texts = {};
    codes = {};
    sentences = [];
    current = 'en';
  }
  document.documentElement.lang = current;
}

/** Remembers the choice and loads the page again: tables built at load time then speak the new language too. */
export function chooseLanguage(next: Language, reload: () => void = () => window.location.reload()): void {
  if (next === current) return;
  try {
    localStorage.setItem(KEY, next);
  } catch {
    return; // without storage the choice would be lost by the reload
  }
  reload();
}

function fill(text: string, values?: Values): string {
  if (!values) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in values ? String(values[name]) : whole));
}

/** The text in the language of the console; `{name}` is replaced by the value of that name. */
export function t(text: string, values?: Values): string {
  const translated = texts[text];
  return fill(typeof translated === 'string' && translated ? translated : text, values);
}

/** A text whose English word needs different translations: `context` says where it stands. */
export function tc(context: string, text: string, values?: Values): string {
  const translated = texts[`${context}|${text}`];
  return fill(typeof translated === 'string' && translated ? translated : text, values);
}

/** Polish: 1 agent, 2 agenty, 5 agentów, 22 agenty. Fractions take the form of "few" ("1,5 dnia" is rare enough). */
const POLISH_FORM: Record<string, 0 | 1 | 2> = { one: 0, few: 1, many: 2, other: 1 };

/** A text with a count. `{n}` is the count, written the way the language writes numbers; unknown counts show a dash. */
export function tn(n: number | null | undefined, one: string, other: string, values?: Values): string {
  const known = typeof n === 'number' && Number.isFinite(n);
  const all = { n: known ? new Intl.NumberFormat(locale()).format(n) : '—', ...values };
  const translated = texts[`${one}|${other}`];
  if (Array.isArray(translated)) {
    const form = known ? POLISH_FORM[new Intl.PluralRules('pl').select(n)]! : 2;
    const text = translated[form] as string;
    if (text) return fill(text, all);
  }
  return fill(n === 1 ? one : other, all);
}

/** A name or an explanation for an id that comes from the server (`state.offline`); `english` when there is none. */
export function tid(id: string, english: string): string {
  const translated = codes[id];
  return typeof translated === 'string' && translated ? translated : english;
}

function pattern(en: string, translated: string): [RegExp, string, string[]] {
  const names: string[] = [];
  const source = en
    .split(/(\{\w+\})/)
    .map((part) => {
      if (!/^\{\w+\}$/.test(part)) return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      names.push(part.slice(1, -1));
      return '([\\s\\S]+?)';
    })
    .join('');
  return [new RegExp(`^${source}$`), translated, names];
}

/**
 * A whole sentence written by the server, for example why it refused a request; unchanged when it is not known.
 * `{why}` stands for another sentence of the server or an agent and is translated as well.
 */
export function tServer(sentence: string): string {
  for (const [re, translated, names] of sentences) {
    const m = re.exec(sentence);
    if (m) return fill(translated, Object.fromEntries(names.map((name, i) => [name, name === 'why' ? tServer(m[i + 1]!) : m[i + 1]!])));
  }
  return sentence;
}

/** "a, b and c" / "a, b i c". */
export function listAnd(items: readonly string[]): string {
  return new Intl.ListFormat(current === 'pl' ? 'pl' : 'en-GB', { type: 'conjunction' }).format(items);
}

/** "a, b or c" / "a, b lub c". */
export function listOr(items: readonly string[]): string {
  return new Intl.ListFormat(current === 'pl' ? 'pl' : 'en-GB', { type: 'disjunction' }).format(items);
}
