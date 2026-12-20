// A small structural check for the YAML this UI generates (templates and rules
// drafted from events). The project has no YAML parser dependency; the server
// remains the real validator. This catches the typical slips: tabs, odd
// indentation, unbalanced quotes or brackets, lines that are neither
// `key: value` nor list items, and duplicate keys at one level.

function stripQuoted(line: string): { text: string; balanced: boolean } {
  let out = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i] as string;
    if (quote) {
      if (c === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (c === quote) quote = null;
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s:,[{-]/.test(line[i - 1] as string))) {
      quote = c;
      continue;
    }
    out += c;
  }
  return { text: out, balanced: quote === null };
}

/** Problems found in `yaml` (empty = looks well-formed). */
export function yamlStructureProblems(yaml: string): string[] {
  const problems: string[] = [];
  const keysAt = new Map<number, Set<string>>();
  const lines = yaml.split('\n');
  lines.forEach((raw, i) => {
    const n = i + 1;
    if (raw.includes('\t')) problems.push(`line ${n}: tab character`);
    if (!raw.trim() || raw.trim().startsWith('#')) return;
    const indent = raw.length - raw.trimStart().length;
    if (indent % 2 !== 0) problems.push(`line ${n}: odd indentation`);
    const { text, balanced } = stripQuoted(raw);
    if (!balanced) problems.push(`line ${n}: unbalanced quote`);
    const opens = (text.match(/[[{]/g) ?? []).length;
    const closes = (text.match(/[\]}]/g) ?? []).length;
    if (opens !== closes) problems.push(`line ${n}: unbalanced brackets`);
    const body = text.trim().replace(/^- /, '');
    const isKey = /^[^\s:#][^:#]*:(\s|$)/.test(body) || /^[^\s:#][^:#]*:$/.test(body);
    const isItem = text.trim().startsWith('- ') || text.trim() === '-';
    if (!isKey && !isItem) problems.push(`line ${n}: neither a "key: value" line nor a list item`);
    if (isKey && !text.trim().startsWith('- ')) {
      const key = body.slice(0, body.indexOf(':')).trim();
      // keys deeper than this one are a new mapping
      for (const lvl of [...keysAt.keys()]) if (lvl > indent) keysAt.delete(lvl);
      const set = keysAt.get(indent) ?? new Set<string>();
      if (set.has(key)) problems.push(`line ${n}: duplicate key "${key}"`);
      set.add(key);
      keysAt.set(indent, set);
    } else if (isItem) {
      for (const lvl of [...keysAt.keys()]) if (lvl > indent) keysAt.delete(lvl);
    }
  });
  return problems;
}
