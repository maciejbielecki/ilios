// Good English out of the terse reasons an agent sends. This file works on English only and holds no text of the
// console: the Polish side of `reasons.ts` looks the agent's own sentences up instead (`tServer`).

/** How a command is run when the agent does not say it. */
export const DEFAULT_INTRO = 'as Administrator';

export const IMPERATIVE_RE = /^(?:enable|run|add|remove|install|set|grant|restart|use|turn on|start|open)\b/i;
const NOUN_RE = /^(?:the\s+)?(channel|policy|service|module|driver|feature)\b/i;
export const sentenceCase = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
/** Trailing separators removed, one full stop (or the existing ! / ?) at the end. */
export function endSentence(s: string): string {
  const txt = s.trim().replace(/[\s;,:—-]+$/, '');
  return /[.!?]$/.test(txt) ? txt : `${txt}.`;
}

/** Splits at `sep` outside brackets. */
export function splitTop(s: string, sep = ';'): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of s) {
    if (ch === '(' || ch === '[') depth += 1;
    else if (ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    if (ch === sep && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out.map((x) => x.trim()).filter(Boolean);
}

/** The reason as one capitalised sentence; a fragment ("policy not enabled…") gets the subject in front. */
export function englishSentence(short: string, subject: string | undefined): string {
  let txt = short.trim();
  const pol = /^policy( '[^']*')? not enabled(?::\s*|\s+|$)/i.exec(txt);
  if (pol) {
    const rest = txt.slice(pol[0].length).trim();
    txt = `the policy${pol[1] ?? ''} is not enabled${rest ? (rest.startsWith('(') ? ' ' : ' — ') + rest : ''}`;
  }
  if (/^(?:channel|service|module|driver|feature)\b/.test(txt)) txt = `the ${txt}`;
  if (/^\p{Ll}/u.test(txt)) txt = subject ? `${subject}: ${txt}` : sentenceCase(txt);
  return endSentence(txt);
}

/** The remedy as imperative sentences; with a split-out command they point at it ("Run this command as Administrator, then restart the agent."). */
export function englishAction(remedy: string | undefined, command: string | undefined, intro: string, alt: boolean, reason: string): string | undefined {
  const noun = NOUN_RE.exec(reason)?.[1]?.toLowerCase();
  const how = `this command ${intro}`;
  const parts: string[] = [];
  for (const clause of splitTop(remedy ?? '')) {
    // "the account is an administrator but the process is not elevated: run the agent …" → statement, then instruction
    const m = !IMPERATIVE_RE.test(clause) ? /^(.+?):\s+((?:enable|run|add|remove|install|set|grant|restart|use|turn on|start|open)\b.*)$/i.exec(clause) : null;
    if (m) parts.push(m[1] ?? '', m[2] ?? '');
    else parts.push(clause);
  }
  const out: string[] = [];
  let used = !command;
  for (const part of parts) {
    const verbIt = /^(enable|start|turn on|set|grant|add|remove|install|use|open) it$/i.exec(part);
    const restart = /^restart the agent\b(.*)$/i.exec(part);
    if (!used && /^(?:enable|run|start|turn on|set)$/i.test(part)) {
      out.push(`Run ${how}`); // a bare verb ("enable") whose object is the command
      used = true;
    } else if (!used && restart) {
      out.push(`Run ${how}, then restart the agent${restart[1] ?? ''}`);
      used = true;
    } else if (!used && verbIt) {
      out.push(`${sentenceCase(verbIt[1] ?? '')} the ${noun ?? 'item'} by running ${how}`);
      used = true;
    } else if (!used && IMPERATIVE_RE.test(part)) {
      out.push(alt ? `${sentenceCase(part)}, or run ${how}` : `${sentenceCase(part)} by running ${how}`);
      used = true;
    } else if (verbIt) out.push(`${sentenceCase(verbIt[1] ?? '')} ${noun ? `the ${noun}` : 'it'}`);
    else out.push(sentenceCase(part));
  }
  if (!used) out.unshift(`Run ${how}`);
  return out.length ? out.map(endSentence).join(' ') : undefined;
}
