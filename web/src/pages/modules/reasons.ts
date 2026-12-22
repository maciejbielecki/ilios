// Turns the technical reason an agent reports for a capability into a short sentence, a remedy and a command.

import type { Capability } from '../../api/types';
import { humanize } from '../../lib/format';

/**
 * What a capability's status means for the administrator, decided from what the agent reports (`Capability`
 * in ilios-core): the status and the structured `requires_privilege` flag first, the detail text only as a
 * fallback for `unavailable`.
 * * `problem` (orange): the capability cannot do its job on this host for a reason an administrator can fix:
 *   `unavailable` with the privilege flag (access denied to the whole source, a disabled log channel, a
 *   missing audit policy) or with a text naming a denied, disabled, missing or stopped prerequisite;
 * * `limit` (muted, "Works, with limits"): every `limited` capability (partial coverage: "N of M need
 *   elevation", "readable for N of M", unreadable paths, polling and other fidelity limits), and every
 *   `unavailable` one that is by design (the platform lacks the feature, switched off in the settings,
 *   nothing configured to watch, optional component such as Sysmon absent);
 * * `none`: `supported` and `not_implemented` (a documented gap) say nothing about this host.
 */
export type CapabilityImpact = 'problem' | 'limit' | 'none';

/** An explicit denial or missing privilege in the text. */
const DENIAL_RE = /privilege|permission|denied|access is|unreadable|not readable|administrator|elevat|\broot\b|sudo|odmowa/i;

const BY_DESIGN_RE =
  /\bhas no\b|does not have|not supported|not available on|no such|by design|disabled by (?:settings|configuration)|\bpolling\b|fall(?:s|ing)? ?back|reduced fidelity|only file attributes|no exec bit|\boptional\b|not implemented|no [\w ]*configured|none of the configured|no file matches|no check of this type|no network interfaces|no mounted disks|reported no\b|sysmon is not installed/i;

const FIXABLE_RE = /not enabled|is disabled|turned off|not installed|not running|missing|dependency|probe failed|failed to/i;
export function capabilityImpact(c: Pick<Capability, 'status' | 'detail' | 'mechanism' | 'requires_privilege'>): CapabilityImpact {
  if (c.status === 'not_implemented' || c.status === 'supported') return 'none';
  if (c.status === 'limited') return 'limit';
  if (c.requires_privilege) return 'problem';
  const d = c.detail ?? '';
  // a fidelity limit that stays even when everything is allowed
  if (/stay unreadable/i.test(d)) return 'limit';
  if (c.mechanism === 'polling' || /^\s*polling\b/i.test(d)) return /unreadable|not readable|denied|access is/i.test(d) ? 'problem' : 'limit';
  if (DENIAL_RE.test(d)) return 'problem';
  if (BY_DESIGN_RE.test(d)) return 'limit';
  return FIXABLE_RE.test(d) ? 'problem' : 'limit';
}

/** The hint shown with a limit that more privileges would lift. */
export const ELEVATION_HINT = 'Run the agent elevated for full coverage';

/**
 * Whether more privileges would widen what a limited capability covers: the structured flag first, else a
 * text that names elevation or unreadable sources. A polling note mentions "with or without elevation" and
 * Administrator only as optional upgrades, and what stays unreadable even elevated needs no hint.
 */
export function wantsElevation(c: Pick<Capability, 'detail' | 'mechanism' | 'requires_privilege'>): boolean {
  if (c.requires_privilege) return true;
  const d = c.detail ?? '';
  if (/stay unreadable/i.test(d) || c.mechanism === 'polling' || /^\s*polling\b/i.test(d)) return false;
  return DENIAL_RE.test(d);
}

/** Abbreviations whose dot never ends a sentence. */
const ABBREV_RE = /^(?:e\.g|i\.e|vs|cf|approx|incl|resp|viz|ca|no|nr|ex)\.$/i;

/**
 * The end of the first sentence of `s` (index after its closing mark), or -1 when it has one sentence only.
 * A sentence ends at ". ", "! " or "? " followed by a capital letter, a bracket or a dash (or at the end of the
 * text), never inside brackets, after an abbreviation (e.g., i.e., vs.) or a one-letter initial, and never at a
 * dot inside a path, file name, version number or command ("C:\a\b.txt", "v1.2.3", "a.b c").
 */
function sentenceEnd(s: string): number {
  let depth = 0;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === '(' || ch === '[') depth += 1;
    else if (ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    else if ((ch === '.' || ch === '!' || ch === '?') && depth === 0) {
      const next = s[i + 1];
      if (next !== undefined && !/\s/.test(next)) continue; // dot inside a word, path, number or command
      const after = s.slice(i + 1).trimStart();
      if (after === '') return -1;
      if (!/^[\p{Lu}("“—–]/u.test(after)) continue; // the sentence goes on in lower case or with a digit or a path
      const token = s.slice(0, i + 1).split(/[\s(]/).pop() ?? '';
      if (ABBREV_RE.test(token) || /^\p{L}\.$/u.test(token)) continue;
      return i + 1;
    }
  }
  return -1;
}

/** The first sentence of `s`, cut at a word boundary with "…" when longer than `max`. */
export function firstSentence(s: string, max = 200): string {
  const t = s.trim().replace(/\s+/g, ' ');
  const end = sentenceEnd(t);
  const one = end > 0 ? t.slice(0, end) : t;
  if (one.length <= max) return one;
  const cut = one.slice(0, max - 1);
  const sp = cut.lastIndexOf(' ');
  return `${(sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s,;:]+$/, '')}…`;
}

/** What a capability's reason says, split into the part for a one-line cell and the part that needs room. */
export interface Reason {
  /** A short plain-English reason for the catalog line (no command, no raw OS text). */
  short: string;
  /** The text the agent sent, unchanged. */
  full: string;
  /** A command to run, when the text carries one. */
  command?: string;
  /** What to do, in words (without the command). */
  remedy?: string;
  /** True when the text held an operating-system error (possibly in the host's language) that `short` replaces. */
  osError: boolean;
  /** `short` as one complete sentence with a subject ("Module logging: the policy is not enabled (no 4103 events).") */
  sentence: string;
  /** The remedy as complete imperative sentences that refer to the command when there is one. */
  action?: string;
}

const WIN32_RE = /Win32 error (\d+) \((ERROR_[A-Z0-9_]+)\):?\s*(.*)$/;
const ERRNAME_RE = /^(ERROR_[A-Z0-9_]+):\s*(.*)$/;
const OSNUM_RE = /\(os error (\d+)\)\s*$/;
const OS_SUMMARY: Record<string, string> = {
  ERROR_ACCESS_DENIED: 'Access denied',
  ERROR_FILE_NOT_FOUND: 'Not found',
  ERROR_PATH_NOT_FOUND: 'Not found',
  ERROR_EVT_CHANNEL_NOT_FOUND: 'Log channel not found',
  ERROR_EVT_CHANNEL_CANNOT_ACTIVATE: 'Log channel cannot be turned on',
  ERROR_SHARING_VIOLATION: 'File in use by another program',
  ERROR_PRIVILEGE_NOT_HELD: 'Privilege not held',
};

const OS_NUMBER_SUMMARY: Record<string, string> = { '2': 'Not found', '3': 'Not found', '5': 'Access denied', '32': 'File in use by another program' };
const REMEDY_SPLIT_RE = /;\s+(?=(?:enable|run|add|remove|install|set|grant|restart|use|turn on|start|open)\b)/i;
const COMMAND_INTRO_RE = /\b(as Administrator|as root|with sudo|from an elevated (?:shell|prompt)|in an elevated (?:shell|prompt)|from an administrator (?:shell|prompt)):\s*(\S.*)$/i;
const IMPERATIVE_RE = /^(?:enable|run|add|remove|install|set|grant|restart|use|turn on|start|open)\b/i;
const NOUN_RE = /^(?:the\s+)?(channel|policy|service|module|driver|feature)\b/i;
export const sentenceCase = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
/** Trailing separators removed, one full stop (or the existing ! / ?) at the end. */
function endSentence(s: string): string {
  const t = s.trim().replace(/[\s;,:—-]+$/, '');
  return /[.!?]$/.test(t) ? t : `${t}.`;
}

/** Splits at `sep` outside brackets. */
function splitTop(s: string, sep = ';'): string[] {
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

const CAPABILITY_NAMES: Record<string, string> = {
  health: 'Module health',
  'powershell.script_block_logging': 'Script block logging',
  'powershell.module_logging': 'Module logging',
  'powershell.transcription': 'Transcription',
  'powershell.downgrade_protection': 'PowerShell downgrade protection',
  'powershell.operational_channel': 'PowerShell operational log',
};

/** The human name of a capability id ("powershell.module_logging" → "Module logging"). */
export function capabilityName(id: string): string {
  const known = CAPABILITY_NAMES[id];
  if (known) return known;
  const ch = /^eventlog\.channel:(.+)$/.exec(id);
  if (ch) return `${ch[1]} event log`;
  const w = /^file\.watch:(.+)$/.exec(id);
  if (w) return `File watch of ${w[1]}`;
  return humanize(id.replace(/:.*$/, ''));
}

const CAP_ID_RE = /\b(?:powershell|eventlog|file|network|process)\.[a-z0-9_]+(?::[\w.-]+)?/g;
/** Capability ids inside an agent text ("powershell.module_logging") as lower-case human names ("module logging"). */
function humanizeIds(text: string): string {
  return text.replace(CAP_ID_RE, (id) => {
    const n = capabilityName(id).replace(/^PowerShell (?=\w)/, '');
    return n.charAt(0).toLowerCase() + n.slice(1);
  });
}

/** "A", "A and B", "A, B and C", "A, B and 2 more". */
export function subjectOf(ids: string[]): string | undefined {
  const names = [...new Set(ids.map(capabilityName))];
  if (names.length === 0) return undefined;
  if (names.length === 1) return names[0];
  if (names.length <= 3) return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
  return `${names.slice(0, 2).join(', ')} and ${names.length - 2} more`;
}

/** The reason as one capitalised sentence; a fragment ("policy not enabled…") gets the subject in front. */
function reasonSentence(short: string, subject: string | undefined): string {
  let t = humanizeIds(short.trim());
  const pol = /^policy( '[^']*')? not enabled(?::\s*|\s+|$)/i.exec(t);
  if (pol) {
    const rest = t.slice(pol[0].length).trim();
    t = `the policy${pol[1] ?? ''} is not enabled${rest ? (rest.startsWith('(') ? ' ' : ' — ') + rest : ''}`;
  }
  if (/^(?:channel|service|module|driver|feature)\b/.test(t)) t = `the ${t}`;
  if (/^\p{Ll}/u.test(t)) t = subject ? `${subject}: ${t}` : sentenceCase(t);
  return endSentence(t);
}

/** The remedy as imperative sentences; with a split-out command they point at it ("Run this command as Administrator, then restart the agent."). */
function remedySentences(remedy: string | undefined, command: string | undefined, intro: string, alt: boolean, reason: string): string | undefined {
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

const MARK = '\u0001';
function summaryOfCode(code: string): string {
  return OS_SUMMARY[code] ?? `${humanize(code.replace(/^ERROR_/, '').toLowerCase())}`;
}

/** Splits an agent's reason text into a short English reason, the remedy and the command (see `Reason`). */
export function explainReason(detail: string, subject?: string): Reason {
  const full = detail.trim().replace(/\s+/g, ' ');
  let prose = full;
  let command: string | undefined;
  let intro = 'as Administrator';
  let alt = false;
  // a command in backticks introduced by a colon ("…(S-1-5-32-573): `Add-LocalGroupMember …` and restart")
  const tick = /:\s*`([^`]+)`(?=$|[;.,]| and )/.exec(prose);
  if (tick) {
    command = (tick[1] ?? '').trim();
    prose = `${prose.slice(0, tick.index)}${MARK}${prose.slice(tick.index + tick[0].length)}`;
  } else {
    const m = COMMAND_INTRO_RE.exec(prose);
    if (m) {
      command = (m[2] ?? '').trim();
      intro = m[1] ?? intro;
      alt = /\bor,?\s*$/i.test(prose.slice(0, m.index));
      prose = prose.slice(0, m.index).replace(/(?:,\s*)?(?:\bor\b,?\s*)?$/i, '').trim();
    }
  }
  // an operating-system error: replaced by a plain English summary, the raw text stays in `full`
  const segs = prose.split(' — ');
  let lead = '';
  let osError = false;
  let consumed = -1;
  let restFrom = 0;
  segs.forEach((seg, i) => {
    if (consumed >= 0) return;
    const w = WIN32_RE.exec(seg);
    const n = ERRNAME_RE.exec(seg);
    const num = OSNUM_RE.exec(seg);
    if (w) {
      const pre = seg.slice(0, w.index).replace(/[\s:]+$/, '');
      const code = summaryOfCode(w[2] ?? '');
      // "Sysmon is not installed (Win32 error …: <local text>)": the OS error sits inside the sentence's own brackets
      const inBracket = /\(\s*$/.test(pre);
      lead = inBracket ? `${pre.replace(/\s*\(\s*$/, '')} (${code.toLowerCase()})` : pre ? `${pre}: ${code.toLowerCase()}` : code;
      restFrom = i + 1;
    } else if (n) {
      lead = summaryOfCode(n[1] ?? '');
      if (n[2]) {
        segs[i] = n[2];
        restFrom = i;
      } else restFrom = i + 1;
    } else if (num && OS_NUMBER_SUMMARY[num[1] ?? ''] && segs.length > 1) {
      lead = OS_NUMBER_SUMMARY[num[1] ?? ''] ?? '';
      restFrom = i + 1;
    } else if (/odmowa dost/i.test(seg)) {
      lead = 'Access denied';
      restFrom = i + 1;
    } else return;
    osError = true;
    consumed = i;
  });
  const before = consumed > 0 ? segs.slice(0, consumed).join(' — ') : '';
  const rest = segs.slice(restFrom).join(' — ');
  const [restReason = '', ...restRemedy] = (rest.split(MARK)[0] ?? '').split(REMEDY_SPLIT_RE);
  const trail = rest.includes(MARK) ? rest.slice(rest.indexOf(MARK) + 1).replace(/^\s*and\s+/i, '').replace(/^[\s;,:]+/, '') : '';
  const remedyBits = [...restRemedy, ...(trail ? [trail] : [])].filter((x) => x.trim());
  const cleanReason = restReason.replace(/[\s:;,—-]+$/, '');
  const short = osError
    ? [before, lead, cleanReason && firstSentence(cleanReason, 160)].filter(Boolean).join(' — ')
    : firstSentence(cleanReason) || firstSentence(full);
  const remedy = remedyBits.length ? remedyBits.join('; ').replace(/\s+/g, ' ').trim() : undefined;
  const sentence = reasonSentence(short, subject);
  const notElevated = !!command && /administrator but the process is not elevated/i.test(full);
  const action = notElevated
    ? "The agent's account is an administrator, but the agent process is not elevated. Run the agent as a service (LocalSystem) or start it from an elevated shell. If the agent runs under a regular account instead, add that account to 'Event Log Readers' with this command, then restart the agent."
    : remedySentences(remedy, command, intro, alt, short);
  return { short, full, command, remedy, osError, sentence, action };
}
