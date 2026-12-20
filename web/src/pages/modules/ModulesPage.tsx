import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useQueries } from '@tanstack/react-query';
import { Puzzle, Save, Settings2, Trash2, Upload } from 'lucide-react';
import { Link } from 'react-router';
import { EgressRefusalBanner, egressRefusal } from '../../components/Egress';
import { api, ApiError, asItems } from '../../api/client';
import { apiKey, useApiMutation, useApiQuery } from '../../api/hooks';
import type {
  Agent,
  AgentPolicy,
  Capability,
  CapabilityStatus,
  EffectiveConfigResponse,
  InstalledModule,
  JsonSchema,
  ListResponse,
  ModuleCatalogEntry,
  ModuleConfig,
  ModuleHealthCounts,
  ModuleManifest,
  ModuleReport,
  OsFamily,
  ScopeType,
  ServerModule,
  SignatureStatus,
  SignerRevokeResult,
  SystemRecord,
  TrustedSigner,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { CapabilityBadge, HealthBadge, OsBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, OsSelect, SystemSelect } from '../../components/filters';
import { CodeBlock, JsonView } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { useKnownTab } from '../agents/useKnownTab';
import { InSummarySlot, SummarySlotProvider } from './SummarySlot';
import { Summary } from '../../components/Summary';
import { CoverageMap } from './CoverageMap';
import { cellState, coverageSummary, type CoverageColumn, type CoverageRow } from './coverage';
import { CATEGORY_PAGE, categoriesOfModule, categoryLabel, liveAgents } from './dataSources';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  ConfirmButton,
  Disclosure,
  Drawer,
  EmptyState,
  Field,
  InlineError,
  Input,
  KeyValue,
  Modal,
  PageHeader,
  Panel,
  Select,
  Skeleton,
  Switch,
  Tabs,
  Textarea,
  Toolbar,
} from '../../components/ui';
import { formatNumber, humanize, shortId } from '../../lib/format';
import { validateSchema, withDefaults } from '../../lib/schema';
import '../../styles/agents.css';
import { useUrlState } from '../../lib/urlState';

/** Up to this many agents the module health is built from each agent's own report; above it, from the catalog's `health_summary`. */
const DETAIL_AGENTS_MAX = 25;
const EMPTY_SCHEMA: JsonSchema = { type: 'object', properties: {} };
const CAP_STATUSES: CapabilityStatus[] = ['supported', 'limited', 'unavailable', 'not_implemented'];

/** Normalize catalog entries (nested `manifest` or flat). */
function catalogManifest(e: ModuleCatalogEntry): ModuleManifest {
  const m = e.manifest;
  return {
    id: m?.id ?? e.id ?? '',
    name: m?.name ?? e.name ?? m?.id ?? e.id ?? '',
    version: m?.version ?? e.version ?? '',
    description: m?.description ?? e.description ?? '',
    kind: m?.kind ?? e.kind ?? 'agent',
    platforms: m?.platforms ?? e.platforms ?? [],
    dependencies: m?.dependencies ?? [],
    config_schema: m?.config_schema ?? e.config_schema ?? EMPTY_SCHEMA,
    default_settings: m?.default_settings ?? e.default_settings ?? {},
    enabled_by_default: m?.enabled_by_default ?? false,
    capabilities: m?.capabilities ?? [],
    permissions: m?.permissions ?? [],
    docs: m?.docs ?? '',
  };
}

const OS_NAME: Record<string, string> = { windows: 'Windows', linux: 'Linux' };

export interface CatalogHealth {
  tone: 'good' | 'warn' | 'muted';
  text: string;
  detail?: string;
  /** The module's detail panel holds instructions (a command or a remedy) for what the line says. */
  fix?: boolean;
}

/** What is known beyond the catalog's per-status counts. */
export interface HealthContext {
  /** Effective on/off of the module at the chosen level (configuration, else the manifest default). */
  enabled?: boolean;
  /** Narrower levels that turn a module on although it is off at the chosen level. */
  onElsewhere?: number;
  /** The reports of the agents the view is scoped to (one per agent that reports the module). */
  scoped?: { agents: number; reports: ModuleReport[] };
}

const agentsText = (n: number) => `${n} ${n === 1 ? 'agent' : 'agents'}`;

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

const sentenceCase = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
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
function subjectOf(ids: string[]): string | undefined {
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

/** One thing a module's report says is not as it should be. */
export interface Finding {
  impact: 'problem' | 'limit';
  /** Capability id, or "health" for the module's own state. */
  capId: string;
  reason: string;
  /** More privileges would lift it. */
  elevate: boolean;
}

/** Health text parts that describe partial coverage (some paths unreadable…), not a module that cannot work. */
const PARTIAL_RE = /unreadable|not readable|denied|access is|rescan only|max_files|not tracked/i;

/**
 * What is wrong in one report, by one principle: orange ("problem") when the module's main source is completely
 * unavailable on the host (a whole log channel it cannot read, a disabled channel, a missing policy or service),
 * muted ("limit") when it still delivers its main data with partial coverage (some paths or processes
 * unreadable, polling, a fidelity limit, one of several watched directories denied).
 */
export function reportFindings(r: ModuleReport): Finding[] {
  const caps = r.capabilities ?? [];
  const out: Finding[] = [];
  const watchOk =
    caps.some((c) => c.id.startsWith('file.watch:') && c.status === 'supported') ||
    caps.some((c) => c.id === 'file.changes' && (c.status === 'supported' || c.status === 'limited'));
  for (const c of caps) {
    let impact = capabilityImpact(c);
    if (impact === 'none') continue;
    // one denied directory of several watched ones: the module still reports on the others
    if (impact === 'problem' && c.id.startsWith('file.watch:') && watchOk) impact = 'limit';
    out.push({ impact, capId: c.id, reason: c.detail, elevate: impact === 'limit' && wantsElevation(c) });
  }
  const st = r.health?.state;
  if (st === 'failed' || st === 'degraded') {
    const detail = r.health?.detail || `Module reported state ${st}`;
    const working = caps.some((c) => c.status === 'supported' || c.status === 'limited');
    const covered = out.some((f) => f.impact === 'limit' && f.elevate);
    for (const part of st === 'failed' ? [detail] : detail.split(/\s+\|\s+/)) {
      const partial = st === 'degraded' && working && !/\bunavailable\b/i.test(part) && PARTIAL_RE.test(part);
      if (!partial) out.push({ impact: 'problem', capId: 'health', reason: part, elevate: false });
      else if (!(covered && /unreadable|denied|access is/i.test(part))) out.push({ impact: 'limit', capId: 'health', reason: part, elevate: wantsElevation({ detail: part, mechanism: '', requires_privilege: false }) });
    }
  }
  return out;
}

/** The reason of a finding as the sentence the detail panel shows (the capability's name as subject). */
function findingSentence(f: Finding): string {
  return explainReason(f.reason, f.capId === 'health' ? undefined : capabilityName(f.capId)).sentence;
}

function scopedHealth(scoped: NonNullable<HealthContext['scoped']>): CatalogHealth {
  const { agents, reports } = scoped;
  if (agents === 0) return { tone: 'muted', text: 'No agents here' };
  if (reports.length === 0) return { tone: 'muted', text: 'Not reported by these agents' };
  const on = reports.filter((r) => r.enabled);
  if (on.length === 0) return { tone: 'muted', text: 'Turned off', detail: 'Switched off on these agents' };
  let working = 0;
  let problemAgents = 0;
  let sawWorking = false;
  const issues: Finding[] = [];
  let firstReason = '';
  for (const r of on) {
    const mine = reportFindings(r);
    let any = false;
    for (const c of r.capabilities ?? []) {
      if (c.status === 'supported' || c.status === 'limited') any = true;
      if (!firstReason && c.detail && c.status !== 'supported') firstReason = c.detail;
    }
    if (any) sawWorking = true;
    if (mine.length === 0) working += 1;
    if (mine.some((i) => i.impact === 'problem')) problemAgents += 1;
    issues.push(...mine);
  }
  const problems = issues.filter((i) => i.impact === 'problem');
  if (!sawWorking && problems.length === 0) {
    return { tone: 'muted', text: 'Not available on this OS', detail: firstReason ? explainReason(firstReason).short : undefined };
  }
  const fixable = (list: Finding[]) => list.some((i) => {
    const x = explainReason(i.reason);
    return !!(x.command || x.remedy);
  });
  if (problems.length) {
    const shown = problems.find((i) => i.reason);
    return {
      tone: 'warn',
      text: `Needs attention on ${agentsText(problemAgents)}`,
      detail: shown ? findingSentence(shown) : 'See the agent’s page for details.',
      ...(fixable(issues) ? { fix: true } : {}),
    };
  }
  if (issues.length) {
    // the limit an administrator can lift comes first, so the hint belongs to the reason shown
    const shown = issues.find((i) => i.elevate && i.reason) ?? issues.find((i) => i.reason);
    const why = shown ? findingSentence(shown) : `Without limits on ${working} of ${agentsText(on.length)}`;
    return { tone: 'muted', text: 'Works, with limits', detail: shown?.elevate ? `${why.replace(/[.!?]$/, '')} · ${ELEVATION_HINT}` : why, ...(fixable(issues) ? { fix: true } : {}) };
  }
  return { tone: 'good', text: `Works on ${working} of ${agentsText(on.length)}` };
}

/** The server's verdict counts for the OSes in view, added up; null when the catalog entry carries none. */
function healthCounts(e: ModuleCatalogEntry, os: OsFamily | ''): ModuleHealthCounts | null {
  if (!e.health_summary) return null;
  const sum: ModuleHealthCounts = { agents: 0, off: 0, working: 0, limited: 0, needs_attention: 0, not_available: 0 };
  for (const name of ['windows', 'linux'] as OsFamily[]) {
    if (os && os !== name) continue;
    const c = e.health_summary[name];
    if (!c) continue;
    for (const k of Object.keys(sum) as (keyof ModuleHealthCounts)[]) sum[k] += c[k] ?? 0;
  }
  return sum;
}

/**
 * The health line from the server's counts of agents per verdict: the same order of checks and the same
 * wording as `scopedHealth`, with the number of agents in place of the reason the counts cannot carry.
 */
export function countedHealth(c: ModuleHealthCounts): CatalogHealth {
  if (c.agents === 0) return { tone: 'muted', text: 'No reports yet' };
  const on = c.agents - c.off;
  if (on === 0) return { tone: 'muted', text: 'Turned off', detail: 'Switched off on these agents' };
  const hint = 'Select a system or an agent for the reason';
  const limits = c.limited > 0 ? `Works with limits on ${agentsText(c.limited)}` : '';
  const na = c.not_available > 0 ? `Not available on ${agentsText(c.not_available)}` : '';
  const joined = (parts: string[]) => parts.filter(Boolean).join(' · ');
  if (c.needs_attention > 0) return { tone: 'warn', text: `Needs attention on ${agentsText(c.needs_attention)}`, detail: joined([limits, hint]) };
  if (c.not_available === on) return { tone: 'muted', text: 'Not available on this OS' };
  if (c.limited + c.not_available > 0) return { tone: 'muted', text: 'Works, with limits', detail: joined([limits, na, hint]) };
  return { tone: 'good', text: `Works on ${c.working} of ${agentsText(on)}` };
}

/**
 * One readable line about how a module fares on the hosts that report it.
 *
 * The rule, from the capability statuses the agents report (core `CapabilityStatus`, see `capabilityImpact`):
 * * turned off (configuration, else the manifest default) → "Turned off", muted, whatever the hosts report;
 * * orange ("Needs attention") only when the module cannot do its core job on a host: its health is degraded
 *   or failed, or a capability is `unavailable` for a reason an administrator can fix (access denied to the
 *   whole source, a disabled channel, policy or service, a missing dependency);
 * * everything else that is not fully supported (partial coverage such as "N of M need elevation", polling
 *   and other fidelity limits, settings switched off on purpose, nothing configured) reads "Works, with
 *   limits", muted, with the capability's own reason and, when privileges would lift it, a hint to run the
 *   agent elevated; `not_implemented` is a documented gap and says nothing;
 * * an OS where nothing works at all → "Not available on this OS", muted.
 * The verdict is computed from the reports of the agents in view (`scoped`), the same for "All agents", one
 * system or one agent. For a fleet too large to load report by report, the catalog's `health_summary` holds
 * the server's count of agents per verdict, by the same rule (`agents::module_health` in ilios-server), so the
 * line has the same tone; only the reason is missing ("select a system or an agent for the reason"). A catalog
 * without it holds only counts per capability status, never reasons or module health, and stays neutral
 * ("Some capabilities unavailable on N agents").
 */
export function catalogHealth(e: ModuleCatalogEntry, os: OsFamily | '' = '', ctx: HealthContext = {}): CatalogHealth {
  if (ctx.enabled === false) {
    return { tone: 'muted', text: 'Turned off', detail: ctx.onElsewhere ? `Turned on for ${ctx.onElsewhere} narrower ${ctx.onElsewhere === 1 ? 'level' : 'levels'}` : undefined };
  }
  if (ctx.scoped) return scopedHealth(ctx.scoped);
  const counted = healthCounts(e, os);
  if (counted) return countedHealth(counted);
  type OsStat = { os: string; agents: number; limited: number; broken: number; notImpl: number; available: boolean };
  const stats: OsStat[] = [];
  for (const name of ['windows', 'linux'] as OsFamily[]) {
    if (os && os !== name) continue;
    const caps = Object.values(e.capability_summary?.[name] ?? {});
    if (caps.length === 0) continue;
    let agents = 0;
    let limited = 0;
    let broken = 0;
    let notImpl = 0;
    let available = false;
    for (const c of caps) {
      const sup = c?.supported ?? 0;
      const lim = c?.limited ?? 0;
      const un = c?.unavailable ?? 0;
      const ni = c?.not_implemented ?? 0;
      agents = Math.max(agents, sup + lim + un + ni);
      limited = Math.max(limited, lim);
      broken = Math.max(broken, un);
      notImpl = Math.max(notImpl, ni);
      if (sup + lim > 0) available = true;
    }
    stats.push({ os: name, agents, limited, broken, notImpl, available });
  }
  if (stats.length === 0) return { tone: 'muted', text: 'No reports yet' };
  const total = stats.reduce((n, x) => n + x.agents, 0);
  const live = stats.filter((x) => x.available);
  const naNames = stats.filter((x) => !x.available).map((x) => OS_NAME[x.os] ?? x.os);
  if (live.length === 0) {
    return { tone: 'muted', text: os || stats.length === 1 ? 'Not available on this OS' : `Not available on ${naNames.join(' or ')}` };
  }
  const limited = live.reduce((n, x) => n + x.limited, 0);
  const broken = live.reduce((n, x) => n + x.broken, 0);
  const affected = live.reduce((n, x) => n + Math.min(x.agents, Math.max(x.limited, x.broken)), 0);
  const working = live.reduce((n, x) => n + x.agents, 0) - affected;
  const na = naNames.length ? `Not available on ${naNames.join(' or ')}` : undefined;
  const joined = (parts: (string | undefined | false)[]) => parts.filter(Boolean).join(' · ') || undefined;
  // The counts say nothing about why: "unavailable" is often by design (no load average on Windows), so it is
  // never orange here. Choose one agent (or system) above to see the reasons and a real warning, if there is one.
  if (broken > 0) {
    return {
      tone: 'muted',
      text: `Some capabilities unavailable on ${agentsText(broken)}`,
      detail: joined([working > 0 && `Works on ${working} of ${agentsText(total)}`, 'Details are available per system or agent', na]),
    };
  }
  if (limited > 0) {
    return {
      tone: 'muted',
      text: 'Works, with limits',
      detail: joined([`Reduced method on ${agentsText(limited)}; select an agent for the reason`, na]),
    };
  }
  return { tone: 'good', text: `Works on ${working} of ${agentsText(total)}`, detail: na };
}

/**
 * The catalog entry as seen by the chosen agents: how many of them report the module and how they report each
 * capability, instead of the counts over all agents (whose `health_summary` is dropped for the same reason).
 */
export function entryForAgents(e: ModuleCatalogEntry, moduleId: string, agents: Agent[]): ModuleCatalogEntry {
  const summary: NonNullable<ModuleCatalogEntry['capability_summary']> = {};
  let n = 0;
  for (const a of agents) {
    const r = a.modules?.find((x) => x.manifest.id === moduleId);
    if (!r) continue;
    n += 1;
    const byCap = (summary[a.os_family] ??= {});
    for (const c of r.capabilities ?? []) {
      const counts = (byCap[c.id] ??= {});
      counts[c.status] = (counts[c.status] ?? 0) + 1;
    }
  }
  // the server's verdict counts are about every agent, not the chosen ones
  return { ...e, agents_reporting: n, capability_summary: summary, health_summary: undefined };
}

/** Up to this many hosts the coverage map has a column per host; above it, one per OS from the catalog's counts. */
export const HOST_COLUMNS_MAX = 16;

/**
 * The coverage map from what the page already loaded: one cell per data source and host, each the stage 1
 * verdict (`catalogHealth` over that agent's own report) named by `cellState`; or, for a large fleet, one cell per
 * OS from the catalog's `health_summary`. `reports` holds each host's module reports once its detail has loaded.
 */
export function buildCoverage(
  entries: ModuleCatalogEntry[],
  allAgents: Agent[],
  reports: Map<string, ModuleReport[] | undefined>,
  configs: ModuleConfig[],
  systems: SystemRecord[] = [],
): { columns: CoverageColumn[]; rows: CoverageRow[] } {
  void systems;
  const hosts = liveAgents(allAgents);
  const perHost = hosts.length <= HOST_COLUMNS_MAX;
  const oses = (['windows', 'linux'] as OsFamily[]).filter((o) => hosts.some((a) => a.os_family === o));
  const columns: CoverageColumn[] = perHost
    ? hosts.map((a) => ({ key: a.id, label: a.name || a.hostname || shortId(a.id), kind: 'host' as const, agentId: a.id, os: a.os_family }))
    : oses.map((o) => ({ key: o, label: OS_NAME[o] ?? o, kind: 'os' as const, os: o, hosts: hosts.filter((a) => a.os_family === o).length }));
  const rows: CoverageRow[] = entries.map((e) => {
    const m = catalogManifest(e);
    const cells: CoverageRow['cells'] = {};
    for (const c of columns) {
      const os = c.os as OsFamily;
      if (m.platforms.length > 0 && !m.platforms.includes(os)) {
        cells[c.key] = { state: 'na', text: 'Not available on this OS' };
        continue;
      }
      if (c.kind === 'host') {
        const list = reports.get(c.key as string);
        if (!list) {
          cells[c.key] = { state: 'unknown', text: 'No report yet' };
          continue;
        }
        const eff = effectiveEnabled(m.id, 'agent', c.agentId ?? null, configs, hosts, m.enabled_by_default);
        const mine = list.filter((r) => r.manifest.id === m.id);
        const h = catalogHealth(e, os, { enabled: eff.enabled, scoped: { agents: 1, reports: mine } });
        cells[c.key] = { state: cellState(h), text: h.text, detail: h.detail };
      } else {
        const eff = effectiveEnabled(m.id, 'global', null, configs, hosts, m.enabled_by_default);
        const h = catalogHealth(e, os, { enabled: eff.enabled });
        cells[c.key] = { state: cellState(h), text: h.text, detail: h.detail };
      }
    }
    return { id: m.id, name: m.name, cells };
  });
  return { columns, rows };
}

function CapSummary({ entry, os, ctx, onShowFix }: { entry: ModuleCatalogEntry; os: OsFamily | ''; ctx?: HealthContext; onShowFix?: (moduleId: string) => void }) {
  const h = catalogHealth(entry, os, ctx);
  const moduleId = catalogManifest(entry).id;
  return (
    <div className="cap-health" title={[h.text, h.detail].filter(Boolean).join(' — ')}>
      <span className={`tone-${h.tone}`}>{h.text}</span>
      {h.detail ? <span className="faint cap-health-reason">{h.detail}</span> : null}
      {h.fix && onShowFix ? (
        <button
          type="button"
          className="cap-health-fix"
          aria-label={`Show how to fix ${catalogManifest(entry).name}`}
          onClick={(e) => {
            e.stopPropagation();
            onShowFix(moduleId);
          }}
        >
          Show how to fix
        </button>
      ) : null}
    </div>
  );
}

function scopeLabel(t: string, id: string | null, systems: SystemRecord[], agents: Agent[]): string {
  if (t === 'global') return 'All agents';
  if (t === 'system') return `System ${systems.find((s) => s.id === id)?.name ?? shortId(id)}`;
  const a = agents.find((x) => x.id === id);
  return `Agent ${a ? a.name || a.hostname : shortId(id)}`;
}

/** Short name of the audience of a scope, for button labels: "all agents", "Web shop", "web-01". */
function scopeName(t: string, id: string | null, systems: SystemRecord[], agents: Agent[]): string {
  if (t === 'global') return 'all agents';
  if (t === 'system') return systems.find((s) => s.id === id)?.name ?? shortId(id);
  const a = agents.find((x) => x.id === id);
  return a ? a.name || a.hostname : shortId(id);
}

export type LevelKind = 'default' | 'inherited' | 'custom';

/**
 * How a module is configured at the chosen level: untouched ("Default"),
 * set at a broader level ("Inherited from …") or set right here.
 */
export function levelState(
  moduleId: string,
  scopeType: ScopeType,
  scopeId: string | null,
  configs: ModuleConfig[],
  agents: Agent[],
  systems: SystemRecord[] = [],
): { kind: LevelKind; label: string } {
  const mine = configs.filter((c) => c.module_id === moduleId);
  const at = (t: ScopeType, id: string | null) => mine.some((c) => c.scope_type === t && (t === 'global' ? !c.scope_id : c.scope_id === id));
  if (at(scopeType, scopeId)) return { kind: 'custom', label: 'Customised here' };
  if (scopeType === 'agent') {
    const sysId = agents.find((a) => a.id === scopeId)?.system_id ?? null;
    if (sysId && at('system', sysId)) {
      const name = systems.find((x) => x.id === sysId)?.name;
      return { kind: 'inherited', label: name ? `Inherited from ${name}` : 'Inherited from its system' };
    }
  }
  if (scopeType !== 'global' && at('global', null)) return { kind: 'inherited', label: 'Inherited from all agents' };
  return { kind: 'default', label: 'Default' };
}

/** Wording and tooltip of a level state, for the scope the page is looking at. */
export function levelText(st: { kind: LevelKind; label: string }, scopeType: ScopeType, enabledByDefault?: boolean): { label: string; title: string } {
  const dflt = enabledByDefault === undefined ? '' : ` (${enabledByDefault ? 'turned on' : 'turned off'} by default)`;
  if (st.kind === 'custom') {
    const label = scopeType === 'global' ? 'Customised for all agents' : 'Customised here';
    return { label, title: `Settings were saved for exactly this level, so they apply here and win over broader levels.` };
  }
  if (st.kind === 'inherited') {
    return { label: st.label, title: 'Nothing is saved for this level; the setting of a broader level applies.' };
  }
  return {
    label: 'Default',
    title: scopeType === 'global' ? `Nothing was saved for any agent: the module's built-in defaults apply${dflt}.` : `Nothing was saved here or at a broader level: the module's built-in defaults apply${dflt}.`,
  };
}

/** Whether a module is on at the chosen level: the narrowest saved setting wins, else the manifest default. */
export function effectiveEnabled(
  moduleId: string,
  scopeType: ScopeType,
  scopeId: string | null,
  configs: ModuleConfig[],
  agents: Agent[],
  enabledByDefault: boolean,
): { enabled: boolean; onElsewhere: number } {
  const mine = configs.filter((c) => c.module_id === moduleId);
  const at = (t: ScopeType, id: string | null) => mine.find((c) => c.scope_type === t && (t === 'global' ? !c.scope_id : c.scope_id === id));
  const sysId = scopeType === 'agent' ? (agents.find((a) => a.id === scopeId)?.system_id ?? null) : null;
  const chain = [
    scopeType === 'agent' ? at('agent', scopeId) : undefined,
    scopeType === 'agent' ? (sysId ? at('system', sysId) : undefined) : scopeType === 'system' ? at('system', scopeId) : undefined,
    at('global', null),
  ];
  const hit = chain.find((c) => c !== undefined);
  const enabled = hit ? hit.enabled : enabledByDefault;
  const narrower = scopeType === 'global' ? mine.filter((c) => c.scope_type !== 'global') : scopeType === 'system' ? mine.filter((c) => c.scope_type === 'agent' && agents.find((a) => a.id === c.scope_id)?.system_id === scopeId) : [];
  return { enabled, onElsewhere: enabled ? 0 : narrower.filter((c) => c.enabled).length };
}

// ---------------------------------------------------------------------------
// Scope selector
// ---------------------------------------------------------------------------

function ScopeBar({
  scopeType,
  scopeId,
  onChange,
}: {
  scopeType: ScopeType;
  scopeId: string;
  onChange: (t: ScopeType, id: string) => void;
}) {
  return (
    <div className="row">
      <span className="small muted">Applies to:</span>
      <Select
        aria-label="Applies to"
        value={scopeType}
        onChange={(e) => onChange(e.target.value as ScopeType, '')}
        options={[
          { value: 'global', label: 'All agents' },
          { value: 'system', label: 'One system' },
          { value: 'agent', label: 'One agent' },
        ]}
      />
      {scopeType === 'system' ? <SystemSelect value={scopeId} onChange={(v) => onChange('system', v)} required /> : null}
      {scopeType === 'agent' ? <AgentSelect value={scopeId} onChange={(v) => onChange('agent', v)} allLabel="Select an agent" /> : null}
      {scopeType !== 'global' && !scopeId ? (
        <span className="small faint scope-prompt" role="status">
          Choose {scopeType === 'system' ? 'a system' : 'an agent'} to see and change its settings
        </span>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// What needs attention, with the instructions the agents send
// ---------------------------------------------------------------------------

interface FindingGroup {
  key: string;
  impact: Finding['impact'];
  reason: string;
  explained: Reason;
  capabilities: string[];
  hosts: string[];
  /** Every distinct fix command of the merged findings (one per channel, for instance). */
  commands: string[];
}

/**
 * A reason reduced to what it says: without the capability or event-id prefix ("Sysmon 1/3/5: …"), without
 * brackets (the OS error detail) and without case or end punctuation. Equal after this = the same root cause.
 */
export function normalizeReason(short: string): string {
  let t = short.trim();
  for (let prev = ''; prev !== t; ) {
    prev = t;
    t = t.replace(/\s*\([^()]*\)/g, '');
  }
  const m = /^[^:]{1,60}:\s+(\S.{7,})$/.exec(t);
  if (m) t = m[1] as string;
  return t.toLowerCase().replace(/\s+/g, ' ').replace(/[\s.;:,!—-]+$/, '');
}

/** The findings of every reporting agent, merged by root cause: the same normalised reason or the same fix command. */
export function groupFindings(moduleId: string, agents: Agent[]): FindingGroup[] {
  const groups: (FindingGroup & { norms: Set<string> })[] = [];
  for (const a of agents) {
    const r = a.modules?.find((x) => x.manifest.id === moduleId);
    if (!r || !r.enabled) continue;
    const host = a.name || a.hostname || shortId(a.id);
    for (const f of reportFindings(r)) {
      if (!f.reason) continue;
      const x = explainReason(f.reason);
      const norm = normalizeReason(x.short);
      let g = groups.find((y) => y.impact === f.impact && (y.norms.has(norm) || (!!x.command && y.commands.includes(x.command))));
      if (!g) {
        g = { key: `${f.impact}|${groups.length}|${norm}`, impact: f.impact, reason: f.reason, explained: x, capabilities: [], hosts: [], commands: [], norms: new Set() };
        groups.push(g);
      }
      g.norms.add(norm);
      if (x.command && !g.commands.includes(x.command)) g.commands.push(x.command);
      if (!g.capabilities.includes(f.capId)) g.capabilities.push(f.capId);
      if (!g.hosts.includes(host)) g.hosts.push(host);
    }
  }
  for (const g of groups) g.explained = explainReason(g.reason, subjectOf(g.capabilities));
  return groups.sort((x, y) => Number(y.impact === 'problem') - Number(x.impact === 'problem'));
}

function ModuleFindings({ moduleId, agents, scrollTo, onScrolled }: { moduleId: string; agents: Agent[]; scrollTo?: boolean; onScrolled?: () => void }) {
  const groups = useMemo(() => groupFindings(moduleId, agents), [moduleId, agents]);
  const ref = useRef<HTMLDivElement>(null);
  const shown = groups.length > 0;
  // after the commit that put the section into the DOM (the findings need the agents' reports, which may arrive
  // after the click), so the scroll position is computed from the final layout; the CSS scroll-margin-top keeps
  // the heading below the sticky top bar
  useEffect(() => {
    if (!scrollTo || !shown || !ref.current) return;
    ref.current.scrollIntoView?.({ block: 'start' });
    ref.current.focus({ preventScroll: true });
    onScrolled?.();
  }, [scrollTo, shown, onScrolled]);
  if (!shown) return null;
  return (
    <div id="module-findings" ref={ref} className="module-findings" tabIndex={-1}>
      <div className="section-title">What needs attention</div>
      <ul className="stack-sm finding-list">
        {groups.map((g) => {
          const x = g.explained;
          const hosts = g.hosts.length > 4 ? `${g.hosts.slice(0, 4).join(', ')} and ${g.hosts.length - 4} more` : g.hosts.join(', ');
          return (
            <li key={g.key} className="finding">
              <details className="finding-details">
                <summary className="finding-summary">
                  <Badge tone={g.impact === 'problem' ? 'warn' : 'muted'}>{g.impact === 'problem' ? 'Needs attention' : 'Limited'}</Badge>{' '}
                  <span>{sentenceCase(x.short)}</span>
                  <span className="small faint">
                    {' '}
                    · {g.capabilities.length === 1 ? 'affects 1 capability' : `affects ${g.capabilities.length} capabilities`} · on {hosts}
                    {x.action || x.command ? ' · how to fix' : ''}
                  </span>
                </summary>
                <div className="stack-sm finding-body">
                  <span className="small faint">On {hosts}</span>
                  <div>{x.sentence}</div>
                  {x.action ? <div className="small muted">What to do: {x.action}</div> : null}
                  {g.commands.map((cmd) => (
                    <div className="finding-command" key={cmd}>
                      <div className="small faint">Run this on the host:</div>
                      <CodeBlock copy maxHeight={160}>{cmd}</CodeBlock>
                    </div>
                  ))}
                  <div className="small faint">Capabilities affected:</div>
                  <div className="mono small faint finding-caps">{g.capabilities.join(', ')}</div>
                  {x.full !== x.short ? (
                    <details className="small">
                      <summary className="faint" style={{ cursor: 'pointer' }}>Message from the agent</summary>
                      <div className="mono small finding-raw">{x.full}</div>
                    </details>
                  ) : null}
                </div>
              </details>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Module config editor
// ---------------------------------------------------------------------------

/** The module switch names its state and who it applies to: "Turned off for all agents", "Turned on for web-01". */
export function switchLabel(enabled: boolean, audience: string): string {
  return `${enabled ? 'Turned on' : 'Turned off'} for ${audience}`;
}

/**
 * What depends on a module: the kinds of events it feeds, and, when it is off or failing, which hosts those events
 * stop coming from. How many detection rules read them is not known here: `GET /rules` does not say which events a
 * rule reads (that is in the rule's own definition), so the count is left to the rule editor's "How this rule fits".
 */
export function dependencyLines(moduleId: string, off: { enabled: boolean; audience: string }, problemHosts: string[]): { feeds: string[]; warning: string | null } {
  const feeds = categoriesOfModule(moduleId);
  if (feeds.length === 0) return { feeds, warning: null };
  const what = feeds.slice(0, 3).map(categoryLabel).join(', ');
  if (!off.enabled) return { feeds, warning: `Turned off for ${off.audience}: detection rules that read ${what} cannot fire there unless another data source supplies them.` };
  if (problemHosts.length) {
    const shown = problemHosts.length > 3 ? `${problemHosts.slice(0, 3).join(', ')} and ${problemHosts.length - 3} more` : problemHosts.join(', ');
    return { feeds, warning: `Not working on ${shown}: detection rules that read ${what} may not fire there.` };
  }
  return { feeds, warning: null };
}

function ModuleDependents({ moduleId, enabled, audience, agents, agentId }: { moduleId: string; enabled: boolean; audience: string; agents: Agent[]; agentId?: string | null }) {
  const problemHosts = useMemo(() => [...new Set(groupFindings(moduleId, agents).filter((g) => g.impact === 'problem').flatMap((g) => g.hosts))], [moduleId, agents]);
  const { feeds, warning } = dependencyLines(moduleId, { enabled, audience }, problemHosts);
  if (feeds.length === 0) return null;
  return (
    <div className="stack-sm">
      <div className="section-title">What depends on this</div>
      <p className="dep-note">
        Feeds{' '}
        {feeds.map((c, i) => (
          <span key={c}>
            {i > 0 ? ', ' : ''}
            {CATEGORY_PAGE[c] ? <Link to={`${CATEGORY_PAGE[c]}?module=${encodeURIComponent(moduleId)}${agentId ? `&agent=${encodeURIComponent(agentId)}` : ''}`}>{categoryLabel(c)}</Link> : categoryLabel(c)}
          </span>
        ))}
        , which detection rules read. <Link to="/rules">Open the rules</Link>.
      </p>
      {warning ? (
        <div className="banner banner-warn" role="status">
          {warning}
        </div>
      ) : null}
    </div>
  );
}

function ModuleConfigEditor({
  entry,
  scopeType,
  scopeId,
  canWrite,
  systems,
  agents,
  scopeNote,
  reporters,
  scrollToFindings,
  onScrolledToFindings,
}: {
  entry: ModuleCatalogEntry;
  scopeNote?: string;
  /** The agents (with their module reports) the findings are built from. */
  reporters?: Agent[];
  /** Changes when the administrator asks to be shown how to fix what the catalog line says. */
  scrollToFindings?: boolean;
  onScrolledToFindings?: () => void;
  scopeType: ScopeType;
  scopeId: string | null;
  canWrite: boolean;
  systems: SystemRecord[];
  agents: Agent[];
}) {
  const toast = useToast();
  const m = catalogManifest(entry);
  const schema = m.config_schema && typeof m.config_schema === 'object' ? m.config_schema : EMPTY_SCHEMA;
  const allQ = useApiQuery<ListResponse<ModuleConfig>>('/module-configs', { limit: 500 });
  const effQ = useApiQuery<EffectiveConfigResponse>(scopeType === 'agent' && scopeId ? `/agents/${scopeId}/config` : null);
  const overrides = asItems(allQ.data).filter((c) => c.module_id === m.id);
  const here = overrides.find((c) => c.scope_type === scopeType && (scopeType === 'global' ? !c.scope_id : c.scope_id === scopeId));

  const initial = () => ({
    enabled: here?.enabled ?? m.enabled_by_default,
    settings: withDefaults(schema, here?.settings ?? m.default_settings ?? {}) as Record<string, unknown>,
  });
  const [state, setState] = useState(initial);
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const key = `${m.id}|${scopeType}|${scopeId}|${here?.id ?? ''}|${here?.updated_at ?? ''}`;
  const lastKey = useRef(key);
  useEffect(() => {
    if (lastKey.current !== key) {
      lastKey.current = key;
      setState(initial());
      setClientErrors({});
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const save = useApiMutation(
    () =>
      api.put<ModuleConfig>('/module-configs', {
        scope_type: scopeType,
        scope_id: scopeType === 'global' ? null : scopeId,
        module_id: m.id,
        enabled: state.enabled,
        settings: state.settings,
      }),
    {
      invalidate: ['/module-configs', '/agents', '/module-catalog'],
      onSuccess: () => toast.success(`Configuration of ${m.name} saved`, 'Affected agents pick it up with their next heartbeat.'),
    },
  );
  const del = useApiMutation((id: string) => api.del(`/module-configs/${id}`), {
    invalidate: ['/module-configs', '/agents'],
    onSuccess: () => toast.success('Now using inherited settings', 'The value from the broader level applies again.'),
    onError: (e) => toast.error('Could not switch to inherited settings', e.message),
  });

  const serverErrors: Record<string, string> = {};
  if (save.error instanceof ApiError) {
    for (const [k, v] of Object.entries(save.error.fieldErrors())) serverErrors[k.replace(/^settings\.?/, '')] = v;
  }
  const errors = { ...serverErrors, ...clientErrors };
  const needsScopeId = scopeType !== 'global' && !scopeId;
  const audience = scopeName(scopeType, scopeId, systems, agents);
  const level = levelState(m.id, scopeType, scopeId, overrides, agents, systems);
  const levelWording = levelText(level, scopeType, m.enabled_by_default);
  const effectiveSource = effQ.data?.source_scope?.[m.id];

  function submit(e: FormEvent) {
    e.preventDefault();
    const errs = validateSchema(schema, state.settings);
    setClientErrors(errs);
    if (Object.keys(errs).length === 0) save.mutate();
  }

  return (
    <div className="stack">
      <div>
        <div className="row-between">
          <div>
            <h3 style={{ fontSize: 'calc(var(--fs) + 2px)' }}>{m.name}</h3>
            <div className="mono small faint">
              {m.id} · v{m.version}
            </div>
          </div>
          <div className="row">
            {m.platforms.length ? m.platforms.map((p) => <OsBadge key={p} os={p} />) : <Badge tone="neutral">Cross-platform</Badge>}
          </div>
        </div>
        {m.description ? <p className="muted">{m.description}</p> : null}
      </div>

      <ModuleFindings moduleId={m.id} agents={reporters ?? []} scrollTo={scrollToFindings} onScrolled={onScrolledToFindings} />
      <ModuleDependents moduleId={m.id} enabled={effectiveEnabled(m.id, scopeType, scopeId, overrides, agents, m.enabled_by_default).enabled} audience={audience} agents={reporters ?? []} agentId={scopeType === 'agent' ? scopeId : null} />

      {needsScopeId ? (
        <div className="banner banner-info" role="status">
          Choose {scopeType === 'system' ? 'a system' : 'an agent'} to see and change its settings.
        </div>
      ) : null}
      {needsScopeId ? null : <div className="section-title">Where this module is customised</div>}
      {needsScopeId ? null : <QueryState query={allQ} compact skeletonRows={2}>
        {() => (
          <div className="stack-sm">
            {overrides.length === 0 ? (
              <span className="muted small">Built-in defaults are in use everywhere ({m.enabled_by_default ? 'turned on' : 'turned off'} by default).</span>
            ) : (
              <ul className="stack-sm" style={{ margin: 0, paddingLeft: 18 }}>
                {overrides.map((o) => (
                  <li key={o.id} className="small">
                    <strong>{scopeLabel(o.scope_type, o.scope_id, systems, agents)}</strong> — {o.enabled ? 'turned on' : 'turned off'}, updated <Time value={o.updated_at} />
                  </li>
                ))}
              </ul>
            )}
            {scopeType === 'agent' && scopeId ? (
              effQ.isError ? (
                <ErrorPanel error={effQ.error} compact />
              ) : effectiveSource ? (
                <span className="small">
                  This agent currently uses the settings of: <Badge tone="accent">{effectiveSource === 'global' ? 'All agents' : humanize(effectiveSource)}</Badge>
                </span>
              ) : null
            ) : null}
            <span className="small">
              At this level:{' '}
              <Badge tone={level.kind === 'custom' ? 'accent' : 'muted'} title={levelWording.title}>{levelWording.label}</Badge>
            </span>
          </div>
        )}
      </QueryState>}

      {needsScopeId ? null : (
        <form className="stack" onSubmit={submit} noValidate>
          <Switch
            checked={state.enabled}
            disabled={!canWrite}
            onChange={(v) => setState({ ...state, enabled: v })}
            label={switchLabel(state.enabled, audience)}
          />
          <SchemaForm schema={schema} value={state.settings} onChange={(v) => setState({ ...state, settings: v })} errors={errors} disabled={!canWrite} idPrefix={`mc-${m.id}`} />
          <InlineError error={save.error && Object.keys(serverErrors).length === 0 ? save.error : null} />
          {canWrite ? (
            <div className="form-actions">
              {here ? (
                <ConfirmButton
                  variant="ghost"
                  icon={<Trash2 size={14} />}
                  title="Use inherited settings?"
                  message={<>The settings of <span className="mono">{m.id}</span> made for {audience} are removed. The broader level (or the built-in default) applies again.</>}
                  confirmLabel="Use inherited settings"
                  onConfirm={() => del.mutateAsync(here.id)}
                >
                  Use inherited settings
                </ConfirmButton>
              ) : null}
              <Button variant="ghost" onClick={() => setState(initial())}>
                Reset
              </Button>
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                {here ? 'Save changes' : `Customise for ${audience}`}
              </Button>
            </div>
          ) : (
            <p className="small muted">You can look at these settings but not change them (requires the modules:write permission).</p>
          )}
        </form>
      )}

      <div className="section-title">What agents report for this module</div>
      <CapabilityTable entry={entry} scopeNote={scopeNote} />
      {m.permissions.length ? (
        <KeyValue items={[['Required privileges', <span className="mono small">{m.permissions.join(', ')}</span>]]} />
      ) : null}
      {m.docs ? (
        <details>
          <summary className="section-title" style={{ cursor: 'pointer' }}>
            Documentation
          </summary>
          <Markdown source={m.docs} />
        </details>
      ) : null}
    </div>
  );
}

function CapabilityTable({ entry, scopeNote }: { entry: ModuleCatalogEntry; scopeNote?: string }) {
  const sum = entry.capability_summary ?? {};
  const rows: { os: OsFamily; cap: string; counts: Partial<Record<CapabilityStatus, number>> }[] = [];
  for (const os of ['windows', 'linux'] as OsFamily[]) {
    for (const [cap, counts] of Object.entries(sum[os] ?? {})) rows.push({ os, cap, counts: counts ?? {} });
  }
  if (rows.length === 0) return <p className="muted small">No capability reports yet.</p>;
  return (
    <div className="table-wrap">
      <table className="table dense cap-report">
        <thead>
          <tr>
            <th>Capability</th>
            <th>Agents reporting</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.os}-${r.cap}`}>
              <td>
                <div className="mono cap-report-name" title={r.cap}>{r.cap}</div>
                <OsBadge os={r.os} />
              </td>
              <td>
                <div className="cap-counts">
                  {CAP_STATUSES.filter((s) => r.counts[s]).map((s) => (
                    <span key={s} className="cap-count" title={`${r.counts[s]} ${r.counts[s] === 1 ? 'agent reports' : 'agents report'} this as ${humanize(s).toLowerCase()}`}>
                      <CapabilityBadge status={s} />
                      <span className="mono">{r.counts[s]}</span>
                    </span>
                  ))}
                  {CAP_STATUSES.every((s) => !r.counts[s]) ? <span className="faint">—</span> : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="field-hint">
        {scopeNote ?? 'Number of agents reporting each status.'} How each host does it, and why, is on that agent’s page.
      </p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Agent policy editor
// ---------------------------------------------------------------------------

type Tri = '' | 'true' | 'false';
interface PolicyFormState {
  heartbeat_interval_secs: string;
  batch_max_events: string;
  batch_max_delay_ms: string;
  buffer_max_mb: string;
  collect_cmdline: Tri;
  collect_raw: Tri;
  collect_usernames: Tri;
  redact_patterns: string;
  max_field_len: string;
}

function policyToForm(p: AgentPolicy['policy'] | undefined): PolicyFormState {
  const pr = (p?.privacy ?? {}) as Partial<NonNullable<AgentPolicy['policy']['privacy']>>;
  const tri = (b: boolean | undefined): Tri => (b === undefined ? '' : b ? 'true' : 'false');
  const s = (n: number | undefined) => (n === undefined || n === null ? '' : String(n));
  return {
    heartbeat_interval_secs: s(p?.heartbeat_interval_secs),
    batch_max_events: s(p?.batch_max_events),
    batch_max_delay_ms: s(p?.batch_max_delay_ms),
    buffer_max_mb: s(p?.buffer_max_mb),
    collect_cmdline: tri(pr.collect_cmdline),
    collect_raw: tri(pr.collect_raw),
    collect_usernames: tri(pr.collect_usernames),
    redact_patterns: (pr.redact_patterns ?? []).join('\n'),
    max_field_len: s(pr.max_field_len),
  };
}

function formToPolicy(f: PolicyFormState): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const num = (k: keyof PolicyFormState, target: Record<string, unknown>, name: string) => {
    if (f[k] !== '') target[name] = Number(f[k]);
  };
  num('heartbeat_interval_secs', out, 'heartbeat_interval_secs');
  num('batch_max_events', out, 'batch_max_events');
  num('batch_max_delay_ms', out, 'batch_max_delay_ms');
  num('buffer_max_mb', out, 'buffer_max_mb');
  const privacy: Record<string, unknown> = {};
  for (const k of ['collect_cmdline', 'collect_raw', 'collect_usernames'] as const) if (f[k] !== '') privacy[k] = f[k] === 'true';
  const pats = f.redact_patterns.split('\n').map((s) => s.trim()).filter(Boolean);
  if (pats.length) privacy.redact_patterns = pats;
  num('max_field_len', privacy, 'max_field_len');
  if (Object.keys(privacy).length) out.privacy = privacy;
  return out;
}

function triOptions(inherited?: string) {
  return [
    { value: '', label: inherited ? `Inherit (currently: ${inherited})` : 'Inherit' },
    { value: 'true', label: 'Yes' },
    { value: 'false', label: 'No' },
  ];
}

/** Built-in values of the privacy policy (crates/ilios-core/src/agent.rs) used when no level sets a key. */
const BUILTIN_PRIVACY: Record<string, boolean | number> = { collect_cmdline: true, collect_raw: false, collect_usernames: true, max_field_len: 8192 };

/**
 * What an empty ("inherit") field resolves to: the nearest broader level that sets the key, else the built-in default.
 * `value` is undefined when nothing is known (no broader level and no documented default).
 */
export function inheritedPolicyValue(
  key: string,
  section: 'privacy' | 'top',
  scopeType: ScopeType,
  scopeId: string | null,
  policies: AgentPolicy[],
  agents: Agent[],
  systems: SystemRecord[],
): { value: boolean | number | undefined; from: string } {
  const sysId = scopeType === 'agent' ? (agents.find((a) => a.id === scopeId)?.system_id ?? null) : scopeType === 'system' ? scopeId : null;
  const levels: { t: ScopeType; id: string | null; from: string }[] = [];
  if (scopeType === 'agent' && sysId) levels.push({ t: 'system', id: sysId, from: systems.find((x) => x.id === sysId)?.name ?? 'its system' });
  if (scopeType !== 'global') levels.push({ t: 'global', id: null, from: 'all agents' });
  for (const l of levels) {
    const p = policies.find((x) => x.scope_type === l.t && (l.t === 'global' ? !x.scope_id : x.scope_id === l.id));
    const src = (section === 'privacy' ? (p?.policy?.privacy as Record<string, unknown> | undefined) : (p?.policy as Record<string, unknown> | undefined)) ?? {};
    const v = src[key];
    if (typeof v === 'boolean' || typeof v === 'number') return { value: v, from: l.from };
  }
  return { value: section === 'privacy' ? BUILTIN_PRIVACY[key] : undefined, from: 'the built-in default' };
}

function AgentPolicyEditor({ scopeType, scopeId, canWrite }: { scopeType: ScopeType; scopeId: string | null; canWrite: boolean }) {
  const toast = useToast();
  const disabledScope = scopeType !== 'global' && !scopeId;
  const q = useApiQuery<ListResponse<AgentPolicy>>(disabledScope ? null : '/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? undefined : scopeId ?? undefined });
  const current = asItems(q.data).find((p) => p.scope_type === scopeType && (scopeType === 'global' ? !p.scope_id : p.scope_id === scopeId));
  const allPolQ = useApiQuery<ListResponse<AgentPolicy>>(disabledScope ? null : '/agent-policies', { limit: 500 });
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  const [f, setF] = useState<PolicyFormState>(() => policyToForm(current?.policy));
  const k = `${scopeType}|${scopeId}|${current?.id ?? ''}|${current?.updated_at ?? ''}`;
  const lastK = useRef(k);
  useEffect(() => {
    if (lastK.current !== k) {
      lastK.current = k;
      setF(policyToForm(current?.policy));
    }
  }, [k, current]);
  const save = useApiMutation(
    () => api.put('/agent-policies', { scope_type: scopeType, scope_id: scopeType === 'global' ? null : scopeId, policy: formToPolicy(f) }),
    {
      invalidate: ['/agent-policies', '/agents'],
      onSuccess: () => toast.success('Privacy & agent policy saved'),
    },
  );
  const fe: Record<string, string> = {};
  if (save.error) for (const [key, v] of Object.entries(save.error.fieldErrors())) fe[key.replace(/^policy\./, '').replace(/^privacy\./, '')] = v;

  if (disabledScope) return <div className="banner banner-info">Choose {scopeType === 'system' ? 'a system' : 'an agent'} above to edit its privacy and agent policy.</div>;
  const dis = !canWrite;
  const inh = (key: string, section: 'privacy' | 'top') =>
    inheritedPolicyValue(key, section, scopeType, scopeId, asItems(allPolQ.data), asItems(agQ.data), asItems(sysQ.data));
  const triInherit = (key: string) => {
    const r = inh(key, 'privacy');
    return typeof r.value === 'boolean' ? `${r.value ? 'Yes' : 'No'}, ${r.from === 'the built-in default' ? 'built-in default' : `from ${r.from}`}` : undefined;
  };
  const numHint = (key: string, section: 'privacy' | 'top') => {
    const r = inh(key, section);
    return typeof r.value === 'number'
      ? `Leave empty to inherit (currently ${r.value}, ${r.from === 'the built-in default' ? 'built-in default' : `from ${r.from}`})`
      : 'Leave empty to inherit';
  };
  const numField = (key: keyof PolicyFormState, label: string, hint?: string) => (
    <Field label={label} htmlFor={`ap-${key}`} hint={hint ?? numHint(key, key === 'max_field_len' ? 'privacy' : 'top')} error={fe[key]}>
      <Input id={`ap-${key}`} mono type="number" min={0} disabled={dis} value={f[key]} onChange={(e) => setF({ ...f, [key]: e.target.value })} />
    </Field>
  );
  const advancedKeys: (keyof PolicyFormState)[] = ['heartbeat_interval_secs', 'batch_max_events', 'batch_max_delay_ms', 'buffer_max_mb'];
  const advancedBusy = advancedKeys.some((k) => f[k] !== '' || fe[k]);
  return (
    <QueryState query={q} skeletonRows={4}>
      {() => (
        <form
          className="stack"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <p className="small muted" style={{ margin: 0 }}>
            Choose what the agents collect and send. Empty fields inherit the value from the broader level.
            {current ? (
              <>
                {' '}
                Last changed <Time value={current.updated_at} />.
              </>
            ) : (
              ' Nothing has been customised here yet.'
            )}
          </p>
          <div className="section-title">What is collected (enforced on the host)</div>
          <div className="form-grid">
            <Field label="Collect command lines" htmlFor="ap-cmd" hint="Full command lines of started processes. They can contain secrets.">
              <Select id="ap-cmd" disabled={dis} value={f.collect_cmdline} onChange={(e) => setF({ ...f, collect_cmdline: e.target.value as Tri })} options={triOptions(triInherit('collect_cmdline'))} />
            </Field>
            <Field label="Collect user names" htmlFor="ap-users" hint="When off, user names are replaced by a stable salted hash.">
              <Select id="ap-users" disabled={dis} value={f.collect_usernames} onChange={(e) => setF({ ...f, collect_usernames: e.target.value as Tri })} options={triOptions(triInherit('collect_usernames'))} />
            </Field>
            <Field label="Collect raw records" htmlFor="ap-raw" hint="The untouched operating-system record next to each event. Larger, and may hold more personal data.">
              <Select id="ap-raw" disabled={dis} value={f.collect_raw} onChange={(e) => setF({ ...f, collect_raw: e.target.value as Tri })} options={triOptions(triInherit('collect_raw'))} />
            </Field>
            {numField('max_field_len', 'Longest text kept per field (characters)')}
            <Field label="Redaction patterns" htmlFor="ap-redact" className="full" hint="One regular expression per line, case-insensitive. Matching text is blanked before it leaves the host. Empty = inherited (by default passwords, tokens and URL credentials)." error={fe.redact_patterns}>
              <Textarea id="ap-redact" mono rows={4} disabled={dis} value={f.redact_patterns} onChange={(e) => setF({ ...f, redact_patterns: e.target.value })} />
            </Field>
          </div>
          <Disclosure key={advancedBusy ? 'adv-open' : 'adv'} title="Advanced" id="ap-advanced" defaultOpen={advancedBusy}>
            <p className="small muted" style={{ marginTop: 0 }}>Transport tuning. The defaults suit most installations.</p>
            <div className="form-grid">
              {numField('heartbeat_interval_secs', 'Heartbeat interval (seconds)')}
              {numField('batch_max_events', 'Events per batch (maximum)')}
              {numField('batch_max_delay_ms', 'Batch delay (maximum, ms)')}
              {numField('buffer_max_mb', 'Local buffer limit (MiB)')}
            </div>
          </Disclosure>
          <InlineError error={save.error && Object.keys(fe).length === 0 ? save.error : null} />
          {canWrite ? (
            <div className="form-actions">
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                Save privacy &amp; agent policy
              </Button>
            </div>
          ) : null}
        </form>
      )}
    </QueryState>
  );
}

// ---------------------------------------------------------------------------
// Agent modules tab
// ---------------------------------------------------------------------------

const LAYER_NOTE = 'Settings for one agent win over those of its system, which win over the settings for all agents.';

/** Privacy and agent runtime policy, at the same levels as the module settings. */
function PolicyTab({ canWrite }: { canWrite: boolean }) {
  const [u, setU] = useUrlState({ scope_type: 'global', scope_id: '' });
  const scopeType = (['global', 'system', 'agent'].includes(u.scope_type) ? u.scope_type : 'global') as ScopeType;
  const scopeId = scopeType === 'global' ? null : u.scope_id || null;
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  return (
    <div className="stack">
      <InSummarySlot>
        <Summary tone="neutral">These settings decide what agents may collect and send: command lines, user names, raw records and what is redacted. They apply to the level you choose below.</Summary>
      </InSummarySlot>
      <Panel>
        <div className="stack-sm">
          <ScopeBar scopeType={scopeType} scopeId={u.scope_id} onChange={(t, id) => setU({ scope_type: t, scope_id: id })} />
          <p className="layer-note">{LAYER_NOTE}</p>
        </div>
      </Panel>
      <Panel title={`Privacy & agent policy — ${scopeLabel(scopeType, scopeId, asItems(sysQ.data), asItems(agQ.data))}`}>
        <AgentPolicyEditor scopeType={scopeType} scopeId={scopeId} canWrite={canWrite} />
      </Panel>
    </div>
  );
}

function AgentModulesTab({ canWrite }: { canWrite: boolean }) {
  const [u, setU] = useUrlState({ scope_type: 'global', scope_id: '', os: '', module: '' });
  const scopeType = (['global', 'system', 'agent'].includes(u.scope_type) ? u.scope_type : 'global') as ScopeType;
  const scopeId = scopeType === 'global' ? null : u.scope_id || null;
  const catQ = useApiQuery<ListResponse<ModuleCatalogEntry>>('/module-catalog', { os: u.os });
  const sysQ = useApiQuery<ListResponse<SystemRecord>>('/systems', { limit: 500 });
  const agQ = useApiQuery<ListResponse<Agent>>('/agents', { limit: 500 });
  const systems = asItems(sysQ.data);
  const agents = asItems(agQ.data);
  const entries = asItems(catQ.data);
  const cfgQ = useApiQuery<ListResponse<ModuleConfig>>('/module-configs', { limit: 500 });
  const allConfigs = useMemo(() => asItems(cfgQ.data), [cfgQ.data]);
  const selected = entries.find((e) => catalogManifest(e).id === u.module) ?? null;

  // The health line looks at the reports of the agents in view: one agent, the agents of one system, or
  // (all agents, up to DETAIL_AGENTS_MAX of them) every agent, so the verdict for the same hosts is the same
  // in every scope. The reports are the `/agents/{id}` details the agent pages use, under the same keys.
  // "One agent" or "One system" without a pick yet looks at the same hosts as "All agents".
  const viewType: ScopeType = scopeId ? scopeType : 'global';
  const scoped = viewType !== 'global';
  const detailIds = useMemo(() => {
    if (viewType === 'agent') return scopeId ? [scopeId] : [];
    if (viewType === 'system') return scopeId ? agents.filter((a) => a.system_id === scopeId).slice(0, DETAIL_AGENTS_MAX).map((a) => a.id) : [];
    if (agents.length === 0 || agents.length > DETAIL_AGENTS_MAX) return [];
    return agents.filter((a) => !u.os || a.os_family === u.os).map((a) => a.id);
  }, [viewType, scopeId, agents, u.os]);
  const detailQs = useQueries({
    queries: detailIds.map((id) => ({
      queryKey: apiKey(`/agents/${id}`),
      // no abort signal: a remount (StrictMode in development) must reuse the request in flight, not repeat it
      queryFn: () => api.get<Agent>(`/agents/${id}`),
      staleTime: 30_000,
    })),
  });
  const fleetSize = agents.length;
  const detailPending = agQ.isPending || detailQs.some((q) => q.isPending);
  const detailUsable = detailIds.length > 0 && detailQs.some((q) => q.data);
  const scopedAgentCount = viewType === 'system' ? agents.filter((a) => a.system_id === scopeId).length : detailIds.length;
  const scopeActive = scoped;
  const scopedAgents = detailQs.flatMap((q) => (q.data ? [q.data] : []));
  /** Counts for the chosen agents once they are loaded; all agents otherwise. */
  const viewEntry = (e: ModuleCatalogEntry): ModuleCatalogEntry =>
    scopeActive && (detailUsable || scopedAgentCount === 0) ? entryForAgents(e, catalogManifest(e).id, scopedAgents) : e;
  const healthCtx = (e: ModuleCatalogEntry): HealthContext | undefined | 'pending' => {
    const m = catalogManifest(e);
    const eff = effectiveEnabled(m.id, viewType, scopeId, allConfigs, agents, m.enabled_by_default);
    const ctx: HealthContext = { enabled: eff.enabled, onElsewhere: eff.onElsewhere };
    if (viewType === 'global' && agQ.isPending) return 'pending';
    if (scoped || (viewType === 'global' && fleetSize > 0 && fleetSize <= DETAIL_AGENTS_MAX && detailIds.length > 0)) {
      if (detailPending) return 'pending';
      if (detailUsable || (scoped && scopedAgentCount === 0)) {
        ctx.scoped = {
          agents: scopedAgentCount,
          reports: detailQs.flatMap((q) => (q.data?.modules ?? []).filter((r) => r.manifest.id === m.id)),
        };
      }
    }
    return ctx;
  };
  const scopedPending = scoped && detailPending;
  // coverage map: a column per host (reports shared with the agent pages' cache keys), else one per OS
  const mapIds = useMemo(() => {
    const live = liveAgents(agents);
    return live.length > 0 && live.length <= HOST_COLUMNS_MAX ? live.map((a) => a.id) : [];
  }, [agents]);
  const mapQs = useQueries({
    queries: mapIds.map((id) => ({
      queryKey: apiKey(`/agents/${id}`),
      queryFn: () => api.get<Agent>(`/agents/${id}`),
      staleTime: 30_000,
    })),
  });
  const reportMap = new Map<string, ModuleReport[] | undefined>(mapIds.map((id, i) => [id, mapQs[i]?.data?.modules]));
  const coverage = buildCoverage(entries, agents, reportMap, allConfigs, systems);
  const covSummary = coverageSummary(coverage.rows, coverage.columns);
  const [fixFor, setFixFor] = useState<string | null>(null);
  const clearFix = useCallback(() => setFixFor(null), []);
  const showFix = (moduleId: string) => {
    setU({ module: moduleId });
    setFixFor(moduleId);
  };

  const cols: Column<ModuleCatalogEntry>[] = [
    {
      id: 'name',
      header: 'Module',
      cell: (e) => {
        const m = catalogManifest(e);
        return (
          <div>
            <div>{m.name}</div>
            <div className="mono faint small">{m.id}</div>
          </div>
        );
      },
      sortValue: (e) => catalogManifest(e).id,
    },
    { id: 'version', header: 'Version', cell: (e) => <span className="mono">{catalogManifest(e).version}</span>, hideBelow: 'xl' },
    { id: 'kind', header: 'Kind', cell: (e) => humanize(catalogManifest(e).kind), hideBelow: 'xl' },
    {
      id: 'platforms',
      header: 'OS',
      cell: (e) => {
        const p = catalogManifest(e).platforms;
        return p.length ? <span className="row" style={{ gap: 4 }}>{p.map((o) => <OsBadge key={o} os={o} />)}</span> : <Badge tone="neutral">Any</Badge>;
      },
    },
    {
      id: 'agents',
      header: 'Agents',
      cell: (e) => (scopeActive && scopedPending ? <span className="faint">…</span> : <span className="mono">{formatNumber(viewEntry(e).agents_reporting)}</span>),
      align: 'right',
      sortValue: (e) => viewEntry(e).agents_reporting ?? 0,
    },
    {
      id: 'caps',
      header: scopeType === 'global' || !scopeId ? 'Works on hosts' : 'Works on these hosts',
      cell: (e) => {
        const ctx = healthCtx(e);
        return ctx === 'pending' ? <span className="faint small">Checking…</span> : <CapSummary entry={e} os={(u.os as OsFamily | '') || ''} ctx={ctx} onShowFix={showFix} />;
      },
      hideBelow: 'sm',
    },
    {
      id: 'feeds',
      header: 'Feeds',
      hideBelow: '2xl',
      cell: (e) => {
        const cats = categoriesOfModule(catalogManifest(e).id);
        return cats.length ? <span className="small">{cats.slice(0, 3).map(categoryLabel).join(', ')}{cats.length > 3 ? ` and ${cats.length - 3} more` : ''}</span> : <span className="faint small">—</span>;
      },
    },
    {
      id: 'scope',
      header: 'At this level',
      cell: (e) => {
        if (scopeType !== 'global' && !scopeId) return <span className="faint small">—</span>;
        const st = levelState(catalogManifest(e).id, scopeType, scopeId, allConfigs, agents, systems);
        const w = levelText(st, scopeType, catalogManifest(e).enabled_by_default);
        return st.kind === 'custom' ? <Badge tone="accent" title={w.title}>{w.label}</Badge> : <span className="faint small" title={w.title}>{w.label}</span>;
      },
    },
  ];

  const openCell = (row: CoverageRow, col: CoverageColumn) => {
    if (col.kind === 'host') {
      setU({ scope_type: 'agent', scope_id: col.agentId ?? '', module: row.id, os: '' });
      if (row.cells[col.key]?.state === 'attention') setFixFor(row.id);
    } else {
      setU({ scope_type: 'global', scope_id: '', module: row.id, os: col.os ?? '' });
    }
  };
  const activeCol = scopeType === 'agent' && scopeId ? scopeId : u.os || null;

  return (
    <div className="stack">
      <InSummarySlot>
        {coverage.columns.length > 0 ? (
          <Summary tone={covSummary.tone}>{covSummary.sentence}</Summary>
        ) : agQ.isSuccess ? (
          <Summary tone="neutral">
            No host is reporting yet, so there is nothing to show coverage for. <Link to="/agents/enroll">Add a host</Link>.
          </Summary>
        ) : null}
      </InSummarySlot>
      <Panel>
        <div className="stack-sm">
          <div className="row-between">
            <ScopeBar scopeType={scopeType} scopeId={u.scope_id} onChange={(t, id) => setU({ scope_type: t, scope_id: id })} />
            <div style={{ flex: '0 0 auto', minWidth: 140 }}>
              <OsSelect value={u.os} onChange={(v) => setU({ os: v })} />
            </div>
          </div>
          <p className="layer-note">{LAYER_NOTE}</p>
        </div>
      </Panel>
      <div className="mod-layout">
        <div className={`stack mod-main${coverage.columns.length > 0 ? ' has-map' : ''}`}>
        {coverage.columns.length > 0 ? (
          <Panel title="What is collected where">
            <CoverageMap rows={coverage.rows} columns={coverage.columns} onOpen={openCell} activeModule={u.module || null} activeColumn={activeCol} />
            {coverage.columns[0]?.kind === 'os' ? (
              <p className="dep-note" style={{ marginTop: 8 }}>
                With more than {HOST_COLUMNS_MAX} hosts the map shows one column per operating system, from the server’s counts. Choose a system or an agent above to see single hosts.
              </p>
            ) : null}
          </Panel>
        ) : null}
        <Panel title="Agent module catalog" flush>
          <QueryState
            query={catQ}
            isEmpty={(d) => asItems(d).length === 0}
            empty={<EmptyState title="No agent modules known yet">The catalog is built from the module reports of enrolled agents.</EmptyState>}
          >
            {(d) => (
              <DataTable
                columns={cols}
                rows={asItems(d)}
                rowKey={(e) => catalogManifest(e).id}
                onRowClick={(e) => setU({ module: catalogManifest(e).id })}
                activeKey={u.module || null}
              />
            )}
          </QueryState>
        </Panel>
        </div>
        <Panel title="Configuration" className="mod-detail">
          {selected ? (
            <ModuleConfigEditor
              entry={viewEntry(selected)}
              scopeNote={scopeActive ? `Number of agents of ${scopeName(scopeType, scopeId, systems, agents)} reporting each status.` : undefined}
              scopeType={scopeType}
              scopeId={scopeId}
              canWrite={canWrite}
              systems={systems}
              agents={agents}
              reporters={scopedAgents}
              scrollToFindings={fixFor === catalogManifest(selected).id}
              onScrolledToFindings={clearFix}
            />
          ) : catQ.isPending ? (
            <Skeleton rows={4} />
          ) : (
            <p className="muted">Select a module to view and edit its configuration at the chosen scope.</p>
          )}
        </Panel>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Server modules & plugins
// ---------------------------------------------------------------------------

const SIG_TONE: Record<SignatureStatus, 'neutral' | 'good' | 'warn' | 'bad'> = {
  builtin: 'neutral',
  verified: 'good',
  unsigned: 'warn',
  invalid: 'bad',
  untrusted_signer: 'bad',
};

function SignatureBadge({ status, signer }: { status: SignatureStatus | string; signer?: string | null }) {
  return (
    <Badge tone={SIG_TONE[status as SignatureStatus] ?? 'neutral'} title={signer ? `Signed by ${signer}` : undefined}>
      {status === 'builtin' ? 'Built-in' : humanize(status)}
    </Badge>
  );
}

/** Why the enable switch of a server module is not usable (null = usable). */
export function toggleBlockReason(m: ServerModule): string | null {
  // `toggle_supported` is derived on the server from the same rule PATCH enforces.
  if (!m.toggle_supported) {
    return m.id === 'core.server'
      ? 'The server core module cannot be disabled.'
      : 'This built-in module is always on; detection is controlled through rules and settings.';
  }
  if (m.source === 'plugin' && !m.enabled && m.signature_status !== 'verified') {
    return 'Plugins can only be enabled when their signature is verified by a trusted signer.';
  }
  return null;
}

/** Server refusal of a module action, with its code and details (missing / required_by). */
function RefusalBanner({ title, error, onDismiss }: { title: string; error: ApiError; onDismiss: () => void }) {
  const d = (error.details ?? {}) as { missing?: unknown; required_by?: unknown };
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String).join(', ') : null);
  const missing = list(d.missing);
  const requiredBy = list(d.required_by);
  return (
    <div className="banner banner-error" role="alert">
      <div style={{ flex: 1 }}>
        <strong>{title}</strong> <span className="mono small">{error.code}</span>
        <div>{error.message}</div>
        {missing ? <div className="small">Enable first: <span className="mono">{missing}</span></div> : null}
        {requiredBy ? <div className="small">Required by: <span className="mono">{requiredBy}</span></div> : null}
      </div>
      <Button size="sm" variant="ghost" onClick={onDismiss}>
        Dismiss
      </Button>
    </div>
  );
}

function ModuleSettingsDialog({ id, canWrite, onClose }: { id: string; canWrite: boolean; onClose: () => void }) {
  // the list has no manifest: the settings schema comes from the detail
  const q = useApiQuery<ServerModule>(`/modules/${encodeURIComponent(id)}`, undefined, { placeholderData: undefined });
  return (
    <Modal open wide onOpenChange={(o) => !o && onClose()} title={`Settings — ${q.data?.name ?? id}`}>
      <QueryState query={q}>{(m) => <ModuleSettingsForm mod={m} canWrite={canWrite} onClose={onClose} />}</QueryState>
    </Modal>
  );
}

function ModuleSettingsForm({ mod, canWrite, onClose }: { mod: ServerModule; canWrite: boolean; onClose: () => void }) {
  const toast = useToast();
  const schema = mod.manifest?.config_schema ?? EMPTY_SCHEMA;
  const [settings, setSettings] = useState<Record<string, unknown>>(
    () => withDefaults(schema, mod.settings ?? mod.manifest?.default_settings ?? {}) as Record<string, unknown>,
  );
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const save = useApiMutation(() => api.patch<ServerModule>(`/modules/${encodeURIComponent(mod.id)}`, { settings }), {
    invalidate: ['/modules'],
    onSuccess: () => {
      toast.success(`Settings of ${mod.name} saved`);
      onClose();
    },
  });
  const refusal = egressRefusal(save.error);
  const serverErrors: Record<string, string> = {};
  if (save.error && !refusal) for (const [k, v] of Object.entries(save.error.fieldErrors())) serverErrors[k.replace(/^settings\.?/, '')] = v;
  // the server reports schema mismatches as one message under "settings"
  const settingsError = serverErrors[''];
  delete serverErrors[''];
  return (
    <form
      className="stack"
      onSubmit={(e) => {
        e.preventDefault();
        const errs = validateSchema(schema, settings);
        setClientErrors(errs);
        if (Object.keys(errs).length === 0) save.mutate();
      }}
    >
      {Object.keys(schema.properties ?? {}).length === 0 ? <p className="muted">This module declares no settings.</p> : null}
      <SchemaForm schema={schema} value={settings} onChange={setSettings} errors={{ ...serverErrors, ...clientErrors }} disabled={!canWrite} secretMode="edit" idPrefix={`sm-${mod.id}`} />
      {settingsError ? (
        <div className="banner banner-error" role="alert">
          {settingsError}
        </div>
      ) : null}
      {refusal ? <EgressRefusalBanner refusal={refusal} /> : null}
      <InlineError error={save.error && !refusal && Object.keys(save.error.fieldErrors()).length === 0 ? save.error : null} />
      {canWrite ? (
        <div className="form-actions">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" loading={save.isPending}>
            Save
          </Button>
        </div>
      ) : null}
    </form>
  );
}

function ModuleDetailDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useApiQuery<ServerModule>(`/modules/${encodeURIComponent(id)}`, undefined, { placeholderData: undefined });
  return (
    <Drawer open onOpenChange={(o) => !o && onClose()} title={<span className="mono">{id}</span>}>
      <QueryState query={q}>
        {(m) => (
          <div className="stack">
            {m.description ? <p className="muted" style={{ margin: 0 }}>{m.description}</p> : null}
            <KeyValue
              items={[
                ['Name', m.name],
                ['Version', <span className="mono">{m.version}</span>],
                ['Kind', humanize(m.kind)],
                ['Source', humanize(m.source)],
                ['Enabled', m.enabled ? 'Yes' : 'No'],
                ['Running', m.source === 'plugin' ? (m.running ? 'Loaded in the sandbox' : 'Not loaded') : null],
                ['Plugin kind', m.plugin?.plugin_kind ? <span className="mono">{String(m.plugin.plugin_kind)}</span> : null],
                ['Signature', <SignatureBadge status={m.signature_status} signer={m.signer_name} />],
                ['Signer', m.signer_name],
                ['Package SHA-256', m.sha256 ? <span className="mono break small">{m.sha256}</span> : null],
                ['Health', <HealthBadge state={m.health?.state} detail={m.health?.detail} />],
                ['Health detail', m.health?.detail],
                ['Enable switch', toggleBlockReason({ ...m, enabled: true }) === null ? 'Supported' : 'Not supported (always on)'],
                ['Settings', m.id === 'ai.analysis' ? 'The AI policy (AI center)' : m.settings_supported ? 'Editable here' : 'None here (configured in their own pages)'],
                ['Installed', <Time value={m.installed_at} absolute />],
                ['Updated', <Time value={m.updated_at} absolute />],
              ]}
            />
            {m.manifest?.docs ? <Markdown source={m.manifest.docs} /> : null}
            {m.manifest?.config_schema && Object.keys(m.manifest.config_schema.properties ?? {}).length ? (
              <>
                <div className="section-title">Settings schema</div>
                <JsonView value={m.manifest.config_schema} />
              </>
            ) : null}
            <div className="section-title">Manifest</div>
            <JsonView value={m.manifest} />
          </div>
        )}
      </QueryState>
    </Drawer>
  );
}

function ServerModulesTab({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const [f, setF] = useUrlState({ kind: '', source: '', smod: '' });
  const q = useApiQuery<ServerModule[]>('/modules', { kind: f.kind, source: f.source });
  const [settingsFor, setSettingsFor] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [refusal, setRefusal] = useState<{ title: string; error: ApiError } | null>(null);
  const [installed, setInstalled] = useState<InstalledModule | null>(null);

  const toggle = useApiMutation(
    (v: { id: string; enabled: boolean }) => api.patch<ServerModule>(`/modules/${encodeURIComponent(v.id)}`, { enabled: v.enabled }),
    {
      invalidate: ['/modules'],
      onSuccess: (m) => {
        setRefusal(null);
        toast.success(`${m.name} ${m.enabled ? 'enabled' : 'disabled'}`);
      },
      onError: (e, v) => setRefusal({ title: `Could not ${v.enabled ? 'enable' : 'disable'} ${v.id}`, error: e }),
    },
  );
  const del = useApiMutation((id: string) => api.del(`/modules/${encodeURIComponent(id)}`), {
    invalidate: ['/modules', '/modules/signers'],
    onSuccess: () => {
      setRefusal(null);
      toast.success('Plugin removed');
    },
    onError: (e, id) => setRefusal({ title: `Could not remove ${id}`, error: e }),
  });
  const upload = useApiMutation(
    (f: File) => {
      const fd = new FormData();
      fd.append('file', f);
      return api.upload<InstalledModule>('/modules/install', fd);
    },
    {
      invalidate: ['/modules', '/modules/signers'],
      onSuccess: (m) => {
        setInstalled(m);
        toast.success(`Plugin ${m.id} installed (disabled)`);
        setFile(null);
        if (fileRef.current) fileRef.current.value = '';
      },
    },
  );
  const uploadFieldError = upload.error?.fieldErrors().file;

  const kinds = Array.from(new Set((q.data ?? []).map((m) => m.kind))).sort();
  const cols: Column<ServerModule>[] = [
    {
      id: 'name',
      header: 'Module',
      cell: (m) => (
        <div>
          <button type="button" className="th-sort" style={{ textTransform: 'none', letterSpacing: 0, color: 'var(--link)' }} onClick={() => setF({ smod: m.id })}>
            {m.name}
          </button>
          <div className="mono faint small">{m.id}</div>
        </div>
      ),
      sortValue: (m) => m.id,
    },
    { id: 'version', header: 'Version', cell: (m) => <span className="mono">{m.version}</span>, hideBelow: 'md' },
    { id: 'kind', header: 'Kind', cell: (m) => humanize(m.kind), sortValue: (m) => m.kind },
    {
      id: 'source',
      header: 'Source',
      cell: (m) => (
        <span className="row" style={{ gap: 4 }}>
          <Badge tone={m.source === 'plugin' ? 'info' : 'neutral'}>{humanize(m.source)}</Badge>
          {m.source === 'plugin' && m.running ? <Badge tone="good">Running</Badge> : null}
        </span>
      ),
    },
    { id: 'sig', header: 'Signature', cell: (m) => <SignatureBadge status={m.signature_status} signer={m.signer_name} />, hideBelow: 'md' },
    { id: 'health', header: 'Health', cell: (m) => <HealthBadge state={m.health?.state} detail={m.health?.detail} /> },
    {
      id: 'enabled',
      header: 'Enabled',
      cell: (m) => {
        const reason = toggleBlockReason(m);
        return (
          <span title={reason ?? undefined}>
            <Switch
              checked={m.enabled}
              disabled={!canWrite || reason !== null || (toggle.isPending && toggle.variables?.id === m.id)}
              onChange={(v) => toggle.mutate({ id: m.id, enabled: v })}
              label={<span className="sr-only">Enable {m.name}</span>}
            />
          </span>
        );
      },
    },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (m) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 4, justifyContent: 'flex-end' }}>
          {m.id === 'ai.analysis' ? (
            <Link className="btn btn-sm" to="/ai" title="The ai.analysis settings are the AI policy">
              AI policy
            </Link>
          ) : m.settings_supported ? (
            <Button size="sm" icon={<Settings2 size={13} />} onClick={() => setSettingsFor(m.id)}>
              Settings
            </Button>
          ) : null}
          {canWrite && m.source === 'plugin' ? (
            <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title="Remove plugin" message={<>Remove plugin <span className="mono">{m.id}</span> and its package?</>} confirmLabel="Remove" onConfirm={() => del.mutateAsync(m.id)}>
              Remove
            </ConfirmButton>
          ) : null}
        </span>
      ),
    },
  ];

  return (
    <div className="stack">
      {q.data ? (
        <InSummarySlot>
          <Summary tone="neutral">{`${q.data.filter((m) => m.enabled).length} of ${q.data.length} server modules are on. They run on the server (detection, notifications, AI); the data sources on hosts are under Agent modules.`}</Summary>
        </InSummarySlot>
      ) : null}
      {canWrite ? (
        <Panel title="Install plugin">
          <form
            className="stack"
            onSubmit={(e) => {
              e.preventDefault();
              if (file) upload.mutate(file);
            }}
          >
            <div className="row">
              <input
                ref={fileRef}
                type="file"
                aria-label="Plugin package"
                className="input"
                style={{ maxWidth: 380, paddingTop: 4 }}
                onChange={(e) => {
                  setFile(e.target.files?.[0] ?? null);
                  upload.reset();
                  setInstalled(null);
                }}
              />
              <Button type="submit" variant="primary" icon={<Upload size={14} />} disabled={!file} loading={upload.isPending}>
                Upload
              </Button>
            </div>
            <p className="small muted" style={{ margin: 0 }}>
              Packages are verified against trusted signers and stored disabled. Only plugins with a verified signature can be enabled; they run in a WebAssembly sandbox.
            </p>
            {upload.error ? (
              <div className="banner banner-error" role="alert">
                <div>
                  <strong>Upload rejected</strong> <span className="mono small">{upload.error.code}</span>
                  <div>{uploadFieldError ?? upload.error.message}</div>
                </div>
              </div>
            ) : null}
            {installed ? (
              <div className={`banner ${installed.signature_status === 'verified' ? 'banner-info' : 'banner-warn'}`} role="status">
                Installed <span className="mono">{installed.id}</span> {installed.version} (disabled) — signature: <SignatureBadge status={installed.signature_status} signer={installed.signer_name} />
                {installed.signature_status !== 'verified' ? ' It cannot be enabled until a trusted signer verifies it.' : null}
              </div>
            ) : null}
          </form>
        </Panel>
      ) : null}
      {refusal ? <RefusalBanner title={refusal.title} error={refusal.error} onDismiss={() => setRefusal(null)} /> : null}
      <Panel title="Server modules & plugins" flush>
        <div style={{ padding: '12px 14px 0' }}>
          <Toolbar>
            <Select aria-label="Kind" value={f.kind} onChange={(e) => setF({ kind: e.target.value })} placeholder="Any kind" options={Array.from(new Set([...kinds, ...(f.kind ? [f.kind] : [])])).map((k) => ({ value: k, label: humanize(k) }))} />
            <Select aria-label="Source" value={f.source} onChange={(e) => setF({ source: e.target.value })} placeholder="Built-in and plugins" options={[{ value: 'builtin', label: 'Built-in' }, { value: 'plugin', label: 'Plugins' }]} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => <DataTable columns={cols} rows={d} rowKey={(m) => m.id} activeKey={f.smod || null} empty="No server modules match." />}
        </QueryState>
      </Panel>
      {settingsFor ? <ModuleSettingsDialog id={settingsFor} canWrite={canWrite} onClose={() => setSettingsFor(null)} /> : null}
      {f.smod ? <ModuleDetailDrawer id={f.smod} onClose={() => setF({ smod: '' })} /> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Trusted signers
// ---------------------------------------------------------------------------

function SignersTab({ canManage }: { canManage: boolean }) {
  const toast = useToast();
  const q = useApiQuery<TrustedSigner[]>('/modules/signers');
  const [form, setForm] = useState({ name: '', public_key: '' });
  const add = useApiMutation(() => api.post<TrustedSigner>('/modules/signers', { name: form.name.trim(), public_key: form.public_key.trim() }), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (s) => {
      toast.success('Trusted signer added', `Key id ${s.key_id}. Installed plugins were re-verified.`);
      setForm({ name: '', public_key: '' });
    },
  });
  const revoke = useApiMutation((id: string) => api.del<SignerRevokeResult>(`/modules/signers/${id}`), {
    invalidate: ['/modules/signers', '/modules'],
    onSuccess: (r) =>
      toast.success('Signer revoked', r?.disabled_plugins?.length ? `Disabled plugins: ${r.disabled_plugins.join(', ')}` : 'No enabled plugin was signed by this key.'),
    onError: (e) => toast.error('Could not revoke signer', e.message),
  });
  const fe = add.error?.fieldErrors() ?? {};
  const cols: Column<TrustedSigner>[] = [
    {
      id: 'name',
      header: 'Name',
      cell: (s) => (
        <div>
          <strong>{s.name}</strong>
          {s.added_by_name ? <div className="small faint">added by {s.added_by_name}</div> : null}
        </div>
      ),
      sortValue: (s) => s.name,
    },
    { id: 'kid', header: 'Key id', cell: (s) => <span className="mono small">{s.key_id || '—'}</span> },
    { id: 'key', header: 'Ed25519 public key', cell: (s) => <span className="mono small break">{s.public_key}</span>, hideBelow: 'md' },
    { id: 'plugins', header: 'Plugins', align: 'right', cell: (s) => formatNumber(s.plugin_count), sortValue: (s) => s.plugin_count },
    { id: 'added', header: 'Added', cell: (s) => <Time value={s.added_at} />, hideBelow: 'md' },
    { id: 'state', header: 'State', cell: (s) => (s.revoked_at ? <Badge tone="bad">Revoked <Time value={s.revoked_at} /></Badge> : <Badge tone="good">Trusted</Badge>) },
    {
      id: 'actions',
      header: '',
      align: 'right',
      cell: (s) =>
        canManage && !s.revoked_at ? (
          <ConfirmButton size="sm" variant="ghost" icon={<Trash2 size={14} />} title="Revoke signer" message={<>Revoke <strong>{s.name}</strong>? Enabled plugins signed by this key are disabled and can no longer be enabled.</>} confirmLabel="Revoke" onConfirm={() => revoke.mutateAsync(s.id)}>
            Revoke
          </ConfirmButton>
        ) : null,
    },
  ];
  return (
    <div className="stack">
      <InSummarySlot>
        <Summary tone="neutral">{q.data ? `${q.data.length} ${q.data.length === 1 ? 'signer is' : 'signers are'} trusted: plugins signed by anyone else are not enabled.` : 'Plugins must be signed by a trusted signer before they can be enabled.'}</Summary>
      </InSummarySlot>
      <Panel title="Trusted plugin signers" flush>
        <QueryState query={q}>{(d) => <DataTable columns={cols} rows={d} rowKey={(s) => s.id} empty="No trusted signers. Unsigned or untrusted plugins cannot be enabled." />}</QueryState>
      </Panel>
      {canManage ? (
        <Panel title="Add trusted signer">
          <form
            className="form-grid"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Field label="Name" htmlFor="sg-name" required error={fe.name}>
              <Input id="sg-name" maxLength={128} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Public key (base64 Ed25519)" htmlFor="sg-key" required error={fe.public_key}>
              <Input id="sg-key" mono value={form.public_key} onChange={(e) => setForm({ ...form, public_key: e.target.value })} />
            </Field>
            <div className="full form-actions">
              <InlineError error={add.error && Object.keys(fe).length === 0 ? add.error : null} />
              <Button type="submit" variant="primary" loading={add.isPending} disabled={!form.name.trim() || !form.public_key.trim()}>
                Add signer
              </Button>
            </div>
          </form>
        </Panel>
      ) : (
        <p className="small muted">Adding or revoking signers requires the pki:manage permission.</p>
      )}
    </div>
  );
}

export default function ModulesPage() {
  const { can } = useAuth();
  const canWrite = can('modules:write');
  const [u, setU] = useUrlState({ tab: 'agent' });
  const tab = useKnownTab(u.tab, ['agent', 'policy', 'server', 'signers'], (v) => setU({ tab: v }));
  return (
    <SummarySlotProvider>
      {(slot) => (
    <div className="stack modules-page">
      <PageHeader
        title="Modules"
        icon={<Puzzle size={20} />}
        subtitle="What each host collects and how well it works. Settings apply to all agents, one system or one agent."
        actions={<PageGuideTrigger id="page-modules" />}
      />
      {slot}
      <PageGuide id="page-modules" title="How modules fit in">
        <p>
          A module is a data source on a host: it watches one thing (processes, a log, files…) and turns it into events. Detection rules read those events,
          so a rule can only fire where the module that feeds it is on and working. The map shows, per host, which data sources do.
        </p>
        <FlowDiagram
          label="From host to detection"
          layout="pipeline"
          nodes={[
            { id: 'host', label: 'Host', sublabel: 'a Windows or Linux computer', to: '/agents' },
            { id: 'agent', label: 'Agent', sublabel: 'the service ILIOS installs there' },
            { id: 'mod', label: 'Modules', sublabel: 'data sources you switch on or off' },
            { id: 'ev', label: 'Events', sublabel: 'what happened', to: '/logs' },
            { id: 'rules', label: 'Rules', sublabel: 'decide what is suspicious', to: '/rules' },
          ]}
        />
      </PageGuide>
      <Tabs
        value={tab}
        onValueChange={(v) => setU({ tab: v })}
        tabs={[
          { value: 'agent', label: 'Agent modules', content: <AgentModulesTab canWrite={canWrite} /> },
          { value: 'policy', label: 'Privacy & agent policy', content: <PolicyTab canWrite={canWrite} /> },
          { value: 'server', label: 'Server modules & plugins', content: <ServerModulesTab canWrite={canWrite} /> },
          { value: 'signers', label: 'Trusted signers', content: <SignersTab canManage={can('pki:manage')} /> },
        ]}
      />
    </div>
      )}
    </SummarySlotProvider>
  );
}
