// "How this rule fits": what a rule reads, when it matches and what it creates, derived from the YAML text of the
// editor. Pure functions, no network. The YAML is read line by line, not parsed: the server stays the only
// authority on whether a rule is valid, this only needs the few top-level keys and the `category` / `action`
// lines inside `detect:`. Anything that cannot be read safely is left out (the caller then falls back to the
// rule's own title), never invented.

import type { Agent, ModuleCatalogEntry, NotificationChannel, NotificationPolicy, OsFamily, Severity } from '../../api/types';
import { SEVERITIES } from '../../api/types';
import { categoryCoverage, liveAgents, reachWords, type CategoryCoverage } from '../modules/dataSources';
import { silentFor } from '../agents/agentGroups';

export type RuleKind = 'match' | 'threshold' | 'sequence' | 'absence';

export interface RuleFit {
  /** Name of the rule as written (`name:`), when present. */
  name: string | null;
  severity: Severity | null;
  /** `os:` of the rule; null = both. */
  os: OsFamily | null;
  kind: RuleKind | null;
  /** Kinds of events read in the positive conditions of `detect:` (the `category:` lines), in order, unique. */
  reads: string[];
  /** Event actions named in `detect:` (`action:` lines), unique. */
  actions: string[];
  /** A plain-words reading of when the rule matches; null when it cannot be derived safely. */
  condition: string | null;
  /** Fields that extend the incident grouping key (`group_by:` at the top level). */
  groupBy: string[];
}

function scalar(v: string): string {
  return v.replace(/\s+#.*$/, '').trim().replace(/^["']|["']$/g, '');
}

/** `a`, `[a, b]` or `{...}`-free text → list of scalars. */
function list(v: string): string[] {
  const t = v.replace(/\s+#.*$/, '').trim();
  if (t.startsWith('[')) {
    return t
      .replace(/^\[/, '')
      .replace(/\].*$/, '')
      .split(',')
      .map(scalar)
      .filter(Boolean);
  }
  const s = scalar(t);
  return s ? [s] : [];
}

function unique<T>(xs: T[]): T[] {
  return xs.filter((x, i) => xs.indexOf(x) === i);
}

interface Line {
  indent: number;
  text: string;
}

/** Top-level keys (column 0) with the lines that belong to them. */
function sections(yaml: string): Map<string, Line[]> {
  const out = new Map<string, Line[]>();
  let cur: string | null = null;
  for (const raw of yaml.split(/\r?\n/)) {
    if (/^\s*(#.*)?$/.test(raw)) continue;
    const top = /^([A-Za-z_][A-Za-z0-9_]*):(.*)$/.exec(raw);
    if (top) {
      cur = top[1] as string;
      out.set(cur, [{ indent: 0, text: (top[2] ?? '').trim() }]);
      continue;
    }
    if (cur) out.get(cur)?.push({ indent: raw.length - raw.trimStart().length, text: raw.trim() });
  }
  return out;
}

/** Lines of a section outside `not:` blocks (what the rule excludes is not something it reads). */
function positiveLines(lines: Line[]): Line[] {
  const out: Line[] = [];
  let skipAbove: number | null = null;
  for (const l of lines) {
    if (skipAbove !== null) {
      if (l.indent > skipAbove) continue;
      skipAbove = null;
    }
    const t = l.text.replace(/^-\s*/, '');
    if (/^not\s*:/.test(t)) {
      // `not: {category: x}` on one line is dropped with it; a block `not:` hides what is indented under it
      if (/^not\s*:\s*$/.test(t)) skipAbove = l.indent;
      continue;
    }
    out.push(l);
  }
  return out;
}

const STRUCTURAL = new Set([
  'match', 'threshold', 'sequence', 'absence', 'where', 'category', 'action', 'group_by', 'count', 'window', 'steps', 'name',
  'trigger', 'expected', 'within', 'by', 'any', 'all', 'not', 'distinct', 'cooldown', 'across_hosts', 'kind', 'condition',
  'repeat', 'at', 'expect', 'events',
]);

const OP_WORDS: Record<string, string> = {
  contains: 'contains',
  contains_any: 'contains any of',
  contains_all: 'contains all of',
  startswith: 'starts with',
  endswith: 'ends with',
  regex: 'matches the pattern',
  in: 'is one of',
  gt: 'is above',
  gte: 'is at least',
  lt: 'is below',
  lte: 'is at most',
  exists: 'is present',
};

/** `process.name|basename: [a.exe]` → "process.name is a.exe"; null for anything that is not a plain field test. */
function fieldTest(text: string): string | null {
  const m = /^-?\s*([A-Za-z_][\w]*(?:\.[\w]+)*)((?:\|[a-z_]+)*)\s*:\s*(.+)$/.exec(text);
  if (!m) return null;
  const field = m[1] as string;
  if (STRUCTURAL.has(field)) return null;
  const ops = (m[2] ?? '').split('|').filter(Boolean);
  const values = list(m[3] as string);
  if (values.length === 0) return null;
  const op = ops.find((o) => OP_WORDS[o]);
  const verb = op ? (OP_WORDS[op] as string) : values.length > 1 ? 'is one of' : 'is';
  const shown = values.slice(0, 3).join(', ') + (values.length > 3 ? `, and ${values.length - 3} more` : '');
  return `${field} ${verb} ${shown}`;
}

function duration(v: string): string {
  const m = /^(\d+)\s*(s|m|h|d)$/.exec(v.trim());
  if (!m) return v.trim();
  const n = Number(m[1]);
  const unit = { s: 'second', m: 'minute', h: 'hour', d: 'day' }[m[2] as 's' | 'm' | 'h' | 'd'];
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

function actionWords(actions: string[]): string {
  if (actions.length === 0) return '';
  const shown = actions.slice(0, 3).map((a) => a.replace(/_/g, ' '));
  return shown.join(' or ') + (actions.length > 3 ? ` (and ${actions.length - 3} more)` : '');
}

/** The first value of `key:` in the lines (any depth). */
function valueOf(lines: Line[], key: string): string | null {
  for (const l of lines) {
    const m = new RegExp(`^-?\\s*${key}\\s*:\\s*(.+)$`).exec(l.text);
    if (m) return scalar(m[1] as string);
  }
  return null;
}

/** `category:` and `action:` values of positive lines, including the inline form `{category: x, action: y}`. */
function readsAndActions(lines: Line[]): { reads: string[]; actions: string[] } {
  const reads: string[] = [];
  const actions: string[] = [];
  for (const l of positiveLines(lines)) {
    for (const m of l.text.matchAll(/(?:^|[\s{,-])category\s*:\s*(\[[^\]]*\]|[^,}\s#][^,}#]*)/g)) reads.push(...list(m[1] as string));
    for (const m of l.text.matchAll(/(?:^|[\s{,-])action\s*:\s*(\[[^\]]*\]|[^,}\s#][^,}#]*)/g)) actions.push(...list(m[1] as string));
  }
  return { reads: unique(reads), actions: unique(actions) };
}

function describeCondition(kind: RuleKind | null, lines: Line[], actions: string[]): string | null {
  if (!kind) return null;
  const pos = positiveLines(lines);
  const tests = pos.map((l) => fieldTest(l.text)).filter((x): x is string => x !== null);
  const where = tests.length ? ` where ${tests.slice(0, 2).join(' and ')}${tests.length > 2 ? ` (and ${tests.length - 2} more conditions)` : ''}` : '';
  const what = actionWords(actions);
  if (kind === 'match') {
    if (!what) return null;
    return `a “${what}” event happens${where}`;
  }
  if (kind === 'threshold') {
    const count = valueOf(lines, 'count');
    const window = valueOf(lines, 'window');
    if (!count || !window) return null;
    const by = valueOf(lines, 'group_by');
    const same = by ? ` for the same ${list(by).join(' and ')}` : '';
    return `${count} or more ${what ? `“${what}” ` : ''}events happen${same} within ${duration(window)}`;
  }
  if (kind === 'sequence') {
    const window = valueOf(lines, 'window');
    const steps = pos.filter((l) => /^-\s*name\s*:/.test(l.text)).length;
    if (!window || steps < 2) return null;
    return `${steps} steps happen in order within ${duration(window)}`;
  }
  const within = valueOf(lines, 'within');
  if (!within) return null;
  return `a trigger event is not followed by the expected event within ${duration(within)}`;
}

/** What the YAML says about the rule; every field is null / empty when the text does not say it clearly. */
export function deriveRuleFit(yaml: string): RuleFit {
  const sec = sections(yaml);
  const top = (k: string): string | null => {
    const first = sec.get(k)?.[0]?.text;
    return first ? scalar(first) || null : null;
  };
  const sev = top('severity');
  const severity = SEVERITIES.includes(sev as Severity) ? (sev as Severity) : null;
  const osv = top('os');
  const os = osv === 'windows' || osv === 'linux' ? osv : null;
  const detect = sec.get('detect') ?? [];
  const kindKey = detect.map((l) => /^(match|threshold|sequence|absence)\s*:/.exec(l.text)?.[1]).find(Boolean) as RuleKind | undefined;
  const { reads, actions } = readsAndActions(detect);
  const groupBy = sec.get('group_by') ? list(sec.get('group_by')?.[0]?.text ?? '') : [];
  return {
    name: top('name'),
    severity,
    os,
    kind: kindKey ?? null,
    reads,
    actions,
    condition: describeCondition(kindKey ?? null, detect, actions),
    groupBy,
  };
}

// ---------------------------------------------------------------------------
// The picture's stages, as text (the component only lays them out)
// ---------------------------------------------------------------------------

export type StageTone = 'ok' | 'warn' | 'bad' | 'off' | 'neutral';

export interface FitStage {
  id: 'reads' | 'matches' | 'creates' | 'then';
  label: string;
  /** The one sentence of the stage. */
  value: string;
  sublabel?: string;
  tone: StageTone;
  /** Where to change or look at what the stage names. */
  to?: string;
}

export interface FitContext {
  /** Module catalog (with `health_summary`); undefined while loading or when the user may not read it. */
  catalog?: readonly ModuleCatalogEntry[];
  agents?: readonly Agent[];
  /** Notification policies; undefined when unknown (loading, or no permission). */
  policies?: readonly NotificationPolicy[];
  /** Notification channels, to tell a policy that reaches someone from one whose channel fails. */
  channels?: readonly NotificationChannel[];
  /** The current time (tests); default now. */
  now?: number;
  /** The rule's title as a last-resort reading of the condition. */
  title?: string;
}

/** "a medium detection": `info` reads "an info detection". */
export function detectionWords(sev: Severity | null): string {
  if (!sev) return 'a detection';
  return `${sev === 'info' ? 'an' : 'a'} ${sev} detection`;
}

const OS_NAME: Record<OsFamily, string> = { windows: 'Windows', linux: 'Linux' };

function readsStage(fit: RuleFit, ctx: FitContext): { stage: FitStage; coverage: CategoryCoverage[] } {
  if (fit.reads.length === 0) {
    return {
      coverage: [],
      stage: { id: 'reads', label: 'Reads', value: 'Not clear from the text yet', sublabel: 'Add a category line under detect: (for example category: process) to see which data source it needs.', tone: 'neutral' },
    };
  }
  const coverage = fit.reads.map((c) => categoryCoverage(c, fit.os, ctx.catalog ?? [], ctx.agents ?? []));
  const names = coverage.map((c) => c.label);
  const value = names.length <= 2 ? names.join(' and ') : `${names.slice(0, 2).join(', ')} and ${names.length - 2} more kinds`;
  const missing = coverage.find((c) => c.verdict === 'no-host');
  if (missing) {
    const os = OS_NAME[missing.missingOs ?? (fit.os as OsFamily)];
    return { coverage, stage: { id: 'reads', label: 'Reads', value, sublabel: `No ${os} host is enrolled, so this rule cannot fire yet.`, tone: 'bad', to: '/agents' } };
  }
  const bad = coverage.find((c) => c.verdict === 'none');
  const part = coverage.find((c) => c.verdict === 'some');
  const known = coverage.filter((c) => c.verdict !== 'unknown');
  const parts = known.map((c) => {
    const shown = [...c.reach].sort((a, b) => b.working - a.working).slice(0, 3);
    const mods = shown.map((r) => `${r.name} ${reachWords(r)}`).join('; ');
    return `${c.label}: ${mods || 'no data source reports'}${c.reach.length > 3 ? ` (and ${c.reach.length - 3} more)` : ''}`;
  });
  let tone: StageTone = bad ? 'bad' : part ? 'warn' : known.length === coverage.length ? 'ok' : 'neutral';
  let sublabel = parts.length ? parts.join(' · ') : 'The server reports no data source state for this yet.';
  // a source on a host that is not reporting proves nothing about now: the rule cannot fire while the host is silent
  const mine = liveAgents(ctx.agents ?? []).filter((a) => !fit.os || a.os_family === fit.os);
  const silent = mine.filter((a) => !a.online);
  if (parts.length && silent.length > 0 && !bad) {
    const ago = silentFor(silent.map((a) => a.last_seen_at).filter((x): x is string => !!x).sort().pop(), ctx.now);
    const when = ago ? ` (${ago} ago)` : '';
    if (silent.length === mine.length) {
      sublabel = `${sublabel.replace(/ working on /g, ' was working when the host last reported on ')} · ${mine.length === 1 ? 'the host is' : 'all hosts are'} not reporting${when}, so the rule cannot fire now`;
      sublabel = sublabel.replace(/ was working when the host last reported on \d+ of \d+ hosts?/g, ` was working when the host last reported${when}`);
    } else {
      sublabel += ` · ${silent.length} of ${mine.length} hosts ${silent.length === 1 ? 'is' : 'are'} not reporting${when}, so the rule cannot fire there now`;
    }
    if (tone === 'ok') tone = 'warn';
  }
  return { coverage, stage: { id: 'reads', label: 'Reads', value, sublabel, tone, to: '/modules' } };
}

/**
 * Why the YAML cannot be drawn yet, in one sentence; null when it can. Only structural facts are checked (the
 * server remains the judge of validity): empty text, unbalanced brackets or quotes, no `detect:` condition.
 */
export function yamlProblem(yaml: string): string | null {
  if (!yaml.trim()) return 'The editor is empty. Start from a template or write the rule’s YAML.';
  const lines = yaml.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = (lines[i] as string).trim();
    if (raw.startsWith('#')) continue;
    const bare = raw.replace(/"[^"]*"|'[^']*'/g, '').replace(/\s+#.*$/, '');
    if (/["']/.test(bare)) return `Line ${i + 1} has an unclosed quote, so the rule cannot be read yet.`;
    const open = (bare.match(/[[{]/g) ?? []).length;
    const close = (bare.match(/[\]}]/g) ?? []).length;
    if (open !== close) return `Line ${i + 1} has an unclosed [ or {, so the rule cannot be read yet.`;
  }
  const sec = sections(yaml);
  const detect = sec.get('detect');
  if (!detect) return 'The rule has no detect: section yet, so there is no condition to draw.';
  if (!detect.some((l) => /^(match|threshold|sequence|absence)\s*:/.test(l.text))) return 'detect: has no condition yet (match, threshold, sequence or absence).';
  return null;
}

/** Whether notification policies would carry a detection of this severity into a notification. */
export function policiesFor(severity: Severity | null, policies: readonly NotificationPolicy[]): NotificationPolicy[] {
  if (!severity) return [];
  const rank = (s: Severity | number): number => (typeof s === 'number' ? s : SEVERITIES.indexOf(s));
  return policies.filter(
    (p) => p.enabled && rank(p.min_severity) <= SEVERITIES.indexOf(severity) && (p.triggers.length === 0 || p.triggers.includes('incident_created')),
  );
}

/** Channels of the given policies that do not deliver (switched off, last test failed, last delivery failed). */
export function failingChannels(policies: readonly NotificationPolicy[], channels: readonly NotificationChannel[]): { names: string[]; allFail: boolean } {
  const ids = [...new Set(policies.flatMap((p) => p.channel_ids))];
  const used = ids.map((id) => channels.find((c) => c.id === id)).filter((c): c is NotificationChannel => !!c);
  const bad = used.filter((c) => !c.enabled || c.last_test_ok === false || c.last_delivery_status === 'failed');
  return { names: bad.map((c) => c.name), allFail: used.length > 0 && bad.length === used.length };
}

/** The four stages of the picture, from the YAML text and what the page already knows. */
export function fitStages(yaml: string, ctx: FitContext = {}): { fit: RuleFit; stages: FitStage[]; coverage: CategoryCoverage[]; problem: string | null } {
  const problem = yamlProblem(yaml);
  if (problem) return { fit: deriveRuleFit(yaml), stages: [], coverage: [], problem };
  const fit = deriveRuleFit(yaml);
  const { stage: reads, coverage } = readsStage(fit, ctx);
  const matches: FitStage = {
    id: 'matches',
    label: 'Matches when',
    value: fit.condition ? fit.condition.charAt(0).toUpperCase() + fit.condition.slice(1) : ctx.title || fit.name || 'The condition under detect:',
    sublabel: fit.condition ? undefined : 'The condition could not be put into words safely; this is the rule’s own title.',
    tone: 'neutral',
  };
  const per = fit.groupBy.length ? `host, plus ${fit.groupBy.join(' and ')}` : 'host';
  const creates: FitStage = {
    id: 'creates',
    label: 'Creates',
    value: detectionWords(fit.severity),
    sublabel: `Grouped into one live incident per rule and ${per}; repeated hits are added to it.`,
    tone: 'neutral',
    to: '/incidents',
  };
  let then: FitStage;
  if (!fit.severity) {
    then = { id: 'then', label: 'Then', value: 'Notifications follow the incident’s severity', sublabel: 'Add a severity to see which policies apply.', tone: 'neutral', to: '/notifications' };
  } else if (ctx.policies === undefined) {
    then = { id: 'then', label: 'Then', value: 'Notification policies decide who is told', sublabel: 'Set up under Notifications → Policies.', tone: 'neutral', to: '/notifications' };
  } else {
    const hit = policiesFor(fit.severity, ctx.policies);
    const broken = ctx.channels ? failingChannels(hit, ctx.channels) : null;
    if (hit.length && broken && broken.allFail) {
      then = {
        id: 'then',
        label: 'Then',
        value: `${hit.length === 1 ? '1 policy would tell someone' : `${hit.length} policies would tell someone`}, but ${broken.names.length === 1 ? 'its channel' : 'their channels'} ${broken.names.map((n) => `“${n}”`).join(', ')} ${broken.names.length === 1 ? 'is' : 'are'} failing`,
        sublabel: 'Fix the channel under Notifications, or the notification will not arrive.',
        tone: 'warn',
        to: '/notifications',
      };
      return { fit, stages: [reads, matches, creates, then], coverage, problem: null };
    }
    then = hit.length
      ? {
          id: 'then',
          label: 'Then',
          value: `${hit.length} notification ${hit.length === 1 ? 'policy' : 'policies'} would tell someone`,
          sublabel: hit.slice(0, 3).map((p) => p.name).join(', ') + (hit.length > 3 ? ` and ${hit.length - 3} more` : ''),
          tone: 'ok',
          to: '/notifications',
        }
      : { id: 'then', label: 'Then', value: 'No notification policy covers this severity', sublabel: 'The incident appears in ILIOS but nobody is told. Add a policy under Notifications.', tone: 'warn', to: '/notifications' };
  }
  return { fit, stages: [reads, matches, creates, then], coverage, problem: null };
}

// ---------------------------------------------------------------------------
// The dry-run result as one sentence
// ---------------------------------------------------------------------------

export interface TestOutcome {
  events_scanned: number;
  truncated: boolean;
  detection_count: number;
  detections: { host: string; agent_id: string | null }[];
}

/** "the last 24 hours" from the range choice of the test form (`1h`, `6h`, `24h`, `7d`). */
export function windowPhrase(range: string): string {
  const m = /^(\d+)([hd])$/.exec(range);
  if (!m) return 'the selected window';
  const n = Number(m[1]);
  const unit = m[2] === 'h' ? 'hour' : 'day';
  return n === 1 ? `the last ${unit}` : `the last ${n} ${unit}s`;
}

const times = (n: number) => (n === 1 ? 'once' : `${n.toLocaleString('en-US')} times`);

/**
 * "Would have fired 14 times in the last 24 hours, on 1 host." The hosts are counted from the detections
 * returned (at most 1000); with more detections than that the host count is a lower bound and says so.
 */
export function testSentence(res: TestOutcome, range: string): string {
  const win = windowPhrase(range);
  const scanned = `${res.events_scanned.toLocaleString('en-US')} ${res.events_scanned === 1 ? 'event was' : 'events were'} checked`;
  const cut = res.truncated ? ' The scan stopped at the event limit, so older events in the window were not checked.' : '';
  if (res.detection_count === 0) return `Would not have fired in ${win}. ${scanned}.${cut}`;
  const hosts = new Set(res.detections.map((d) => d.agent_id || d.host).filter(Boolean)).size;
  const more = res.detection_count > res.detections.length;
  const on = hosts === 0 ? '' : `, on ${more ? 'at least ' : ''}${hosts} ${hosts === 1 ? 'host' : 'hosts'}`;
  return `Would have fired ${times(res.detection_count)} in ${win}${on}. ${scanned}.${cut}`;
}
