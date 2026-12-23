// "How this rule fits": what a rule reads, when it matches and what it creates, derived from the YAML text of the
// editor. Pure functions, no network. The YAML is read line by line, not parsed: the server stays the only
// authority on whether a rule is valid, this only needs the few top-level keys and the `category` / `action`
// lines inside `detect:`. Anything that cannot be read safely is left out (the caller then falls back to the
// rule's own title), never invented.

import type { Agent, ModuleCatalogEntry, NotificationChannel, NotificationPolicy, OsFamily, Severity } from '../../api/types';
import { SEVERITIES } from '../../api/types';
import { categoryCoverage, liveAgents, reachWords, type CategoryCoverage, type ModuleReach } from '../modules/dataSources';
import { listAnd, listOr, t, tn } from '../../i18n';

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
  const txt = v.replace(/\s+#.*$/, '').trim();
  if (txt.startsWith('[')) {
    return txt
      .replace(/^\[/, '')
      .replace(/\].*$/, '')
      .split(',')
      .map(scalar)
      .filter(Boolean);
  }
  const s = scalar(txt);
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
    const txt = l.text.replace(/^-\s*/, '');
    if (/^not\s*:/.test(txt)) {
      // `not: {category: x}` on one line is dropped with it; a block `not:` hides what is indented under it
      if (/^not\s*:\s*$/.test(txt)) skipAbove = l.indent;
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

type FieldTest = { field: string; values: string };

/** What an operator says about a field; `is` stands for a plain value. */
const OPERATORS: Record<string, (v: FieldTest) => string> = {
  is: (v) => t('{field} is {values}', v),
  contains: (v) => t('{field} contains {values}', v),
  contains_any: (v) => t('{field} contains any of {values}', v),
  contains_all: (v) => t('{field} contains all of {values}', v),
  startswith: (v) => t('{field} starts with {values}', v),
  endswith: (v) => t('{field} ends with {values}', v),
  regex: (v) => t('{field} matches the pattern {values}', v),
  in: (v) => t('{field} is one of {values}', v),
  gt: (v) => t('{field} is above {values}', v),
  gte: (v) => t('{field} is at least {values}', v),
  lt: (v) => t('{field} is below {values}', v),
  lte: (v) => t('{field} is at most {values}', v),
  exists: (v) => (v.values === 'false' ? t('{field} is absent', { field: v.field }) : t('{field} is present', { field: v.field })),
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
  const say = OPERATORS[ops.find((o) => OPERATORS[o]) ?? (values.length > 1 ? 'in' : 'is')]!;
  const first = values.slice(0, 3).join(', ');
  return say({ field, values: values.length > 3 ? t('{values}, and {n} more', { values: first, n: values.length - 3 }) : first });
}

/** "within 5 minutes": the phrase as a whole, because Polish declines the number and the unit in it. */
function withinTime(v: string): string {
  const m = /^(\d+)\s*(s|m|h|d)$/.exec(v.trim());
  if (!m) return t('within {time}', { time: v.trim() });
  const n = Number(m[1]);
  if (m[2] === 's') return tn(n, 'within {n} second', 'within {n} seconds');
  if (m[2] === 'm') return tn(n, 'within {n} minute', 'within {n} minutes');
  return m[2] === 'h' ? tn(n, 'within {n} hour', 'within {n} hours') : tn(n, 'within {n} day', 'within {n} days');
}

/** "18 hours ago" since the newest of the given moments; null when none is known. */
function lastSeenAgo(moments: readonly (string | null | undefined)[], now: number = Date.now()): string | null {
  const newest = moments.filter((x): x is string => !!x).sort().pop();
  const ms = newest ? Date.parse(newest) : NaN;
  if (Number.isNaN(ms)) return null;
  const minutes = Math.max(0, Math.floor((now - ms) / 60_000));
  if (minutes < 60) return tn(minutes, '{n} minute ago', '{n} minutes ago');
  const hours = Math.floor(minutes / 60);
  return hours < 48 ? tn(hours, '{n} hour ago', '{n} hours ago') : tn(Math.floor(hours / 24), '{n} day ago', '{n} days ago');
}

function actionWords(actions: string[]): string {
  if (actions.length === 0) return '';
  const shown = listOr(actions.slice(0, 3).map((a) => a.replace(/_/g, ' ')));
  return actions.length > 3 ? t('{names} (and {n} more)', { names: shown, n: actions.length - 3 }) : shown;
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
  const first = listAnd(tests.slice(0, 2));
  const conditions = tests.length > 2 ? tn(tests.length - 2, '{conditions} (and {n} more condition)', '{conditions} (and {n} more conditions)', { conditions: first }) : first;
  const what = actionWords(actions);
  if (kind === 'match') {
    if (!what) return null;
    return conditions ? t('a “{action}” event happens where {conditions}', { action: what, conditions }) : t('a “{action}” event happens', { action: what });
  }
  if (kind === 'threshold') {
    const count = valueOf(lines, 'count');
    const window = valueOf(lines, 'window');
    if (!count || !window) return null;
    const by = valueOf(lines, 'group_by');
    const v = { count, action: what, fields: by ? listAnd(list(by)) : '', within: withinTime(window) };
    if (what) return by ? t('{count} or more “{action}” events happen for the same {fields} {within}', v) : t('{count} or more “{action}” events happen {within}', v);
    return by ? t('{count} or more events happen for the same {fields} {within}', v) : t('{count} or more events happen {within}', v);
  }
  if (kind === 'sequence') {
    const window = valueOf(lines, 'window');
    const steps = pos.filter((l) => /^-\s*name\s*:/.test(l.text)).length;
    if (!window || steps < 2) return null;
    return tn(steps, '{n} step happens {within}', '{n} steps happen in order {within}', { within: withinTime(window) });
  }
  const within = valueOf(lines, 'within');
  if (!within) return null;
  return t('a trigger event is not followed by the expected event {within}', { within: withinTime(within) });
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

const DETECTION: Record<Severity, string> = {
  info: t('an info detection'),
  low: t('a low detection'),
  medium: t('a medium detection'),
  high: t('a high detection'),
  critical: t('a critical detection'),
};

/** "a medium detection" */
export function detectionWords(sev: Severity | null): string {
  return sev ? DETECTION[sev] : t('a detection');
}

/** Why the silent hosts matter: a source on a host that is not reporting proves nothing about now. */
function silentWords(silent: number, total: number, ago: string | null): string {
  if (silent < total) {
    return ago
      ? tn(silent, '{n} of {total} hosts is not reporting ({ago}), so the rule cannot fire there now', '{n} of {total} hosts are not reporting ({ago}), so the rule cannot fire there now', { total, ago })
      : tn(silent, '{n} of {total} hosts is not reporting, so the rule cannot fire there now', '{n} of {total} hosts are not reporting, so the rule cannot fire there now', { total });
  }
  if (total === 1) return ago ? t('the host is not reporting ({ago}), so the rule cannot fire now', { ago }) : t('the host is not reporting, so the rule cannot fire now');
  return ago ? t('all hosts are not reporting ({ago}), so the rule cannot fire now', { ago }) : t('all hosts are not reporting, so the rule cannot fire now');
}

const OS_NAME: Record<OsFamily, string> = { windows: 'Windows', linux: 'Linux' };

function readsStage(fit: RuleFit, ctx: FitContext): { stage: FitStage; coverage: CategoryCoverage[] } {
  if (fit.reads.length === 0) {
    return {
      coverage: [],
      stage: { id: 'reads', label: t('Reads'), value: t('Not clear from the text yet'), sublabel: t('Add a category line under detect: (for example category: process) to see which data source it needs.'), tone: 'neutral' },
    };
  }
  const coverage = fit.reads.map((c) => categoryCoverage(c, fit.os, ctx.catalog ?? [], ctx.agents ?? []));
  const names = coverage.map((c) => c.label);
  const value = names.length <= 2 ? listAnd(names) : tn(names.length - 2, '{names} and {n} more kind', '{names} and {n} more kinds', { names: names.slice(0, 2).join(', ') });
  const missing = coverage.find((c) => c.verdict === 'no-host');
  if (missing) {
    const os = OS_NAME[missing.missingOs ?? (fit.os as OsFamily)];
    return { coverage, stage: { id: 'reads', label: t('Reads'), value, sublabel: t('No {os} host is enrolled, so this rule cannot fire yet.', { os }), tone: 'bad', to: '/agents' } };
  }
  const bad = coverage.find((c) => c.verdict === 'none');
  const part = coverage.find((c) => c.verdict === 'some');
  const known = coverage.filter((c) => c.verdict !== 'unknown');
  const mine = liveAgents(ctx.agents ?? []).filter((a) => !fit.os || a.os_family === fit.os);
  const silent = mine.filter((a) => !a.online);
  const ago = lastSeenAgo(silent.map((a) => a.last_seen_at), ctx.now);
  const allSilent = !bad && silent.length > 0 && silent.length === mine.length;
  const stateOf = (r: ModuleReach): string => {
    if (!allSilent || r.working === 0) return t('{module} {state}', { module: r.name, state: reachWords(r) });
    return ago ? t('{module} was working when the host last reported ({ago})', { module: r.name, ago }) : t('{module} was working when the host last reported', { module: r.name });
  };
  const parts = known.map((c) => {
    const shown = [...c.reach].sort((a, b) => b.working - a.working).slice(0, 3).map(stateOf).join('; ');
    const sources = c.reach.length > 3 ? t('{names} (and {n} more)', { names: shown, n: c.reach.length - 3 }) : shown || t('no data source reports');
    return `${c.label}: ${sources}`;
  });
  let tone: StageTone = bad ? 'bad' : part ? 'warn' : known.length === coverage.length ? 'ok' : 'neutral';
  let sublabel = parts.length ? parts.join(' · ') : t('The server reports no data source state for this yet.');
  if (parts.length && silent.length > 0 && !bad) {
    sublabel += ` · ${silentWords(silent.length, mine.length, ago)}`;
    if (tone === 'ok') tone = 'warn';
  }
  return { coverage, stage: { id: 'reads', label: t('Reads'), value, sublabel, tone, to: '/modules' } };
}

/**
 * Why the YAML cannot be drawn yet, in one sentence; null when it can. Only structural facts are checked (the
 * server remains the judge of validity): empty text, unbalanced brackets or quotes, no `detect:` condition.
 */
export function yamlProblem(yaml: string): string | null {
  if (!yaml.trim()) return t('The editor is empty. Start from a template or write the rule’s YAML.');
  const lines = yaml.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = (lines[i] as string).trim();
    if (raw.startsWith('#')) continue;
    const bare = raw.replace(/"[^"]*"|'[^']*'/g, '').replace(/\s+#.*$/, '');
    if (/["']/.test(bare)) return t('Line {line} has an unclosed quote, so the rule cannot be read yet.', { line: i + 1 });
    const open = (bare.match(/[[{]/g) ?? []).length;
    const close = (bare.match(/[\]}]/g) ?? []).length;
    if (open !== close) return t('Line {line} has an unclosed [ or {, so the rule cannot be read yet.', { line: i + 1 });
  }
  const sec = sections(yaml);
  const detect = sec.get('detect');
  if (!detect) return t('The rule has no detect: section yet, so there is no condition to draw.');
  if (!detect.some((l) => /^(match|threshold|sequence|absence)\s*:/.test(l.text))) return t('detect: has no condition yet (match, threshold, sequence or absence).');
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
    label: t('Matches when'),
    value: fit.condition ? fit.condition.charAt(0).toUpperCase() + fit.condition.slice(1) : ctx.title || fit.name || t('The condition under detect:'),
    sublabel: fit.condition ? undefined : t('The condition could not be put into words safely; this is the rule’s own title.'),
    tone: 'neutral',
  };
  const creates: FitStage = {
    id: 'creates',
    label: t('Creates'),
    value: detectionWords(fit.severity),
    sublabel: fit.groupBy.length
      ? t('Grouped into one live incident per rule and host, plus {fields}; repeated hits are added to it.', { fields: listAnd(fit.groupBy) })
      : t('Grouped into one live incident per rule and host; repeated hits are added to it.'),
    tone: 'neutral',
    to: '/incidents',
  };
  let then: FitStage;
  if (!fit.severity) {
    then = { id: 'then', label: t('Then'), value: t('Notifications follow the incident’s severity'), sublabel: t('Add a severity to see which policies apply.'), tone: 'neutral', to: '/notifications' };
  } else if (ctx.policies === undefined) {
    then = { id: 'then', label: t('Then'), value: t('Notification policies decide who is told'), sublabel: t('Set up under Notifications → Policies.'), tone: 'neutral', to: '/notifications' };
  } else {
    const hit = policiesFor(fit.severity, ctx.policies);
    const broken = ctx.channels ? failingChannels(hit, ctx.channels) : null;
    if (hit.length && broken && broken.allFail) {
      const channels = broken.names.map((name) => t('“{name}”', { name })).join(', ');
      then = {
        id: 'then',
        label: t('Then'),
        value:
          broken.names.length === 1
            ? tn(hit.length, '{n} policy would tell someone, but its channel {channels} is failing', '{n} policies would tell someone, but their channel {channels} is failing', { channels })
            : tn(hit.length, '{n} policy would tell someone, but its channels {channels} are failing', '{n} policies would tell someone, but their channels {channels} are failing', { channels }),
        sublabel: t('Fix the channel under Notifications, or the notification will not arrive.'),
        tone: 'warn',
        to: '/notifications',
      };
      return { fit, stages: [reads, matches, creates, then], coverage, problem: null };
    }
    const hitNames = hit.slice(0, 3).map((p) => p.name).join(', ');
    then = hit.length
      ? {
          id: 'then',
          label: t('Then'),
          value: tn(hit.length, '{n} notification policy would tell someone', '{n} notification policies would tell someone'),
          sublabel: hit.length > 3 ? t('{names} and {n} more', { names: hitNames, n: hit.length - 3 }) : hitNames,
          tone: 'ok',
          to: '/notifications',
        }
      : { id: 'then', label: t('Then'), value: t('No notification policy covers this severity'), sublabel: t('The incident appears in ILIOS but nobody is told. Add a policy under Notifications.'), tone: 'warn', to: '/notifications' };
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

/** The choices of the test form (`TEST_RANGES` of the editor) as a part of the sentence below. */
const WINDOW: Record<string, string> = {
  '1h': t('in the last hour'),
  '6h': t('in the last 6 hours'),
  '24h': t('in the last 24 hours'),
  '7d': t('in the last 7 days'),
};

/**
 * "Would have fired 14 times in the last 24 hours, on 1 host." The hosts are counted from the detections
 * returned (at most 1000); with more detections than that the host count is a lower bound and says so.
 */
export function testSentence(res: TestOutcome, range: string): string {
  const window = WINDOW[range] ?? t('in the selected window');
  const facts = [tn(res.events_scanned, '{n} event was checked.', '{n} events were checked.')];
  if (res.truncated) facts.push(t('The scan stopped at the event limit, so older events in the window were not checked.'));
  if (res.detection_count === 0) return [t('Would not have fired {window}.', { window }), ...facts].join(' ');
  const hosts = new Set(res.detections.map((d) => d.agent_id || d.host).filter(Boolean)).size;
  const more = res.detection_count > res.detections.length;
  const v = { times: res.detection_count === 1 ? t('once') : tn(res.detection_count, '{n} time', '{n} times'), window };
  const fired =
    hosts === 0
      ? t('Would have fired {times} {window}.', v)
      : more
        ? tn(hosts, 'Would have fired {times} {window}, on at least {n} host.', 'Would have fired {times} {window}, on at least {n} hosts.', v)
        : tn(hosts, 'Would have fired {times} {window}, on {n} host.', 'Would have fired {times} {window}, on {n} hosts.', v);
  return [fired, ...facts].join(' ');
}
