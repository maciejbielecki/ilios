// Settings → General: the server's runtime settings grouped by area, with human
// labels. Each section saves its changed keys together ("Save changes") and can
// be discarded; the AI keys that the AI page's policy editor already edits are
// not rendered here (one place per setting); likewise the four-eyes approval rule,
// which lives on the Remediation tab.

import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { Activity, RotateCcw, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../../api/client';
import { HOST_ACTIONS_KEY } from '../../api/hostActions';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { SettingEntry, SettingsResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Badge, Button, Input, Panel, SearchInput, Select, Switch, Textarea, Toolbar } from '../../components/ui';
import { sectionState, settingError } from './settingsText';
import '../../styles/settings.css';
import { t, tid, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';

/** `GET /settings` entry; the server also sends the value schema. */
type Entry = SettingEntry & { schema?: { type?: string; values?: string[]; min?: number; max?: number } };

type ValueKind = 'boolean' | 'number' | 'string' | 'enum' | 'json';
type Draft = string | boolean;

// ---------------------------------------------------------------------------
// Catalog: sections and labels (keys registered in crates/ilios-server/src)
// ---------------------------------------------------------------------------

const SECTIONS = [
  { id: 'agents', title: t('Agents'), blurb: t('How agents are monitored and which certificates they get.') },
  { id: 'enrollment', title: t('Install codes'), blurb: t('The code that connects a new computer to this server.') },
  { id: 'retention', title: t('Retention'), blurb: t('How long collected data is kept.') },
  { id: 'signin', title: t('Sign-in & sessions'), blurb: t('Who may sign in and how.') },
  { id: 'notifications', title: t('Notifications'), blurb: t('Links and behaviour of outgoing notifications.') },
  { id: 'remediation', title: t('Remediation'), blurb: t('Timing of remediation proposals. Policies are under Settings → Remediation.') },
  { id: 'ingest', title: t('Events & ingestion'), blurb: t('Limits for incoming events and for searching them.') },
  { id: 'detection', title: t('Detection pipeline'), blurb: t('Tuning of the detection engine and rule tests.') },
  { id: 'interface', title: t('Interface'), blurb: t('How this installation presents itself.') },
  { id: 'ai', title: t('AI'), blurb: t('Additional AI settings.') },
  { id: 'other', title: t('Other'), blurb: t('Settings that have no dedicated group yet.') },
] as const;
export type SectionId = (typeof SECTIONS)[number]['id'];

const PREFIX_SECTION: Record<string, SectionId> = {
  agents: 'agents',
  enrollment: 'enrollment',
  retention: 'retention',
  security: 'signin',
  auth: 'signin',
  session: 'signin',
  sessions: 'signin',
  notifications: 'notifications',
  remediation: 'remediation',
  events: 'ingest',
  ingest: 'ingest',
  pipeline: 'detection',
  rules: 'detection',
  ui: 'interface',
  ai: 'ai',
};

const LABELS: Record<string, string> = {
  'agents.offline_after_secs': t('Mark an agent offline after'),
  'agents.offline_grace_secs': t('Wait after a server start before reporting offline agents'),
  'agents.certificate_days': t('Agent certificate validity'),
  'agents.update_rollout': t('Who gets a new agent version'),
  'enrollment.default_expiry_hours': t('Install code lifetime'),
  'retention.events_days': t('Keep events for'),
  'retention.metrics_days': t('Keep metrics for'),
  'retention.closed_incidents_days': t('Keep closed incidents for'),
  'retention.detections_days': t('Keep detections without an incident for'),
  'retention.deliveries_days': t('Keep the notification delivery log for'),
  'retention.ai_analyses_days': t('Keep AI analyses of closed incidents for'),
  'retention.incident_timeline_days': t('Keep the history of closed incidents for'),
  'retention.software_versions_days': t('Keep software that is no longer installed for'),
  'security.require_mfa_for_admins': t('Require two-step sign-in for administrators'),
  'notifications.public_base_url': t('Web address of this console'),
  'notifications.retry_hours': t('Try to send a message again for'),
  'notifications.allow_private_addresses': t('Allow channels in your own network'),
  'remediation.proposal_expiry_hours': t('Proposals expire after'),
  'remediation.require_distinct_approver': t('Require a different approver (four-eyes rule)'),
  [HOST_ACTIONS_KEY]: t('Let agents act on their computers'),
  'events.default_range_hours': t('Default event search window'),
  'events.search_indexes': t('Faster search in events of past days'),
  'ingest.max_event_bytes': t('Largest accepted event'),
  'ingest.max_future_skew_secs': t('Tolerated clock skew into the future'),
  'ingest.max_batch_events': t('Largest accepted event batch'),
  'pipeline.max_queue_events': t('Events waiting in memory: most at a time'),
  'pipeline.max_queue_mb': t('Events waiting in memory: largest size'),
  'pipeline.backlog_max_hours': t('Events waiting in the database: give up after'),
  'pipeline.backlog_max_events': t('Events waiting in the database: most at a time'),
  'pipeline.recurrence_notify_hours': t('Notify again about an open incident after a quiet time of'),
  'pipeline.tick_secs': t('Detection clock interval'),
  'pipeline.incident_max_linked_events': t('Events kept per incident'),
  'pipeline.behavior_enabled': t('Behavioural analysis'),
  'pipeline.behavior_persist_secs': t('Save behaviour baselines every'),
  'rules.test_max_events': t('Rule test: most events scanned'),
  'rules.test_max_range_days': t('Rule test: longest time window'),
  'ui.instance_name': t('Installation name'),
};

/**
 * Plain-language help for the known keys. It replaces the server's description
 * in the main line (those are written for API users); the server's original
 * text stays available under "Technical details". Keys registered in
 * crates/ilios-server/src (settings.rs, pipeline/mod.rs, notify_service/mod.rs,
 * ai_service/policy.rs).
 */
const HELP: Record<string, string> = {
  'agents.offline_after_secs': t('How long an agent may stay silent before it is shown as offline. 0 means three times the agent’s own check-in interval.'),
  'agents.offline_grace_secs': t('After the server starts, or after its database was away, agents get this much time to report before anybody is told that they are offline.'),
  'agents.certificate_days': t('How long the certificate an agent receives stays valid. Agents renew it before it expires.'),
  'agents.update_rollout': t('The choice suggested when a new agent version is uploaded. In stages, a few computers get it first, and ILIOS stops when something goes wrong.'),
  'enrollment.default_expiry_hours': t('How long a new install code can be used when you do not choose a lifetime yourself.'),
  'retention.events_days': t('Events older than this are deleted automatically (whole days at a time).'),
  'retention.metrics_days': t('Performance measurements older than this are deleted automatically.'),
  'retention.closed_incidents_days': t('Resolved, closed and false-positive incidents older than this are deleted with everything that belongs to them. 0 keeps them for good.'),
  'retention.detections_days': t('Detections that belong to no incident, for example hidden ones, are deleted after this time. 0 keeps them for good.'),
  'retention.deliveries_days': t('Entries of the delivery log on the Notifications page are deleted after this time. 0 keeps them for good.'),
  'retention.ai_analyses_days': t('AI analyses of incidents that are no longer open are deleted after this time; the incidents stay. 0 keeps them for good.'),
  'retention.incident_timeline_days': t('History entries of incidents that are no longer open are deleted after this time; the incidents stay. 0 keeps them for good.'),
  'retention.software_versions_days': t('A program or version that a computer no longer reports disappears from its software list after this time. 0 keeps it for good.'),
  'security.require_mfa_for_admins': t('When on, administrators who have not set up two-step sign-in can only do that (and sign out) until they have.'),
  'notifications.public_base_url': t('The address under which everybody opens this console, for example https://ilios.example.org. Links in notifications, passkeys and the login provider need it. Passkeys belong to the host name: after you change it, the existing ones no longer work and people have to add new ones. A change also needs the new callback address at the login provider.'),
  'notifications.retry_hours': t('When a channel does not accept a message, ILIOS tries again for this long, at growing intervals. With 0 it tries only a few times at once.'),
  'notifications.allow_private_addresses': t('On: channels may use a mail server, Gotify or ntfy in your own network. Turn it off when the people who edit channels must not reach internal services through this server.'),
  'remediation.proposal_expiry_hours': t('A remediation proposal that nobody approves or rejects within this time expires.'),
  [HOST_ACTIONS_KEY]: t('When on, an approved action can isolate a computer or stop a process on it, if the computer allows it.'),
  'remediation.require_distinct_approver': t('When on, nobody can approve a remediation they proposed themselves.'),
  'events.default_range_hours': t('How far back the event list looks when you have not chosen a start or end time.'),
  'events.search_indexes': t('Builds an index for the events of each day that has ended. Searches over several days become much faster and the database needs more disk space.'),
  'ingest.max_event_bytes': t('Events bigger than this are rejected instead of stored.'),
  'ingest.max_future_skew_secs': t('Events dated further ahead than this (for example from an agent with a wrong clock) get the time they arrived instead, and are marked as corrected.'),
  'ingest.max_batch_events': t('The most events the server accepts from an agent in one delivery.'),
  'pipeline.max_queue_events': t('How many events may wait in memory for the rule checks. Any more wait in the database and are checked later, so nothing is missed.'),
  'pipeline.max_queue_mb': t('How much memory the events that wait for the rule checks may use. Any more wait in the database and are checked later.'),
  'pipeline.backlog_max_hours': t('Events that have waited in the database longer than this are no longer checked by the rules. They stay stored and searchable.'),
  'pipeline.backlog_max_events': t('When more events than this wait in the database, the oldest are no longer checked by the rules. They stay stored and searchable.'),
  'pipeline.recurrence_notify_hours': t('When an open incident has been quiet for this long and then happens again, a new notification is sent. 0 means never.'),
  'pipeline.tick_secs': t('How often the detection engine runs its time-based checks, such as rules that fire when something stops happening.'),
  'pipeline.incident_max_linked_events': t('The most events kept as evidence on a single incident.'),
  'pipeline.behavior_enabled': t('Learns what is normal for each system and flags unusual activity. A change applies after the server restarts.'),
  'pipeline.behavior_persist_secs': t('How often what the behavioural analysis has learned is saved, so it survives a restart.'),
  'rules.test_max_events': t('When you test a rule against stored events, it looks at no more than this many.'),
  'rules.test_max_range_days': t('When you test a rule against stored events, it covers no more than this many days.'),
  'ui.instance_name': t('The name of this installation, shown in the console.'),
  'ai.enabled': t('Turns AI analysis on or off for the whole installation.'),
  'ai.local_only': t('When on, data is only ever sent to AI providers that run inside your own infrastructure.'),
  'ai.auto_analyze_min_severity': t('Incidents at or above this severity are analysed by AI automatically.'),
  'ai.verify_min_severity': t('Incidents at or above this severity get a second opinion from another AI model.'),
  'ai.verify_with_different_model': t('The second opinion must come from a different model than the first analysis.'),
  'ai.max_events_per_prompt': t('The most events included in a single request to an AI model.'),
  'ai.daily_token_budget': t('The most text (in tokens) sent to and received from AI models per day (UTC). 0 means no limit.'),
};

/** The plain-language help for a key, if the client knows it. */
export function helpOf(key: string): string | undefined {
  return HELP[key];
}

/** A default as shown to people: Off / On for switches. */
export function showDefault(v: unknown): string {
  if (typeof v === 'boolean') return v ? t('On') : t('Off');
  return showValue(v);
}

/**
 * `ai.*` keys the AI page's policy editor already edits (PUT /ai/policy):
 * `PolicyEditor` in pages/ai/AiCenterPage.tsx and the server's `ai_service/policy.rs`.
 */
const AI_PAGE_FLAGS = ['allow_cmdline', 'allow_usernames', 'allow_ips', 'allow_hostnames', 'allow_file_paths', 'allow_raw'];
export const AI_PAGE_KEYS: ReadonlySet<string> = new Set([
  'ai.enabled',
  'ai.local_only',
  'ai.auto_analyze_min_severity',
  'ai.verify_min_severity',
  'ai.verify_with_different_model',
  'ai.max_events_per_prompt',
  'ai.daily_token_budget',
  ...AI_PAGE_FLAGS.map((f) => `ai.external.${f}`),
  ...AI_PAGE_FLAGS.map((f) => `ai.local.${f}`),
]);

/** The four-eyes rule and the switch of the host actions are edited (with a confirmation) on the Remediation tab, so they are not rendered here. */
export const REMEDIATION_TAB_KEYS: ReadonlySet<string> = new Set(['remediation.require_distinct_approver', HOST_ACTIONS_KEY]);

/** Edited beside the state they belong to, on the System status tab. */
export const STATUS_TAB_KEYS: ReadonlySet<string> = new Set(['monitoring.heartbeat_url', 'monitoring.min_free_disk_mb']);

/** What most installations look at. Every other key, also one this UI does not know, is an expert setting. */
const EVERYDAY_KEYS: ReadonlySet<string> = new Set([
  'agents.offline_after_secs',
  'agents.update_rollout',
  'enrollment.default_expiry_hours',
  'retention.events_days',
  'retention.metrics_days',
  'security.require_mfa_for_admins',
  'notifications.public_base_url',
  'remediation.proposal_expiry_hours',
  'ui.instance_name',
]);

export function isExpertSetting(key: string): boolean {
  return !EVERYDAY_KEYS.has(key);
}

const EXPERT_KEY = 'ilios.settings.expert';

const UNITS: [RegExp, string][] = [
  [/_secs?$/, t('seconds')],
  [/_days?$/, t('days')],
  [/_hours?$/, t('hours')],
  [/_bytes$/, t('bytes')],
  [/_mb$/, 'MB'],
];

export function unitOf(key: string): string | null {
  return UNITS.find(([re]) => re.test(key))?.[1] ?? null;
}

/** Label for a key: the known one, else a readable form of the key (unit suffix removed, it is shown next to the value). */
export function labelOf(key: string): string {
  const known = LABELS[key];
  if (known) return known;
  const rest = key.includes('.') ? key.slice(key.indexOf('.') + 1) : key;
  const name = tid(`field.${rest}`, '');
  if (name) return name;
  let words = rest;
  for (const [re] of UNITS) words = words.replace(re, '');
  words = words.replace(/[._-]+/g, ' ').trim() || rest;
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function sectionOf(key: string): SectionId {
  const prefix = key.split('.')[0] ?? '';
  return PREFIX_SECTION[prefix] ?? 'other';
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

function kindOf(entry: Entry): ValueKind {
  if (entry.schema?.type === 'enum' && entry.schema.values?.length) return 'enum';
  const probe = entry.value ?? entry.default;
  if (typeof probe === 'boolean') return 'boolean';
  if (typeof probe === 'number') return 'number';
  if (typeof probe === 'string') return 'string';
  return 'json';
}

/** Words for the values of settings with a fixed choice; others show the value itself. */
const CHOICE: Record<string, Record<string, string>> = {
  'agents.update_rollout': { all_at_once: t('Everybody at once'), staged: t('In stages') },
};
const choiceWord = (key: string, v: string): string => CHOICE[key]?.[v] ?? v;

function toDraft(kind: ValueKind, v: unknown): Draft {
  if (kind === 'boolean') return v === true;
  if (kind === 'json') return JSON.stringify(v ?? null, null, 2);
  return v === undefined || v === null ? '' : String(v);
}

function showValue(v: unknown): string {
  if (v === undefined) return '—';
  if (v === '') return t('(empty)');
  return typeof v === 'string' ? v : JSON.stringify(v);
}

function parseDraft(kind: ValueKind, d: Draft): { ok: true; value: unknown } | { ok: false; error: string } {
  if (kind === 'boolean') return { ok: true, value: d === true };
  const text = String(d);
  if (kind === 'number') {
    const n = Number(text);
    if (text.trim() === '' || Number.isNaN(n)) return { ok: false, error: t('Enter a number.') };
    return { ok: true, value: n };
  }
  if (kind === 'json') {
    try {
      return { ok: true, value: JSON.parse(text) as unknown };
    } catch {
      return { ok: false, error: t('Not valid JSON.') };
    }
  }
  return { ok: true, value: text };
}

interface Item {
  key: string;
  entry: Entry;
  kind: ValueKind;
  label: string;
}

// ---------------------------------------------------------------------------
// Row
// ---------------------------------------------------------------------------

function SettingRow({
  item,
  draft,
  error,
  canWrite,
  onChange,
}: {
  item: Item;
  draft: Draft | undefined;
  error: string | undefined;
  canWrite: boolean;
  onChange: (key: string, kind: ValueKind, entry: Entry, value: Draft) => void;
}) {
  const { key, entry, kind, label } = item;
  const current = draft ?? toDraft(kind, entry.value);
  const shown = kind === 'boolean' ? current === true : String(current);
  const defaultDraft = toDraft(kind, entry.default);
  const atDefault = JSON.stringify(current) === JSON.stringify(defaultDraft);
  const unit = kind === 'number' ? unitOf(key) : null;
  const set = (v: Draft) => onChange(key, kind, entry, v);
  const help = helpOf(key);

  let control: ReactNode;
  if (kind === 'boolean') {
    control = (
      <Switch
        checked={shown === true}
        disabled={!canWrite}
        onChange={set}
        label={
          <>
            <span className="sr-only">{label}: </span>
            {shown === true ? t('On') : t('Off')}
          </>
        }
      />
    );
  } else if (kind === 'enum') {
    control = (
      <Select
        aria-label={label}
        value={String(shown)}
        disabled={!canWrite}
        options={(entry.schema?.values ?? []).map((v) => ({ value: v, label: choiceWord(key, v) }))}
        onChange={(e) => set(e.target.value)}
      />
    );
  } else if (kind === 'json') {
    const text = String(shown);
    control = <Textarea mono rows={Math.min(10, Math.max(2, text.split('\n').length))} aria-label={label} value={text} readOnly={!canWrite} onChange={(e) => set(e.target.value)} />;
  } else {
    control = (
      <div className="settings-input-line">
        <Input mono={kind === 'number'} aria-label={label} inputMode={kind === 'number' ? 'decimal' : undefined} value={String(shown)} readOnly={!canWrite} onChange={(e) => set(e.target.value)} />
        {unit ? <span className="settings-unit">{unit}</span> : null}
      </div>
    );
  }

  return (
    <div className="settings-row" data-setting={key}>
      <div>
        <div className="settings-row-label">
          {label} <span className="settings-row-key">{key}</span>{' '}
          {JSON.stringify(entry.value) !== JSON.stringify(entry.default) ? <Badge tone="accent">{t('Changed from default')}</Badge> : null}
        </div>
        {help || entry.description ? (
          <div className="field-hint" title={help && entry.description ? tServer(entry.description) : undefined}>
            {help ?? tServer(entry.description ?? '')}
          </div>
        ) : null}
        {help && entry.description ? (
          <details className="settings-tech">
            <summary>{t('Technical details')}</summary>
            <span className="small muted">{tServer(entry.description)}</span>
          </details>
        ) : null}
      </div>
      <div className="settings-row-control">
        {control}
        {error ? <div className="field-error" role="alert">{error}</div> : null}
        <div className="field-hint">
          <T text="Default: {value}" values={{ value: <><span className={kind === 'boolean' ? undefined : 'mono'}>{typeof entry.default === 'string' && CHOICE[key] ? choiceWord(key, entry.default) : showDefault(entry.default)}</span>{unit && entry.default !== '' ? ` ${unit}` : ''}</> }} />
        </div>
        {canWrite && !atDefault ? (
          <div className="row">
            <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={() => set(defaultDraft)}>
              {t('Reset to default')}
            </Button>
          </div>
        ) : null}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

function AiPageCard() {
  return (
    <Panel>
      <div className="row" style={{ gap: 12, alignItems: 'center' }}>
        <Sparkles size={18} aria-hidden />
        <div style={{ flex: 1 }}>
          <strong>{t('AI analysis settings are on the AI page')}</strong>
          <div className="small muted settings-prose">{t('Switching analysis on, local-only mode, thresholds, budget and data policy are edited together there.')}</div>
        </div>
        <Link to="/ai" className="btn btn-secondary btn-sm">{t('Open AI settings')}</Link>
      </div>
    </Panel>
  );
}

function StatusCard() {
  return (
    <Panel>
      <div className="row" style={{ gap: 12, alignItems: 'center' }}>
        <Activity size={18} aria-hidden />
        <div style={{ flex: 1 }}>
          <strong>{t('The external monitor and the free disk space are on the System status tab')}</strong>
          <div className="small muted settings-prose">{t('Who notices when ILIOS itself stops, and when to warn about a full disk, is set there.')}</div>
        </div>
        <Link to="/settings?tab=status" className="btn btn-secondary btn-sm">{t('Open System status')}</Link>
      </div>
    </Panel>
  );
}

function ApprovalRuleCard() {
  return (
    <Panel>
      <div className="row" style={{ gap: 12, alignItems: 'center' }}>
        <ShieldCheck size={18} aria-hidden />
        <div style={{ flex: 1 }}>
          <strong>{t('The approval rule is on the Remediation tab')}</strong>
          <div className="small muted settings-prose">{t('Two things are changed there: whether a different person must approve a remediation (the four-eyes rule), and whether agents may isolate their computers and stop processes.')}</div>
        </div>
        <Link to="/settings?tab=remediation" className="btn btn-secondary btn-sm">{t('Open Remediation settings')}</Link>
      </div>
    </Panel>
  );
}

type SaveResult = { key: string; ok: boolean; message?: string };

export function GeneralSettings({ onSection }: { onSection?: (id: SectionId) => void } = {}) {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('settings:write');
  const q = useApiQuery<SettingsResponse>('/settings');
  const [filter, setFilter] = useState('');
  const [expert, setExpert] = useState(() => localStorage.getItem(EXPERT_KEY) === '1');
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState<SectionId | null>(null);
  // a link from another page to one setting: `?setting=<key>`
  const [sp] = useSearchParams();
  const wanted = sp.get('setting');
  const loaded = !!q.data;
  useEffect(() => {
    if (!wanted || !loaded) return;
    const row = [...document.querySelectorAll<HTMLElement>('[data-setting]')].find((e) => e.dataset.setting === wanted);
    row?.scrollIntoView?.({ block: 'center' });
    row?.querySelector<HTMLElement>('input, select, textarea, button')?.focus({ preventScroll: true });
  }, [wanted, loaded]);

  const save = useApiMutation(
    async (changes: { key: string; value: unknown }[]): Promise<SaveResult[]> =>
      Promise.all(
        changes.map(async (c) => {
          try {
            await api.put(`/settings/${encodeURIComponent(c.key)}`, { value: c.value });
            return { key: c.key, ok: true };
          } catch (e) {
            return { key: c.key, ok: false, message: settingError(e) };
          }
        }),
      ),
    { invalidate: ['/settings'] },
  );

  const dirtyCount = Object.keys(drafts).length;
  useEffect(() => {
    if (dirtyCount === 0) return;
    const h = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', h);
    return () => window.removeEventListener('beforeunload', h);
  }, [dirtyCount]);

  // tell the page which section is in view (its explanation sits in the aside)
  const rootRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!onSection || typeof IntersectionObserver === 'undefined' || !rootRef.current) return;
    const seen = new Map<string, number>();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          const id = (e.target as HTMLElement).dataset.section ?? '';
          if (e.isIntersecting) seen.set(id, e.boundingClientRect.top);
          else seen.delete(id);
        }
        const first = [...seen.entries()].sort((a, b) => a[1] - b[1])[0];
        if (first) onSection(first[0] as SectionId);
      },
      { rootMargin: '-60px 0px -55% 0px' },
    );
    rootRef.current.querySelectorAll('[data-section]').forEach((el) => io.observe(el));
    return () => io.disconnect();
  });

  const grouped = useMemo(() => {
    const by = new Map<SectionId, Item[]>();
    let aiCovered = false;
    let ruleCovered = false;
    let statusCovered = false;
    for (const [key, entry] of Object.entries(q.data ?? {})) {
      if (AI_PAGE_KEYS.has(key)) {
        aiCovered = true;
        continue;
      }
      if (REMEDIATION_TAB_KEYS.has(key)) {
        ruleCovered = true;
        continue;
      }
      if (STATUS_TAB_KEYS.has(key)) {
        statusCovered = true;
        continue;
      }
      const kind = kindOf(entry);
      const sec = sectionOf(key);
      const list = by.get(sec) ?? [];
      list.push({ key, entry, kind, label: labelOf(key) });
      by.set(sec, list);
    }
    // everyday settings first, the expert ones below them
    for (const list of by.values()) list.sort((a, b) => Number(isExpertSetting(a.key)) - Number(isExpertSetting(b.key)) || a.label.localeCompare(b.label));
    return { by, aiCovered, ruleCovered, statusCovered };
  }, [q.data]);

  function onChange(key: string, kind: ValueKind, entry: Entry, value: Draft) {
    setErrors((e) => {
      if (!(key in e)) return e;
      const { [key]: _drop, ...rest } = e;
      return rest;
    });
    setDrafts((d) => {
      const base = toDraft(kind, entry.value);
      if (JSON.stringify(value) === JSON.stringify(base)) {
        const { [key]: _drop, ...rest } = d;
        return rest;
      }
      return { ...d, [key]: value };
    });
  }

  function discard(items: Item[]) {
    const keys = new Set(items.map((i) => i.key));
    setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => !keys.has(k))));
    setErrors((e) => Object.fromEntries(Object.entries(e).filter(([k]) => !keys.has(k))));
  }

  async function saveSection(sec: SectionId, items: Item[]) {
    const changes: { key: string; value: unknown }[] = [];
    const bad: Record<string, string> = {};
    for (const i of items) {
      if (!(i.key in drafts)) continue;
      const p = parseDraft(i.kind, drafts[i.key]!);
      if (p.ok) changes.push({ key: i.key, value: p.value });
      else bad[i.key] = p.error;
    }
    setErrors((e) => ({ ...Object.fromEntries(Object.entries(e).filter(([k]) => !items.some((i) => i.key === k))), ...bad }));
    if (changes.length === 0) return;
    setSaving(sec);
    try {
      const results = await save.mutateAsync(changes);
      const failed = results.filter((r) => !r.ok);
      const done = new Set(results.filter((r) => r.ok).map((r) => r.key));
      setDrafts((d) => Object.fromEntries(Object.entries(d).filter(([k]) => !done.has(k))));
      setErrors((e) => ({ ...e, ...Object.fromEntries(failed.map((r) => [r.key, r.message ?? t('Could not be saved.')])) }));
      const title = SECTIONS.find((s) => s.id === sec)?.title ?? t('Settings');
      if (failed.length === 0) toast.success(tn(done.size, '{section}: {n} setting saved', '{section}: {n} settings saved', { section: title }));
      else toast.error(tn(failed.length, '{section}: {n} setting was not saved', '{section}: {n} settings were not saved', { section: title }), failed.map((r) => `${labelOf(r.key)}: ${r.message}`).join('; '));
    } finally {
      setSaving(null);
    }
  }

  /** The section's sentence as it will read once the unsaved edits are saved (null when nothing readable changed). */
  function editedState(id: string, items: Item[]): string | null {
    const get = (k: string): unknown => {
      const it = items.find((i) => i.key === k);
      if (it && k in drafts) {
        const p = parseDraft(it.kind, drafts[k]!);
        if (p.ok) return p.value;
      }
      return q.data?.[k]?.value;
    };
    const after = sectionState(id, get);
    return after && after !== sectionState(id, (k) => q.data?.[k]?.value) ? after : null;
  }

  const needle = filter.trim().toLowerCase();
  // a search looks through everything, and an unsaved edit never disappears from view
  const hidden = (i: Item) => !expert && !needle && isExpertSetting(i.key) && !(i.key in drafts);
  const matches = (i: Item) =>
    !needle || i.label.toLowerCase().includes(needle) || i.key.toLowerCase().includes(needle) || (i.entry.description ?? '').toLowerCase().includes(needle);

  return (
    <div className="stack" ref={rootRef}>
      <Toolbar>
        <SearchInput value={filter} onChange={setFilter} placeholder={t('Filter settings…')} />
        <Switch
          checked={expert}
          onChange={(v) => {
            setExpert(v);
            localStorage.setItem(EXPERT_KEY, v ? '1' : '0');
          }}
          label={t('Show expert settings')}
        />
        {!canWrite ? <span className="small muted">{t('Read-only: changing settings requires settings:write.')}</span> : null}
      </Toolbar>
      <QueryState query={q} isEmpty={(d) => Object.keys(d ?? {}).length === 0} empty={<p className="muted">{t('The server reports no settings.')}</p>}>
        {() => {
          const sections = SECTIONS.map((s) => ({ ...s, all: grouped.by.get(s.id) ?? [] })).filter((s) => s.all.length > 0);
          const visible = sections.map((s) => ({ ...s, shown: s.all.filter((i) => matches(i) && !hidden(i)) })).filter((s) => s.shown.length > 0);
          const away = sections.flatMap((s) => s.all.filter(hidden));
          const changedAway = away.filter((i) => JSON.stringify(i.entry.value) !== JSON.stringify(i.entry.default)).length;
          const showCard = grouped.aiCovered && (!needle || t('AI analysis settings are on the AI page').toLowerCase().includes(needle));
          const showRuleCard = grouped.ruleCovered && (!needle || [t('The approval rule is on the Remediation tab'), labelOf(HOST_ACTIONS_KEY), 'four-eyes', HOST_ACTIONS_KEY].some((x) => x.toLowerCase().includes(needle)));
          const showStatusCard = grouped.statusCovered && (!needle || ['monitoring', 'heartbeat', t('The external monitor and the free disk space are on the System status tab').toLowerCase()].some((x) => x.includes(needle)));
          if (visible.length === 0 && !showCard && !showRuleCard && !showStatusCard) return <p className="muted">{t('No setting matches “{filter}”.', { filter })}</p>;
          return (
            <>
              {visible.map((s) => {
                const dirty = s.all.filter((i) => i.key in drafts);
                const isDirty = dirty.length > 0;
                return (
                  <section key={s.id} className="panel settings-section" data-section={s.id} aria-labelledby={`settings-${s.id}`} onFocusCapture={() => onSection?.(s.id)} onMouseEnter={() => onSection?.(s.id)}>
                    <div className="panel-head">
                      <h2 className="panel-title settings-section-head" id={`settings-${s.id}`}>
                        {s.title}
                        {isDirty ? <span className="settings-unsaved">{t('Unsaved changes')}</span> : null}
                      </h2>
                    </div>
                    <div className="panel-body">
                      <p className="settings-state">{sectionState(s.id, (k) => q.data?.[k]?.value) ?? s.blurb}</p>
                      {isDirty && editedState(s.id, s.all) ? <p className="settings-after">{t('After saving:')}{' '}{editedState(s.id, s.all)}</p> : null}
                      {sectionState(s.id, (k) => q.data?.[k]?.value) ? <p className="small muted" style={{ marginTop: 0 }}>{s.blurb}</p> : null}
                      {s.shown.map((i, n) => (
                        <Fragment key={i.key}>
                          {n > 0 && isExpertSetting(i.key) && !isExpertSetting(s.shown[n - 1]!.key) ? <h3 className="settings-expert-head">{t('Expert settings')}</h3> : null}
                          <SettingRow item={i} draft={drafts[i.key]} error={errors[i.key]} canWrite={canWrite} onChange={onChange} />
                        </Fragment>
                      ))}
                      {canWrite ? (
                        <div className="settings-actions">
                          <Button variant="ghost" disabled={!isDirty || saving === s.id} onClick={() => discard(s.all)}>
                            {t('Discard')}
                          </Button>
                          <Button variant={isDirty ? 'primary' : 'secondary'} disabled={!isDirty} loading={saving === s.id} onClick={() => void saveSection(s.id, s.all)}>
                            {t('Save changes')}
                          </Button>
                        </div>
                      ) : null}
                    </div>
                  </section>
                );
              })}
              {away.length > 0 ? (
                <p className="muted small" style={{ margin: 0 }}>
                  {t('Expert settings not shown: {hidden}. Changed from their defaults: {changed}. The defaults suit most installations.', { hidden: away.length, changed: changedAway })}
                </p>
              ) : null}
              {showStatusCard ? <StatusCard /> : null}
              {showRuleCard ? <ApprovalRuleCard /> : null}
              {showCard ? <AiPageCard /> : null}
            </>
          );
        }}
      </QueryState>
    </div>
  );
}
