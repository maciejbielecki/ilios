// The "Configuration" panel beside the module catalog: what needs attention, on/off, settings, capabilities.

import { type FormEvent, useEffect, useMemo, useRef, useState } from 'react';
import { Save, Trash2 } from 'lucide-react';
import { Link } from 'react-router';
import { api, ApiError, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type {
  Agent,
  CapabilityStatus,
  EffectiveConfigResponse,
  ListResponse,
  ModuleCatalogEntry,
  ModuleConfig,
  OsFamily,
  ScopeType,
  SystemRecord,
} from '../../api/types';
import { CapabilityBadge, OsBadge, Time } from '../../components/badges';
import { CodeBlock } from '../../components/JsonView';
import { Markdown } from '../../components/Markdown';
import { categoriesOfModule, CATEGORY_PAGE, categoryLabel } from './dataSources';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { SchemaForm } from '../../components/SchemaForm';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, InlineError, KeyValue, Switch } from '../../components/ui';
import { humanize, shortId } from '../../lib/format';
import { validateSchema, withDefaults } from '../../lib/schema';
import { CAP_STATUSES, catalogManifest, EMPTY_SCHEMA, type Finding, reportFindings } from './health';
import { moduleAt, profileAt, profilesOfModule, type ProfileSource, useAppliedProfiles, mergeSettings, withChanges } from './layers';
import { effectiveEnabled, levelState, levelText, scopeLabel, scopeName } from './levels';
import { NO_PROFILE, profileName } from './profileText';
import { explainReason, type Reason, sentenceCase, subjectOf } from './reasons';
import { t, tid, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';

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
  let txt = short.trim();
  for (let prev = ''; prev !== txt; ) {
    prev = txt;
    txt = txt.replace(/\s*\([^()]*\)/g, '');
  }
  const m = /^[^:]{1,60}:\s+(\S.{7,})$/.exec(txt);
  if (m) txt = m[1] as string;
  return txt.toLowerCase().replace(/\s+/g, ' ').replace(/[\s.;:,!—-]+$/, '');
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
      <div className="section-title">{t('What needs attention')}</div>
      <ul className="stack-sm finding-list">
        {groups.map((g) => {
          const x = g.explained;
          const hosts = g.hosts.length > 4 ? t('{names} and {n} more', { names: g.hosts.slice(0, 4).join(', '), n: g.hosts.length - 4 }) : g.hosts.join(', ');
          return (
            <li key={g.key} className="finding">
              <details className="finding-details">
                <summary className="finding-summary">
                  <Badge tone={g.impact === 'problem' ? 'warn' : 'muted'}>{g.impact === 'problem' ? t('Needs attention') : t('Limited')}</Badge>{' '}
                  <span>{sentenceCase(x.short)}</span>
                  <span className="small faint">
                    {' '}· {tn(g.capabilities.length, 'affects {n} capability', 'affects {n} capabilities')} · {t('on {hosts}', { hosts })}{x.action || x.command ? <> · {t('how to fix')}</> : null}
                  </span>
                </summary>
                <div className="stack-sm finding-body">
                  <span className="small faint">{t('On {hosts}', { hosts })}</span>
                  <div>{x.sentence}</div>
                  {x.action ? <div className="small muted">{t('What to do: {action}', { action: x.action })}</div> : null}
                  {g.commands.map((cmd) => (
                    <div className="finding-command" key={cmd}>
                      <div className="small faint">{t('Run this on the host:')}</div>
                      <CodeBlock copy maxHeight={160}>{cmd}</CodeBlock>
                    </div>
                  ))}
                  <div className="small faint">{t('Capabilities affected:')}</div>
                  <div className="mono small faint finding-caps">{g.capabilities.join(', ')}</div>
                  {x.full !== x.short ? (
                    <details className="small">
                      <summary className="faint" style={{ cursor: 'pointer' }}>{t('Message from the agent')}</summary>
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

/** The module switch names its state and who it applies to: "Turned off for all agents", "Turned on for web-01". */
export function switchLabel(enabled: boolean, audience: string): string {
  return enabled ? t('Turned on for {audience}', { audience }) : t('Turned off for {audience}', { audience });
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
  if (!off.enabled) return { feeds, warning: t('Turned off for {audience}: detection rules that read {what} cannot fire there unless another data source supplies them.', { audience: off.audience, what }) };
  if (problemHosts.length) {
    const shown = problemHosts.length > 3 ? t('{names} and {n} more', { names: problemHosts.slice(0, 3).join(', '), n: problemHosts.length - 3 }) : problemHosts.join(', ');
    return { feeds, warning: t('Not working on {hosts}: detection rules that read {what} may not fire there.', { hosts: shown, what }) };
  }
  return { feeds, warning: null };
}

function ModuleDependents({ moduleId, enabled, audience, agents, agentId }: { moduleId: string; enabled: boolean; audience: string; agents: Agent[]; agentId?: string | null }) {
  const problemHosts = useMemo(() => [...new Set(groupFindings(moduleId, agents).filter((g) => g.impact === 'problem').flatMap((g) => g.hosts))], [moduleId, agents]);
  const { feeds, warning } = dependencyLines(moduleId, { enabled, audience }, problemHosts);
  if (feeds.length === 0) return null;
  return (
    <div className="stack-sm">
      <div className="section-title">{t('What depends on this')}</div>
      <p className="dep-note">
        <T
          text="Feeds {kinds}, which detection rules read. <a>Open the rules</a>."
          values={{
            kinds: feeds.map((c, i) => (
              <span key={c}>
                {i > 0 ? ', ' : ''}
                {CATEGORY_PAGE[c] ? <Link to={`${CATEGORY_PAGE[c]}?module=${encodeURIComponent(moduleId)}${agentId ? `&agent=${encodeURIComponent(agentId)}` : ''}`}>{categoryLabel(c)}</Link> : categoryLabel(c)}
              </span>
            )),
          }}
          tags={{ a: (c) => <Link to="/rules">{c}</Link> }}
        />
      </p>
      {warning ? (
        <div className="banner banner-warn" role="status">
          {warning}
        </div>
      ) : null}
    </div>
  );
}

interface EditorProps {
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
}

/** Another module or level is another form. */
export function ModuleConfigEditor(props: EditorProps) {
  return <Editor key={`${catalogManifest(props.entry).id}|${props.scopeType}|${props.scopeId}`} {...props} />;
}

interface FormValue {
  enabled: boolean;
  settings: Record<string, unknown>;
}

/** What saving for the first time does while a collection profile sets the module. */
function ProfileSaveNote({ sources, enabled, audience }: { sources: ProfileSource[]; enabled: boolean; audience: string }) {
  if (sources.length === 0) return null;
  const names = [...new Set(sources.map((s) => s.name))].join(', ');
  return (
    <div className="banner banner-info" role="note">
      <span>
        {t('A collection profile sets this module: {names}. Saving stores only the fields you change here; they win over the profile, and the other values still come from it.', { names })}{' '}
        {enabled
          ? t('The switch is always stored too: the module then stays turned on for {audience}, whatever a profile says.', { audience })
          : t('The switch is always stored too: the module then stays turned off for {audience}, whatever a profile says.', { audience })}
      </span>
    </div>
  );
}

function Editor({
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
}: EditorProps) {
  const toast = useToast();
  const m = catalogManifest(entry);
  const schema = m.config_schema && typeof m.config_schema === 'object' ? m.config_schema : EMPTY_SCHEMA;
  const allQ = useApiQuery<ListResponse<ModuleConfig>>('/module-configs', { limit: 500 });
  const effQ = useApiQuery<EffectiveConfigResponse>(scopeType === 'agent' && scopeId ? `/agents/${scopeId}/config` : null);
  const overrides = asItems(allQ.data).filter((c) => c.module_id === m.id);
  const here = overrides.find((c) => c.scope_type === scopeType && (scopeType === 'global' ? !c.scope_id : c.scope_id === scopeId));

  const appliedQ = useAppliedProfiles();
  const applied = appliedQ.data;
  const profile = profileAt(m.id, scopeType, scopeId, agents, applied);

  // The values in effect at this level; undefined until everything they are made of has arrived, because saving
  // on top of a configuration that could not be read would overwrite it.
  const inEffect = (): FormValue | undefined => {
    if (!allQ.data || !applied) return undefined;
    const defaults: FormValue = { enabled: m.enabled_by_default, settings: m.default_settings ?? {} };
    let v = defaults;
    if (scopeType === 'agent') {
      if (!effQ.data) return undefined;
      const set = effQ.data.config?.modules?.[m.id];
      if (set) v = { enabled: set.enabled, settings: mergeSettings(defaults.settings, set.settings ?? {}) };
    } else {
      v = moduleAt(defaults, profile, overrides, scopeId);
    }
    return { enabled: v.enabled, settings: withDefaults(schema, v.settings) as Record<string, unknown> };
  };
  const base = inEffect();
  // an edit remembers what it started from, so that values which change meanwhile show through where nothing was typed
  const [edit, setEdit] = useState<{ from: FormValue; to: FormValue } | null>(null);
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const state: FormValue | undefined =
    base && edit
      ? {
          enabled: edit.to.enabled === edit.from.enabled ? base.enabled : edit.to.enabled,
          settings: withChanges(base.settings, edit.from.settings, edit.to.settings),
        }
      : base;
  const change = (part: Partial<FormValue>) => {
    if (base && state) setEdit({ from: base, to: { ...state, ...part } });
  };
  const reset = () => {
    setEdit(null);
    setClientErrors({});
  };

  const save = useApiMutation(
    (v: { value: FormValue; from: FormValue }) =>
      api.put<ModuleConfig>('/module-configs', {
        scope_type: scopeType,
        scope_id: scopeType === 'global' ? null : scopeId,
        module_id: m.id,
        enabled: v.value.enabled,
        // the server puts the levels together field by field: what is not stored here keeps coming from below
        settings: withChanges(here?.settings ?? {}, v.from.settings, v.value.settings),
      }),
    {
      invalidate: ['/module-configs', '/agents', '/module-catalog'],
      onSuccess: () => {
        reset();
        toast.success(t('Configuration of {name} saved', { name: m.name }), t('Affected agents pick it up with their next heartbeat.'));
      },
    },
  );
  const del = useApiMutation((id: string) => api.del(`/module-configs/${id}`), {
    invalidate: ['/module-configs', '/agents'],
    onSuccess: () => {
      reset();
      toast.success(t('Now using inherited settings'), t('The value from the broader level applies again.'));
    },
    onError: (e) => toast.error(t('Could not switch to inherited settings'), tServer(e.message)),
  });

  const serverErrors: Record<string, string> = {};
  if (save.error instanceof ApiError) {
    for (const [k, v] of Object.entries(save.error.fieldErrors())) serverErrors[k.replace(/^settings\.?/, '')] = v;
  }
  const errors = { ...serverErrors, ...clientErrors };
  const needsScopeId = scopeType !== 'global' && !scopeId;
  const audience = scopeName(scopeType, scopeId, systems, agents);
  const level = levelState(m.id, scopeType, scopeId, overrides, agents, systems, applied);
  const levelWording = levelText(level, scopeType, m.enabled_by_default);
  const effectiveSource = effQ.data?.source_scope?.[m.id];
  const effectiveProfile = effQ.data?.profile;
  const profileSources = profilesOfModule(m.id, applied);
  // the profiles that decide something for the computers this level covers
  const coveredProfiles = profileSources.filter(
    (p) => p.assignment === profile?.assignment || scopeType === 'global' || (scopeType === 'system' && p.assignment.scope_type === 'agent' && agents.find((a) => a.id === p.assignment.scope_id)?.system_id === scopeId),
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!state || !base) return;
    const errs = validateSchema(schema, state.settings);
    setClientErrors(errs);
    if (Object.keys(errs).length === 0) save.mutate({ value: state, from: base });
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
            {m.platforms.length ? m.platforms.map((p) => <OsBadge key={p} os={p} />) : <Badge tone="neutral">{t('Cross-platform')}</Badge>}
          </div>
        </div>
        {m.description ? <p className="muted">{m.description}</p> : null}
      </div>

      <ModuleFindings moduleId={m.id} agents={reporters ?? []} scrollTo={scrollToFindings} onScrolled={onScrolledToFindings} />
      <ModuleDependents moduleId={m.id} enabled={effectiveEnabled(m.id, scopeType, scopeId, overrides, agents, m.enabled_by_default, applied).enabled} audience={audience} agents={reporters ?? []} agentId={scopeType === 'agent' ? scopeId : null} />

      {needsScopeId ? (
        <div className="banner banner-info" role="status">
          {scopeType === 'system' ? t('Choose a system to see and change its settings.') : t('Choose an agent to see and change its settings.')}
        </div>
      ) : null}
      {needsScopeId ? null : <div className="section-title">{t('Where this module is customised')}</div>}
      {needsScopeId ? null : <QueryState query={allQ} compact skeletonRows={2}>
        {() => (
          <div className="stack-sm">
            {overrides.length === 0 && profileSources.length === 0 ? (
              <span className="muted small">{m.enabled_by_default ? t('Built-in defaults are in use everywhere (turned on by default).') : t('Built-in defaults are in use everywhere (turned off by default).')}</span>
            ) : (
              <ul className="stack-sm" style={{ margin: 0, paddingLeft: 18 }}>
                {profileSources.map((p) => (
                  <li key={`${p.assignment.scope_type}|${p.assignment.scope_id}`} className="small">
                    {p.module.enabled ? (
                      <T text="{level}: collection profile {name}, turned on" values={{ level: <strong>{scopeLabel(p.assignment.scope_type, p.assignment.scope_id, systems, agents)}</strong>, name: p.name }} />
                    ) : (
                      <T text="{level}: collection profile {name}, turned off" values={{ level: <strong>{scopeLabel(p.assignment.scope_type, p.assignment.scope_id, systems, agents)}</strong>, name: p.name }} />
                    )}
                  </li>
                ))}
                {overrides.map((o) => (
                  <li key={o.id} className="small">
                    {o.enabled ? (
                      <T text="{level} — turned on, updated {time}" values={{ level: <strong>{scopeLabel(o.scope_type, o.scope_id, systems, agents)}</strong>, time: <Time value={o.updated_at} /> }} />
                    ) : (
                      <T text="{level} — turned off, updated {time}" values={{ level: <strong>{scopeLabel(o.scope_type, o.scope_id, systems, agents)}</strong>, time: <Time value={o.updated_at} /> }} />
                    )}
                  </li>
                ))}
              </ul>
            )}
            {scopeType === 'agent' && scopeId ? (
              effQ.isError && !effQ.data ? (
                <ErrorPanel error={effQ.error} onRetry={() => void effQ.refetch()} compact />
              ) : effectiveSource === 'profile' ? (
                <span className="small">
                  {t('This agent currently uses the settings of:')}{' '}
                  <Badge tone="accent">{t('profile {name}', { name: profileName(effectiveProfile?.id ?? NO_PROFILE, applied?.profiles.find((p) => p.id === effectiveProfile?.id)?.name) })}</Badge>
                </span>
              ) : effectiveSource ? (
                <span className="small">
                  {t('This agent currently uses the settings of:')}{' '}<Badge tone="accent">{effectiveSource === 'global' ? t('All agents') : tid(`scope.${effectiveSource}`, humanize(effectiveSource))}</Badge>
                </span>
              ) : null
            ) : null}
            <span className="small">
              {t('At this level:')}{' '}
              <Badge tone={level.kind === 'custom' ? 'accent' : 'muted'} title={levelWording.title}>{levelWording.label}</Badge>
            </span>
          </div>
        )}
      </QueryState>}

      {needsScopeId || !appliedQ.error ? null : <ErrorPanel error={appliedQ.error} onRetry={appliedQ.refetch} compact />}
      {needsScopeId || !state ? null : (
        <form className="stack" onSubmit={submit} noValidate>
          {profile?.outdated ? (
            <p className="small muted" style={{ margin: 0 }}>
              {t('An older version of the profile {name} is in use here. Values that come from it are shown as in the new version and may differ.', { name: profile.name })}
            </p>
          ) : null}
          <Switch
            checked={state.enabled}
            disabled={!canWrite}
            onChange={(v) => change({ enabled: v })}
            label={switchLabel(state.enabled, audience)}
          />
          <SchemaForm schema={schema} value={state.settings} onChange={(v) => change({ settings: v })} errors={errors} disabled={!canWrite} idPrefix={`mc-${m.id}`} />
          <InlineError error={save.error && Object.keys(serverErrors).length === 0 ? save.error : null} />
          {canWrite && !here ? <ProfileSaveNote sources={coveredProfiles} enabled={state.enabled} audience={audience} /> : null}
          {canWrite ? (
            <div className="form-actions">
              {here ? (
                <ConfirmButton
                  variant="ghost"
                  icon={<Trash2 size={14} />}
                  title={t('Use inherited settings?')}
                  message={<T text="The settings of {module} made for {audience} are removed. The broader level (or the built-in default) applies again." values={{ module: <span className="mono">{m.id}</span>, audience }} />}
                  confirmLabel={t('Use inherited settings')}
                  onConfirm={() => del.mutateAsync(here.id)}
                >
                  {t('Use inherited settings')}
                </ConfirmButton>
              ) : null}
              <Button variant="ghost" onClick={reset}>
                {t('Reset')}
              </Button>
              <Button type="submit" variant="primary" icon={<Save size={14} />} loading={save.isPending}>
                {here ? t('Save changes') : t('Customise for {audience}', { audience })}
              </Button>
            </div>
          ) : (
            <p className="small muted">{t('You can look at these settings but not change them (requires the modules:write permission).')}</p>
          )}
        </form>
      )}

      <div className="section-title">{t('What agents report for this module')}</div>
      <CapabilityTable entry={entry} scopeNote={scopeNote} />
      {m.permissions.length ? (
        <KeyValue items={[[t('Required privileges'), <span className="mono small">{m.permissions.join(', ')}</span>]]} />
      ) : null}
      {m.docs ? (
        <details>
          <summary className="section-title" style={{ cursor: 'pointer' }}>
            {t('Documentation')}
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
  if (rows.length === 0) return <p className="muted small">{t('No capability reports yet.')}</p>;
  return (
    <div className="table-wrap">
      <table className="table dense cap-report">
        <thead>
          <tr>
            <th>{t('Capability')}</th>
            <th>{t('Agents reporting')}</th>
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
                    <span key={s} className="cap-count" title={tn(r.counts[s], '{n} agent reports this as {status}', '{n} agents report this as {status}', { status: humanize(s).toLowerCase() })}>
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
        {scopeNote ?? t('Number of agents reporting each status.')} {t('How each host does it, and why, is on that agent’s page.')}
      </p>
    </div>
  );
}
