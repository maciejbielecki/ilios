import { useRef } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';
import { Plus, ShieldAlert } from 'lucide-react';
import { api, asItems, errorMessage, totalOf } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { DetectionRuleSummary, ListResponse, PipelineStats } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { OsSelect, SeveritySelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { SplitView, useSplitDocked } from '../../components/SplitView';
import { RuleFitPanel } from './RuleFitPanel';
import type { DetectionRule } from '../../api/types';
import '../../styles/agents.css';
import { useAgents } from '../../components/filters';
import { fitColumns, type ColumnWidth } from '../agents/columnFit';
import { useElementWidth } from '../../lib/useElementWidth';
import { ruleReach, rulesOverview } from './rulesOverview';
import { useToast } from '../../components/Toasts';
import { RuleStateBadges, SourceBadge } from './SourceBadge';
import { Badge, Button, InlineError, PageHeader, Panel, SearchInput, Select, Stat, Switch, Tabs, Tags, Term, Toolbar } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { severityRank } from '../../lib/severity';
import { useKnownTab } from '../agents/useKnownTab';
import { useUrlState } from '../../lib/urlState';
import { IndicatorsPanel } from './IndicatorsPanel';
import { ThreatListsPanel } from './ThreatListsPanel';
import { SuppressionsPanel } from './SuppressionsPanel';
import { VulnerabilitiesPanel } from './VulnerabilitiesPanel';
import { t, tc, tid, tn } from '../../i18n';
import { TN } from '../../i18n/T';

/** `match`, `threshold`, `sequence` or `absence` as a word. */
const ruleKind = (kind: string): string => tid(`rulekind.${kind}`, humanize(kind));

/** Live engine figures from `GET /pipeline/stats` (rules:read). */
function PipelineStrip() {
  const q = useApiQuery<PipelineStats>('/pipeline/stats', undefined, { refetchInterval: 30_000 });
  if (q.isError) return <InlineError error={t('Pipeline statistics unavailable: {error}', { error: errorMessage(q.error) })} />;
  const s = q.data;
  if (!s) return null;
  const rejected = s.engine.rules_rejected ?? 0;
  const shed = s.queue.events_shed ?? 0;
  return (
    <div className="grid-4" style={{ marginBottom: 12 }} aria-label={t('Detection pipeline')}>
      <Stat
        label={t('Rules loaded')}
        value={formatNumber(s.engine.rules_loaded)}
        tone={rejected ? 'bad' : 'good'}
        hint={rejected ? tn(rejected, '{n} rejected by the engine', '{n} rejected by the engine') : t('none rejected')}
      />
      <Stat
        label={<Term help={t('How many incoming events the detection rules have checked since the server started. The counter is kept in memory and starts again from zero when the server restarts.')}>{t('Events evaluated')}</Term>}
        value={formatNumber(s.engine.events_processed)}
        hint={tn(s.detections.total, '{n} detection', '{n} detections')}
      />
      <Stat
        label={<Term help={t('How long an event waits between arriving at the server and being checked by the rules. Low is good; a growing value means detection is falling behind.')}>{t('Pipeline lag')}</Term>}
        value={`${formatNumber(s.queue.lag_ms_last)} ms`}
        hint={t('max {lag} ms · {count} queued', { lag: formatNumber(s.queue.lag_ms_max), count: formatNumber(s.queue.queued_events) })}
        tone={s.queue.lag_ms_last > 5000 ? 'warn' : 'default'}
      />
      <Stat
        label={<Term help={t('Events that arrive faster than the rules can check them wait in the database and are checked later. These waited too long and were given up: they are stored and you can search them, but they produce no detections. The number should stay at zero.')}>{t('Events never checked')}</Term>}
        value={formatNumber(shed)}
        tone={shed ? 'bad' : 'default'}
        hint={shed ? t('stored, but no rule has looked at them') : t('every event was or will be checked')}
      />
    </div>
  );
}

const GUIDE_NODES = [
  { id: 'src', label: t('Data source'), sublabel: t('a module on the host collects it'), to: '/modules' },
  { id: 'event', label: t('Event'), sublabel: t('one thing that happened'), to: '/logs' },
  { id: 'rule', label: t('Rule matches'), sublabel: t('a condition on events') },
  { id: 'det', label: tc('hit', 'Detection'), sublabel: t('one hit of a rule') },
  { id: 'inc', label: t('Incident'), sublabel: t('related detections, grouped'), to: '/incidents' },
  { id: 'notify', label: t('Notification'), sublabel: t('who is told'), to: '/notifications' },
];

/** Page width (px) from which a click docks a preview, and from which the pane is always there. */
const SPLIT_FROM = 1500;
const PANE_ALWAYS_FROM = 2200;
/**
 * The columns after the rule name, in the order they are given up (last first), with the width each measured at with
 * real content. The list shows the first ones that fit its own box (pane or not); `mitre` and `tags` are content-sized up
 * to their 240 px cap, so the cap is their worst case.
 */
export const RULE_COLUMN_ORDER: ColumnWidth[] = [
  { id: 'enabled', width: 98 },
  { id: 'severity', width: 102 },
  { id: 'reach', width: 150 },
  { id: 'last', width: 100 },
  { id: 'hits', width: 80 },
  { id: 'os', width: 109 },
  { id: 'source', width: 130 },
  { id: 'kind', width: 90 },
  { id: 'upd', width: 110 },
  { id: 'mitre', width: 240 },
  { id: 'cat', width: 177 },
  { id: 'ver', width: 97 },
  { id: 'tags', width: 240 },
  { id: 'created', width: 110 },
];
/** The rule name takes what is left and truncates; it is never narrower than this. */
export const RULE_NAME_MIN = 200;

function RulesPane({ rows }: { rows: readonly DetectionRuleSummary[] }) {
  const { agents, isSuccess } = useAgents();
  const o = rulesOverview(rows, isSuccess ? agents : undefined);
  const cannot = o.cannotFire.rejected + o.cannotFire.noHost;
  return (
    <div className="stack">
      <p style={{ margin: 0, maxWidth: 'var(--measure, 68ch)' }}>{t('Select a rule to see what it reads, how it fits, when it last fired and the way to edit it.')}</p>
      <dl className="kv-list">
        <dt>{t('Rules')}</dt><dd>{formatNumber(o.total)}</dd>
        <dt>{t('On')}</dt><dd>{formatNumber(o.on)}</dd>
        <dt>{t('Off')}</dt><dd>{formatNumber(o.total - o.on)}</dd>
        <dt>{t('Cannot fire')}</dt><dd style={cannot > 0 ? { color: 'var(--warn)' } : undefined}>{formatNumber(cannot)}</dd>
        <dt>{t('Fired in 24 h')}</dt><dd>{formatNumber(o.firedLast24h)}</dd>
      </dl>
      {cannot > 0 ? <Link to="/rules?reach=cannot">{t('Show the rules that cannot fire')}</Link> : null}
    </div>
  );
}

function RulesSummary() {
  const q = useApiQuery<ListResponse<DetectionRuleSummary>>('/rules', { limit: 500 });
  const { agents, isSuccess } = useAgents();
  if (!q.data) return null;
  const o = rulesOverview(asItems(q.data), isSuccess ? agents : undefined);
  const cannot = o.cannotFire.rejected + o.cannotFire.noHost;
  return (
    <Summary tone={o.tone} actions={cannot > 0 ? <Link className="btn btn-sm" to="/rules?reach=cannot">{tn(cannot, 'Show the {n} that cannot fire', 'Show the {n} that cannot fire')}</Link> : undefined}>
      {o.sentence}
    </Summary>
  );
}

/** The docked preview of one rule: what it says, how it fits, when it last fired, and the way to the editor. */
function RulePreview({ id }: { id: string }) {
  const q = useApiQuery<DetectionRule>(`/rules/${encodeURIComponent(id)}`);
  const { agents } = useAgents();
  return (
    <QueryState query={q} compact skeletonRows={4}>
      {(r) => (
        <div className="stack">
          <p style={{ margin: 0, maxWidth: 'var(--measure, 68ch)' }}>{r.description || t('This rule has no description.')}</p>
          <div className="row small">
            <SeverityBadge value={r.severity} compact />
            {r.os ? <OsBadge os={r.os} /> : <span className="muted">{t('Any OS')}</span>}
            <span className="muted">{r.kind ? ruleKind(r.kind) : ''}</span>
          </div>
          <p className="small" style={{ margin: 0 }}>
            <TN n={r.hit_count} one="Last fired: {time} · {n} hit in total" other="Last fired: {time} · {n} hits in total" values={{ time: r.last_hit_at ? <Time value={r.last_hit_at} /> : t('never') }} />
          </p>
          <RuleFitPanel yaml={r.yaml ?? ''} agents={agents} title={r.name} />
          <Link className="btn btn-primary" to={`/rules/${encodeURIComponent(r.id)}`}>
            {t('Edit rule')}
          </Link>
        </div>
      )}
    </QueryState>
  );
}

function RulesList() {
  const { can } = useAuth();
  const { agents, isSuccess: agentsKnown } = useAgents();
  const toast = useToast();
  const navigate = useNavigate();
  // the editor's "All rules" link and its redirects bring the user back to this filtered list
  const location = useLocation();
  const [f, setF] = useUrlState({ q: '', enabled: '', source: '', os: '', severity_min: '', reach: '', sel: '' });
  const docked = useSplitDocked(SPLIT_FROM) === true;
  // the list beside the pane: always rendered, its own width decides which optional columns fit
  const masterRef = useRef<HTMLDivElement>(null);
  const masterWidth = useElementWidth(masterRef);
  const q = useApiQuery<ListResponse<DetectionRuleSummary>>('/rules', {
    q: f.q,
    enabled: f.enabled,
    source: f.source,
    os: f.os,
    severity_min: f.severity_min,
    limit: 500,
  });
  const toggle = useApiMutation(
    ({ id, enable }: { id: string; enable: boolean }) => api.post(`/rules/${encodeURIComponent(id)}/${enable ? 'enable' : 'disable'}`),
    {
      invalidate: ['/rules', '/pipeline'],
      onSuccess: (_r, v) => toast.success(v.enable ? t('Rule enabled') : t('Rule disabled')),
      onError: (e) => toast.error(t('Could not change rule state'), errorMessage(e)),
    },
  );
  const canWrite = can('rules:write');

  const columns: Column<DetectionRuleSummary>[] = [
    {
      id: 'name',
      header: t('Rule'),
      grow: true,
      sortValue: (r) => r.name,
      cell: (r) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{r.name}</div>
          <div className="mono faint small truncate">{r.id}</div>
          {ruleReach(r, agentsKnown ? agents : undefined).state === 'no-host' ? (
            <span className="show-lt-xl"><Badge tone="warn">{ruleReach(r, agents).text}</Badge></span>
          ) : null}
        </div>
      ),
    },
    {
      id: 'source',
      header: t('Source'),
      width: 130,
      sortValue: (r) => r.source,
      cell: (r) => (
        <span className="row" style={{ gap: 4 }}>
          <SourceBadge source={r.source} />
          <RuleStateBadges rule={r} />
        </span>
      ),
    },
    { id: 'kind', header: t('Kind'), width: 90, hideBelow: 'xl', sortValue: (r) => r.kind ?? '', cell: (r) => (r.kind ? ruleKind(r.kind) : <span className="muted">—</span>) },
    { id: 'os', header: 'OS', width: 100, sortValue: (r) => r.os ?? '', cell: (r) => (r.os ? <OsBadge os={r.os} /> : <span className="muted">{tc('system', 'Any')}</span>) },
    { id: 'severity', header: t('Severity'), width: 100, sortValue: (r) => severityRank(r.severity), cell: (r) => <SeverityBadge value={r.severity} compact /> },
    { id: 'mitre', header: 'MITRE', hideBelow: 'xl', maxWidth: 240, cell: (r) => <Tags tags={r.mitre} /> },
    {
      id: 'reach',
      header: <Term help={t('Whether the rule can fire at all: it is on, accepted by the engine and a host of its OS is enrolled. Whether its data source is on is shown in the rule editor.')}>{t('Can fire')}</Term>,
      width: 150,
      hideBelow: 'xl',
      sortValue: (r) => ruleReach(r, agentsKnown ? agents : undefined).state,
      cell: (r) => {
        const x = ruleReach(r, agentsKnown ? agents : undefined);
        return <span className={x.state === 'unknown' || x.state === 'off' ? 'muted' : undefined} style={x.state === 'no-host' || x.state === 'rejected' ? { color: 'var(--warn)' } : undefined}>{x.text}</span>;
      },
    },
    { id: 'hits', header: <Term help={t('How many times this rule has raised a detection.')}>{t('Hits')}</Term>, width: 80, align: 'right', sortValue: (r) => r.hit_count, cell: (r) => <span className="mono">{formatNumber(r.hit_count)}</span> },
    { id: 'last', header: t('Last hit'), width: 100, hideBelow: 'sm', sortValue: (r) => r.last_hit_at ?? '', cell: (r) => <Time value={r.last_hit_at} /> },
    { id: 'cat', header: t('Incident category'), hideBelow: '2xl', sortValue: (r) => r.category, cell: (r) => humanize(r.category) },
    { id: 'ver', header: t('Version'), width: 80, hideBelow: '2xl', align: 'right', sortValue: (r) => r.version, cell: (r) => <span className="mono">{r.version}</span> },
    { id: 'upd', header: t('Updated'), width: 110, hideBelow: '2xl', sortValue: (r) => r.updated_at, cell: (r) => <Time value={r.updated_at} /> },
    { id: 'tags', header: t('Tags'), hideBelow: '3xl', maxWidth: 240, cell: (r) => <Tags tags={r.tags} /> },
    { id: 'created', header: t('Created'), width: 110, hideBelow: '3xl', sortValue: (r) => r.created_at, cell: (r) => <Time value={r.created_at} /> },
    {
      id: 'enabled',
      header: tc('rule', 'Enabled'),
      width: 80,
      sortValue: (r) => (r.enabled ? 1 : 0),
      cell: (r) => (
        <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <Switch
            checked={r.enabled}
            disabled={!canWrite || toggle.isPending}
            label={<span className="sr-only">{t('Enable {name}', { name: r.name })}</span>}
            onChange={(v) => toggle.mutate({ id: r.id, enable: v })}
          />
        </span>
      ),
    },
  ];

  const fit = fitColumns(RULE_COLUMN_ORDER, RULE_NAME_MIN, masterWidth);
  const shown = fit ? columns.filter((c) => c.id === 'name' || fit.has(c.id)) : columns;

  return (
    <>
      <PipelineStrip />
      <Panel flush>
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <SearchInput value={f.q} onChange={(v) => setF({ q: v })} placeholder={t('Search id, name, description, MITRE…')} />
            <Select
              aria-label={tc('rule', 'Enabled')}
              value={f.enabled}
              onChange={(e) => setF({ enabled: e.target.value })}
              placeholder={t('Enabled & disabled')}
              options={[
                { value: 'true', label: t('Enabled only') },
                { value: 'false', label: t('Disabled only') },
              ]}
            />
            <Select
              aria-label={t('Source')}
              value={f.source}
              onChange={(e) => setF({ source: e.target.value })}
              placeholder={t('Any source')}
              options={[
                { value: 'builtin', label: tc('rule', 'Built-in') },
                { value: 'custom', label: tc('rule', 'Custom') },
                { value: 'plugin', label: t('Plugin') },
              ]}
            />
            <OsSelect value={f.os} onChange={(v) => setF({ os: v })} />
            <SeveritySelect value={f.severity_min} onChange={(v) => setF({ severity_min: v })} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => (
            <>
              {f.reach === 'cannot' ? (
                <div className="small" style={{ padding: '8px 14px' }}>
                  {t('Showing only the rules that cannot fire.')}{' '}<button type="button" className="btn btn-ghost btn-sm" onClick={() => setF({ reach: '' })}>{t('Show all rules')}</button>
                </div>
              ) : null}
              <SplitView
                open={docked && !!f.sel}
                onClose={() => setF({ sel: '' })}
                title={asItems(d).find((r) => r.id === f.sel)?.name ?? f.sel}
                detail={f.sel ? <RulePreview id={f.sel} /> : null}
                minWidth={SPLIT_FROM}
                keepPaneFrom={PANE_ALWAYS_FROM}
                placeholder={<RulesPane rows={asItems(d)} />}
              >
              <div ref={masterRef}>
              <DataTable
                columns={shown}
                rows={asItems(d).filter((r) => f.reach !== 'cannot' || ['rejected', 'no-host'].includes(ruleReach(r, agentsKnown ? agents : undefined).state))}
                rowKey={(r) => r.id}
                activeKey={docked ? f.sel || null : null}
                onRowClick={(r) => (docked ? setF({ sel: r.id }) : navigate(`/rules/${encodeURIComponent(r.id)}`, { state: { rulesSearch: location.search } }))}
                defaultSort={{ key: 'severity', dir: 'desc' }}
                empty={t('No detection rules match these filters.')}
                caption={t('Detection rules')}
              />
              </div>
              </SplitView>
              <div className="small muted" style={{ padding: '8px 14px' }}>
                {tn(totalOf(d), '{n} rule', '{n} rules')}
                {totalOf(d) > asItems(d).length ? ` ${t('(first {shown} shown; refine the filters)', { shown: formatNumber(asItems(d).length) })}` : ''}
              </div>
            </>
          )}
        </QueryState>
      </Panel>
    </>
  );
}

export default function RulesPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [entry, setT] = useUrlState({ tab: 'rules' });
  const tab = useKnownTab(entry.tab, can('events:read') ? ['rules', 'suppressions', 'indicators', 'lists', 'vulns'] : ['rules', 'suppressions', 'indicators', 'lists'], (v) => setT({ tab: v }));
  return (
    <>
      <PageHeader
        title={t('Detection Rules')}
        icon={<ShieldAlert size={20} />}
        subtitle={t('Deterministic detection: rules, suppressions, threat indicators and vulnerability findings.')}
        actions={
          <>
          <PageGuideTrigger id="page-rules" />
          {can('rules:write') ? <Link className="btn" to="/rules/import-sigma">{t('Import Sigma rules')}</Link> : null}
          {can('rules:write') ? (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => navigate('/rules/new', { state: { rulesSearch: location.search } })}>
              {t('New rule')}
            </Button>
          ) : null}
          </>
        }
      />
      <RulesSummary />
      <PageGuide id="page-rules" title={t('How detection rules work')}>
        <p>
          {t('Agents collect events from their data sources. A rule is a condition on those events: when events match, the rule raises a detection, related detections are grouped into one incident, and notification policies decide who is told. A rule can only fire where its data source is on.')}
        </p>
        <FlowDiagram label={t('From data source to notification')} layout="pipeline" nodes={GUIDE_NODES} />
      </PageGuide>
      <Tabs
        value={tab}
        onValueChange={(v) => setT({ tab: v })}
        tabs={[
          { value: 'rules', label: t('Rules'), content: <RulesList /> },
          { value: 'suppressions', label: t('Suppressions'), content: <SuppressionsPanel /> },
          { value: 'indicators', label: t('Threat indicators'), content: <IndicatorsPanel /> },
          { value: 'lists', label: t('Threat lists'), content: <ThreatListsPanel /> },
          // findings and advisories are guarded by events:read on the server
          { value: 'vulns', label: t('Vulnerabilities'), content: <VulnerabilitiesPanel />, hidden: !can('events:read') },
        ]}
      />
    </>
  );
}
