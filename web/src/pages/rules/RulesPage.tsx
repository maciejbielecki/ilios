import { useLocation, useNavigate } from 'react-router';
import { Plus, ShieldAlert } from 'lucide-react';
import { api, asItems, errorMessage, totalOf } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { DetectionRuleSummary, ListResponse, PipelineStats } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { OsSelect, SeveritySelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { RuleStateBadges, SourceBadge } from './SourceBadge';
import { Button, InlineError, PageHeader, Panel, SearchInput, Select, Stat, Switch, Tabs, Tags, Term, Toolbar } from '../../components/ui';
import { formatCount, formatNumber, humanize } from '../../lib/format';
import { severityRank } from '../../lib/severity';
import { useUrlState } from '../../lib/urlState';
import { IndicatorsPanel } from './IndicatorsPanel';
import { SuppressionsPanel } from './SuppressionsPanel';
import { VulnerabilitiesPanel } from './VulnerabilitiesPanel';

/** Live engine figures from `GET /pipeline/stats` (rules:read). */
function PipelineStrip() {
  const q = useApiQuery<PipelineStats>('/pipeline/stats', undefined, { refetchInterval: 30_000 });
  if (q.isError) return <InlineError error={`Pipeline statistics unavailable: ${errorMessage(q.error)}`} />;
  const s = q.data;
  if (!s) return null;
  const rejected = s.engine.rules_rejected ?? 0;
  const shed = s.queue.events_shed ?? 0;
  return (
    <div className="grid-4" style={{ marginBottom: 12 }} aria-label="Detection pipeline">
      <Stat
        label="Rules loaded"
        value={formatNumber(s.engine.rules_loaded)}
        tone={rejected ? 'bad' : 'good'}
        hint={rejected ? `${formatNumber(rejected)} rejected by the engine` : 'none rejected'}
      />
      <Stat
        label={<Term help="How many incoming events the detection rules have checked since the server started. The counter is kept in memory and starts again from zero when the server restarts.">Events evaluated</Term>}
        value={formatNumber(s.engine.events_processed)}
        hint={formatCount(s.detections.total, 'detection')}
      />
      <Stat
        label={<Term help="How long an event waits between arriving at the server and being checked by the rules. Low is good; a growing value means detection is falling behind.">Pipeline lag</Term>}
        value={`${formatNumber(s.queue.lag_ms_last)} ms`}
        hint={`max ${formatNumber(s.queue.lag_ms_max)} ms · ${formatNumber(s.queue.queued_events)} queued`}
        tone={s.queue.lag_ms_last > 5000 ? 'warn' : 'default'}
      />
      <Stat
        label={<Term help="Events that were stored but skipped by the rules because the evaluation queue was full. They produce no detections; the number should stay at zero.">Events shed</Term>}
        value={formatNumber(shed)}
        tone={shed ? 'bad' : 'default'}
        hint={shed ? 'stored but not evaluated (queue full)' : `queue limit ${formatNumber(s.queue.max_queue_events)}`}
      />
    </div>
  );
}

function RulesList() {
  const { can } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  // the editor's "All rules" link and its redirects bring the user back to this filtered list
  const location = useLocation();
  const [f, setF] = useUrlState({ q: '', enabled: '', source: '', os: '', severity_min: '' });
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
      onSuccess: (_r, v) => toast.success(`Rule ${v.enable ? 'enabled' : 'disabled'}`),
      onError: (e) => toast.error('Could not change rule state', errorMessage(e)),
    },
  );
  const canWrite = can('rules:write');

  const columns: Column<DetectionRuleSummary>[] = [
    {
      id: 'name',
      header: 'Rule',
      sortValue: (r) => r.name,
      cell: (r) => (
        <div style={{ minWidth: 0 }}>
          <div className="truncate">{r.name}</div>
          <div className="mono faint small truncate">{r.id}</div>
        </div>
      ),
    },
    {
      id: 'source',
      header: 'Source',
      width: 130,
      sortValue: (r) => r.source,
      cell: (r) => (
        <span className="row" style={{ gap: 4 }}>
          <SourceBadge source={r.source} />
          <RuleStateBadges rule={r} />
        </span>
      ),
    },
    { id: 'kind', header: 'Kind', width: 90, hideBelow: 'xl', sortValue: (r) => r.kind ?? '', cell: (r) => (r.kind ? humanize(r.kind) : <span className="muted">—</span>) },
    { id: 'os', header: 'OS', width: 100, sortValue: (r) => r.os ?? '', cell: (r) => (r.os ? <OsBadge os={r.os} /> : <span className="muted">Any</span>) },
    { id: 'severity', header: 'Severity', width: 100, sortValue: (r) => severityRank(r.severity), cell: (r) => <SeverityBadge value={r.severity} compact /> },
    { id: 'mitre', header: 'MITRE', hideBelow: 'xl', cell: (r) => <Tags tags={r.mitre} /> },
    { id: 'hits', header: <Term help="How many times this rule has raised a detection.">Hits</Term>, width: 80, align: 'right', sortValue: (r) => r.hit_count, cell: (r) => <span className="mono">{formatNumber(r.hit_count)}</span> },
    { id: 'last', header: 'Last hit', width: 100, hideBelow: 'sm', sortValue: (r) => r.last_hit_at ?? '', cell: (r) => <Time value={r.last_hit_at} /> },
    {
      id: 'enabled',
      header: 'Enabled',
      width: 80,
      sortValue: (r) => (r.enabled ? 1 : 0),
      cell: (r) => (
        <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
          <Switch
            checked={r.enabled}
            disabled={!canWrite || toggle.isPending}
            label={<span className="sr-only">Enable {r.name}</span>}
            onChange={(v) => toggle.mutate({ id: r.id, enable: v })}
          />
        </span>
      ),
    },
  ];

  return (
    <>
      <PipelineStrip />
      <Panel flush>
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <SearchInput value={f.q} onChange={(v) => setF({ q: v })} placeholder="Search id, name, description, MITRE…" />
            <Select
              aria-label="Enabled"
              value={f.enabled}
              onChange={(e) => setF({ enabled: e.target.value })}
              placeholder="Enabled & disabled"
              options={[
                { value: 'true', label: 'Enabled only' },
                { value: 'false', label: 'Disabled only' },
              ]}
            />
            <Select
              aria-label="Source"
              value={f.source}
              onChange={(e) => setF({ source: e.target.value })}
              placeholder="Any source"
              options={[
                { value: 'builtin', label: 'Built-in' },
                { value: 'custom', label: 'Custom' },
                { value: 'plugin', label: 'Plugin' },
              ]}
            />
            <OsSelect value={f.os} onChange={(v) => setF({ os: v })} />
            <SeveritySelect value={f.severity_min} onChange={(v) => setF({ severity_min: v })} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => (
            <>
              <DataTable
                columns={columns}
                rows={asItems(d)}
                rowKey={(r) => r.id}
                onRowClick={(r) => navigate(`/rules/${encodeURIComponent(r.id)}`, { state: { rulesSearch: location.search } })}
                defaultSort={{ key: 'severity', dir: 'desc' }}
                empty="No detection rules match these filters."
                caption="Detection rules"
              />
              <div className="small muted" style={{ padding: '8px 14px' }}>
                {formatCount(totalOf(d), 'rule')}
                {totalOf(d) > asItems(d).length ? ` (first ${asItems(d).length} shown; refine the filters)` : ''}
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
  const [t, setT] = useUrlState({ tab: 'rules' });
  return (
    <>
      <PageHeader
        title="Detection Rules"
        icon={<ShieldAlert size={20} />}
        subtitle="Deterministic detection: rules, suppressions, threat indicators and vulnerability findings."
        actions={
          can('rules:write') ? (
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => navigate('/rules/new', { state: { rulesSearch: location.search } })}>
              New rule
            </Button>
          ) : null
        }
      />
      <Tabs
        value={t.tab}
        onValueChange={(v) => setT({ tab: v })}
        tabs={[
          { value: 'rules', label: 'Rules', content: <RulesList /> },
          { value: 'suppressions', label: 'Suppressions', content: <SuppressionsPanel /> },
          { value: 'indicators', label: 'Threat indicators', content: <IndicatorsPanel /> },
          // findings and advisories are guarded by events:read on the server
          { value: 'vulns', label: 'Vulnerabilities', content: <VulnerabilitiesPanel />, hidden: !can('events:read') },
        ]}
      />
    </>
  );
}
