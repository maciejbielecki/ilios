// Modules, tab "Agent modules".

import { useCallback, useMemo, useState } from 'react';
import { useQueries } from '@tanstack/react-query';
import { Link } from 'react-router';
import { api, asItems } from '../../api/client';
import { apiKey, useApiQuery } from '../../api/hooks';
import type { Agent, ListResponse, ModuleCatalogEntry, ModuleConfig, ModuleReport, OsFamily, ScopeType, SystemRecord } from '../../api/types';
import { OsBadge } from '../../components/badges';
import { type Column, DataTable } from '../../components/DataTable';
import { OsSelect } from '../../components/filters';
import { InSummarySlot } from './SummarySlot';
import { Summary } from '../../components/Summary';
import { CoverageMap } from './CoverageMap';
import { type CoverageColumn, type CoverageRow, coverageSummary } from './coverage';
import { categoriesOfModule, categoryLabel, liveAgents } from './dataSources';
import { QueryState } from '../../components/QueryState';
import { Badge, EmptyState, Panel, Skeleton } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { ModuleConfigEditor } from './ModuleConfigEditor';
import { LAYER_NOTE, ScopeBar } from './ScopeBar';
import { buildCoverage, catalogHealth, catalogManifest, entryForAgents, type HealthContext, HOST_COLUMNS_MAX } from './health';
import { useAppliedProfiles } from './layers';
import { effectiveEnabled, levelState, levelText, scopeName } from './levels';
import { t, tc, tid } from '../../i18n';
import { T } from '../../i18n/T';

/** Up to this many agents the module health is built from each agent's own report; above it, from the catalog's `health_summary`. */
const DETAIL_AGENTS_MAX = 25;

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
          aria-label={t('Show how to fix {name}', { name: catalogManifest(entry).name })}
          onClick={(e) => {
            e.stopPropagation();
            onShowFix(moduleId);
          }}
        >
          {t('Show how to fix')}
        </button>
      ) : null}
    </div>
  );
}

export function AgentModulesTab({ canWrite }: { canWrite: boolean }) {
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
  const applied = useAppliedProfiles().data;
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
    const eff = effectiveEnabled(m.id, viewType, scopeId, allConfigs, agents, m.enabled_by_default, applied);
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
  const coverage = buildCoverage(entries, agents, reportMap, allConfigs, systems, applied);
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
      header: t('Module'),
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
    { id: 'version', header: t('Version'), cell: (e) => <span className="mono">{catalogManifest(e).version}</span>, hideBelow: 'xl' },
    { id: 'kind', header: t('Kind'), cell: (e) => tid(`moduleKind.${catalogManifest(e).kind}`, humanize(catalogManifest(e).kind)), hideBelow: 'xl' },
    {
      id: 'platforms',
      header: 'OS',
      cell: (e) => {
        const p = catalogManifest(e).platforms;
        return p.length ? <span className="row" style={{ gap: 4 }}>{p.map((o) => <OsBadge key={o} os={o} />)}</span> : <Badge tone="neutral">{tc('operating system', 'Any')}</Badge>;
      },
    },
    {
      id: 'agents',
      header: t('Agents'),
      cell: (e) => (scopeActive && scopedPending ? <span className="faint">…</span> : <span className="mono">{formatNumber(viewEntry(e).agents_reporting)}</span>),
      align: 'right',
      sortValue: (e) => viewEntry(e).agents_reporting ?? 0,
    },
    {
      id: 'caps',
      header: scopeType === 'global' || !scopeId ? t('Works on hosts') : t('Works on these hosts'),
      cell: (e) => {
        const ctx = healthCtx(e);
        return ctx === 'pending' ? <span className="faint small">{t('Checking…')}</span> : <CapSummary entry={e} os={(u.os as OsFamily | '') || ''} ctx={ctx} onShowFix={showFix} />;
      },
      hideBelow: 'sm',
    },
    {
      id: 'feeds',
      header: t('Feeds'),
      hideBelow: '2xl',
      cell: (e) => {
        const cats = categoriesOfModule(catalogManifest(e).id);
        return cats.length ? <span className="small">{cats.length > 3 ? t('{names} and {n} more', { names: cats.slice(0, 3).map(categoryLabel).join(', '), n: cats.length - 3 }) : cats.map(categoryLabel).join(', ')}</span> : <span className="faint small">—</span>;
      },
    },
    {
      id: 'scope',
      header: t('At this level'),
      cell: (e) => {
        if (scopeType !== 'global' && !scopeId) return <span className="faint small">—</span>;
        const st = levelState(catalogManifest(e).id, scopeType, scopeId, allConfigs, agents, systems, applied);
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
            <T text="No host is reporting yet, so there is nothing to show coverage for. <a>Add computer</a>." tags={{ a: (c) => <Link to="/agents/enroll">{c}</Link> }} />
          </Summary>
        ) : null}
      </InSummarySlot>
      <Panel>
        <div className="stack-sm">
          <div className="row-between">
            <ScopeBar scopeType={scopeType} scopeId={u.scope_id} onChange={(scope, id) => setU({ scope_type: scope, scope_id: id })} />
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
          <Panel title={t('What is collected where')}>
            <CoverageMap rows={coverage.rows} columns={coverage.columns} onOpen={openCell} activeModule={u.module || null} activeColumn={activeCol} />
            {coverage.columns[0]?.kind === 'os' ? (
              <p className="dep-note" style={{ marginTop: 8 }}>
                {t('With more than {max} hosts the map shows one column per operating system, from the server’s counts. Choose a system or an agent above to see single hosts.', { max: HOST_COLUMNS_MAX })}
              </p>
            ) : null}
          </Panel>
        ) : null}
        <Panel title={t('Agent module catalog')} flush>
          <QueryState
            query={catQ}
            isEmpty={(d) => asItems(d).length === 0}
            empty={<EmptyState title={t('No agent modules known yet')}>{t('The catalog is built from the module reports of enrolled agents.')}</EmptyState>}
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
        <Panel title={t('Configuration')} className="mod-detail">
          {selected ? (
            <ModuleConfigEditor
              entry={viewEntry(selected)}
              scopeNote={scopeActive ? t('Number of agents of {level} reporting each status.', { level: scopeName(scopeType, scopeId, systems, agents) }) : undefined}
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
            <p className="muted">{t('Select a module to view and edit its configuration at the chosen scope.')}</p>
          )}
        </Panel>
      </div>
    </div>
  );
}
