import { useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ArrowLeft, Ban, CalendarClock, CheckCircle2, MoveRight, Pencil, Puzzle, ShieldX, Siren, Trash2, ScrollText } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type {
  Agent,
  AgentCertificate,
  AgentRuntimeConfig,
  EffectiveConfigResponse,
  ListResponse,
  MetricsResponse,
  ModuleReport,
  SoftwarePackage,
} from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BoolBadge, CapabilityBadge, HealthBadge, OftenOffBadge, OnlineBadge, OsBadge, Time } from '../../components/badges';
import { MetricChart } from '../../components/charts';
import { DataTable } from '../../components/DataTable';
import { ErrorDetail } from '../../components/ErrorDetail';
import { SystemSelect } from '../../components/filters';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { DeviceInstead } from './DeviceInstead';
import { HostActionsPanel, IsolationBanner, useHostActions } from './HostActions';
import { SystemLink } from './SystemLink';
import { useToast } from '../../components/Toasts';
import {
  Badge,
  Button,
  cx,
  ConfirmButton,
  EmptyState,
  Field,
  InlineError,
  Input,
  KeyValue,
  Modal,
  PageHeader,
  Panel,
  SearchInput,
  Select,
  Stat,
  Tabs,
  Toolbar,
} from '../../components/ui';
import { formatBytes, formatDuration, formatNumber, humanize } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { capabilityRows, type CapRow } from './capabilities';
import { OftenOffOffer, OftenOffSwitch } from './OftenOff';
import { useKnownTab } from './useKnownTab';
import { agentSentence, collectsGraph } from './collects';
import { Summary } from '../../components/Summary';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import '../../styles/agents.css';
import { t, tid, tn, tServer } from '../../i18n';
import { T } from '../../i18n/T';
import { moduleName } from '../modules/dataSources';
import { agentText } from '../modules/reasons';

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

function privilegeTone(p: string): 'good' | 'warn' | 'neutral' {
  return p === 'full' ? 'good' : p === 'partial' ? 'warn' : 'neutral';
}

function certificateOf(a: Agent): AgentCertificate | null {
  if (a.certificate) return a.certificate;
  const certs = (a.certificates ?? []).filter((c) => !c.revoked_at);
  certs.sort((x, y) => (y.not_after ?? '').localeCompare(x.not_after ?? ''));
  return certs[0] ?? a.certificates?.[0] ?? null;
}

function OverviewTab({ a, modules, healthMap, canWrite }: { canWrite: boolean; a: Agent; modules: ModuleReport[]; healthMap: Record<string, ModuleReport['health']> }) {
  const h = a.host_info ?? {};
  const hl = a.health ?? {};
  const cert = certificateOf(a);
  const configLag = (a.applied_config_version ?? 0) < (a.config_version ?? 0);
  // live figures of an offline agent are the last ones it reported
  const stale = !a.online;
  const staleHint = a.last_seen_at ? <T text="as of {time}" values={{ time: <Time value={a.last_seen_at} /> }} /> : t('as of its last report');
  // the explanation only fits when something was dropped; zero is good news
  const dropped = hl.dropped_events ?? 0;
  const droppedBase = dropped > 0 ? t('buffer limit reached') : t('none dropped');
  /** What a figure means and, for an agent that is not connected, from when it is. */
  const dated = (what: string) => (stale ? <span>{what} · {staleHint}</span> : what);
  const graph = collectsGraph(modules, healthMap, { stale: a.status === 'active' && !a.online });
  const perHour = hl.uptime_secs && hl.uptime_secs > 600 && typeof hl.sent_events === 'number' ? Math.round((hl.sent_events / hl.uptime_secs) * 3600) : null;
  const recent = modules
    .map((m) => ({ id: m.manifest?.id ?? '', name: moduleName(m.manifest?.id ?? '', m.manifest?.name), h: healthMap[m.manifest?.id ?? ''] ?? m.health }))
    .filter((x) => x.h?.last_event_at)
    .sort((x, y) => (y.h?.last_event_at ?? '').localeCompare(x.h?.last_event_at ?? ''))
    .slice(0, 6);
  return (
    <div className="dash-grid">
      <div className="grid-stats col-12">
        <Stat label={t('Uptime')} value={<span className={cx('small', stale && 'muted')}>{formatDuration(hl.uptime_secs)}</span>} hint={stale ? <span>{staleHint}</span> : undefined} />
        <Stat label={t('Buffered events')} value={formatNumber(hl.buffered_events)} hint={dated(formatBytes(hl.buffer_bytes))} tone={(hl.buffered_events ?? 0) > 10000 ? 'warn' : 'default'} />
        <Stat label={t('Sent events')} value={formatNumber(hl.sent_events)} hint={dated(t('since agent start'))} />
        <Stat label={t('Dropped events')} value={formatNumber(hl.dropped_events)} tone={dropped > 0 ? 'bad' : 'default'} hint={dated(droppedBase)} />
        <Stat label={t('Agent CPU / RSS')} value={<span className={cx('small', stale && 'muted')}>{typeof hl.cpu_pct === 'number' ? `${hl.cpu_pct.toFixed(1)}%` : '—'} · {formatBytes(hl.rss_bytes)}</span>} hint={stale ? <span>{staleHint}</span> : undefined} />
      </div>
      {hl.last_error ? (
        <div className="banner banner-error col-12" role="alert">
          <strong>{t('Last agent error:')}</strong> <span className="mono">{hl.last_error}</span>
        </div>
      ) : null}
        <Panel title={t('Host')} className="col-6 col-2xl-4">
          <KeyValue
            items={[
              [t('Hostname'), <span className="mono">{h.hostname || a.hostname}</span>],
              [t('Operating system'), <span className="row"><OsBadge os={a.os_family} /> {h.os_name || a.os_name} {h.os_version || a.os_version}</span>],
              [t('Kernel / build'), <span className="mono">{h.kernel || a.kernel}</span>],
              [t('Architecture'), <span className="mono">{h.arch || a.arch}</span>],
              [t('IP addresses'), <span className="mono small">{(h.ip_addresses ?? a.ip_addresses ?? []).join(', ')}</span>],
              [t('Machine id'), <span className="mono small">{h.machine_id ?? a.machine_id}</span>],
              [t('Virtualization'), h.virtualization],
              [t('Remote address'), <span className="mono">{a.remote_addr}</span>],
            ]}
          />
        </Panel>
        <Panel title={t('Agent')} className="col-6 col-2xl-4">
          <KeyValue
            items={[
              [t('Agent id'), <span className="mono small">{a.id}</span>],
              [t('Version'), <span className="mono">{a.agent_version}</span>],
              [t('Status'), <span className="row"><OnlineBadge online={a.online} status={a.status} /> <span className="muted small">({tid(`agentStatus.${a.status}`, a.status)})</span></span>],
              [t('Privilege level'), <Badge tone={privilegeTone(String(a.privilege_level))}>{tid(`privilege.${a.privilege_level}`, humanize(String(a.privilege_level)))}</Badge>],
              [
                t('Privilege separation'),
                <span>
                  <BoolBadge value={a.privilege_separated} yes={t('Separated (unprivileged main + privileged helper)')} no={t('Single process')} />
                </span>,
              ],
              [
                t('Configuration'),
                <span className="row">
                  <span className="mono">{t('desired v{desired} · applied v{applied}', { desired: a.config_version, applied: a.applied_config_version ?? hl.applied_config_version ?? '—' })}</span>
                  {configLag ? <Badge tone="warn">{t('pending')}</Badge> : <Badge tone="good">{t('in sync')}</Badge>}
                </span>,
              ],
              [t('Enrolled'), <Time value={a.enrolled_at} absolute />],
              [t('Last hello'), <Time value={a.last_hello_at} />],
              [t('Last seen'), <Time value={a.last_seen_at} />],
              [t('Last event'), <Time value={a.last_event_at} />],
            ]}
          />
          {canWrite && a.status !== 'revoked' ? (
            <div style={{ marginTop: 12 }}>
              <OftenOffSwitch agent={a} />
            </div>
          ) : null}
        </Panel>
      <Panel title={t('Certificate')} className="col-12 col-2xl-4">
        {cert ? (
          <KeyValue
            cols={2}
            items={[
              [t('Serial'), <span className="mono small">{cert.serial}</span>],
              [t('SHA-256 fingerprint'), <span className="mono small break">{cert.fingerprint}</span>],
              [t('Valid from'), <Time value={cert.not_before} absolute />],
              [t('Valid until'), <span className="row"><Time value={cert.not_after} absolute />{Date.parse(cert.not_after) < Date.now() ? <Badge tone="bad">{t('expired')}</Badge> : null}</span>],
              [t('Issued'), <Time value={cert.issued_at} />],
              [t('Revoked'), cert.revoked_at ? <span><Time value={cert.revoked_at} absolute /> {cert.revoke_reason ? `· ${tServer(cert.revoke_reason)}` : ''}</span> : t('No')],
            ]}
          />
        ) : (
          <p className="muted">{t('The server did not report certificate information for this agent.')}</p>
        )}
        {(a.certificates?.length ?? 0) > 1 ? (
          <div style={{ marginTop: 12 }}>
            <div className="section-title">{t('Certificate history')}</div>
            <DataTable<AgentCertificate>
              dense
              rows={a.certificates ?? []}
              rowKey={(c) => c.serial}
              columns={[
                { id: 'serial', header: t('Serial'), cell: (c) => <span className="mono small">{c.serial}</span> },
                { id: 'nb', header: t('Not before'), cell: (c) => <Time value={c.not_before} absolute /> },
                { id: 'na', header: t('Not after'), cell: (c) => <Time value={c.not_after} absolute /> },
                { id: 'rev', header: t('Revoked'), cell: (c) => (c.revoked_at ? <Time value={c.revoked_at} /> : <span className="muted">—</span>) },
              ]}
            />
          </div>
        ) : null}
      </Panel>
        <Panel title={t('What this agent collects')} className="col-12 col-2xl-8">
          {graph.nodes.length === 0 ? (
            <p className="muted">{t('The agent has not reported any module that produces events yet.')}</p>
          ) : (
            <>
              {a.status === 'active' && !a.online ? (
                <p className="small muted" role="status" style={{ marginTop: 0 }}>
                  {a.last_seen_at ? (
                    <T text="This agent is not reporting (last seen {time}): this is what it was collecting when it last reported." values={{ time: <Time value={a.last_seen_at} /> }} />
                  ) : (
                    t('This agent is not reporting: this is what it was collecting when it last reported.')
                  )}
                </p>
              ) : null}
              <FlowDiagram className="collects-flow" label={t('Modules of this agent and the kinds of events they produce')} layout="columns" columns={[t('Module'), t('Produces')]} nodes={graph.nodes} edges={graph.edges} maxHeight="none" />
              {graph.skipped + graph.more > 0 ? (
                <p className="small muted" style={{ marginBottom: 0 }}>
                  {[
                    graph.more > 0 ? tn(graph.more, '{n} more module is not drawn.', '{n} more modules are not drawn.') : '',
                    graph.skipped > 0 ? tn(graph.skipped, '{n} module produces no events of its own (health and housekeeping).', '{n} modules produce no events of their own (health and housekeeping).') : '',
                    t('All of them are on the Modules tab.'),
                  ].filter(Boolean).join(' ')}
                </p>
              ) : null}
            </>
          )}
        </Panel>
      <Panel title={t('Recent activity')} className="col-12 col-2xl-4">
        <KeyValue
          items={[
            [t('Last event'), <Time value={a.last_event_at} key="le" />],
            [t('Last seen'), <Time value={a.last_seen_at} key="ls" />],
            [t('Events per hour'), perHour === null ? null : <span className="mono" key="ph">{stale ? t('about {perHour} (before it went silent)', { perHour: formatNumber(perHour) }) : t('about {perHour}', { perHour: formatNumber(perHour) })}</span>],
          ]}
        />
        {recent.length ? (
          <div style={{ marginTop: 10 }}>
            <div className="section-title">{t('Latest event per module')}</div>
            <ul className="stack-sm" style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {recent.map((r) => (
                <li key={r.id} className="row-between small">
                  <span>{r.name}</span>
                  <Time value={r.h?.last_event_at} />
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </Panel>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Capabilities & modules
// ---------------------------------------------------------------------------

function CapabilitiesTab({ modules }: { modules: ModuleReport[] }) {
  const [filter, setFilter] = useState('');
  if (modules.length === 0) return <EmptyState title={t('No module reports')}>{t('The agent has not sent a Hello with module manifests yet.')}</EmptyState>;
  const rows: CapRow[] = capabilityRows(modules);
  const counts = rows.reduce<Record<string, number>>((acc, r) => ((acc[r.status] = (acc[r.status] ?? 0) + 1), acc), {});
  const shown = filter ? rows.filter((r) => r.status === filter) : rows;
  const problems = (counts.limited ?? 0) + (counts.unavailable ?? 0);
  return (
    <div className="stack">
      <p className="muted small" style={{ margin: 0 }}>
        {t("Capabilities exactly as reported by the agent's modules on this host. Nothing is reported as supported unless it works here.")}
      </p>
      <p className="cap-problems" style={{ margin: 0 }}>
        {problems > 0 ? t('{problems} of {total} capabilities are limited or unavailable on this host; they are listed first.', { problems, total: rows.length }) : t('Everything this host reports works as expected.')}
      </p>
      <div className="chip-list" role="group" aria-label={t('Filter by status')}>
        <button type="button" className="chip" aria-pressed={filter === ''} onClick={() => setFilter('')}>
          <T text="All {count}" values={{ count: <span className="mono">{rows.length}</span> }} />
        </button>
        {(['supported', 'limited', 'unavailable', 'not_implemented'] as const).map((s) => (
          <button key={s} type="button" className="chip" aria-pressed={filter === s} onClick={() => setFilter(filter === s ? '' : s)}>
            <CapabilityBadge status={s} /> <span className="mono">{counts[s] ?? 0}</span>
          </button>
        ))}
      </div>
      <Panel flush>
        <div className="cap-matrix">
          <DataTable<CapRow>
            rows={shown}
            rowKey={(r) => r.key}
            pageSize={50}
            empty={t('No capability with this status.')}
            columns={[
              { id: 'module', header: t('Module'), width: 170, sortValue: (r) => r.module, cell: (r) => <span className="mono small cap-id" title={r.module}>{r.module}</span> },
              { id: 'id', header: t('Capability'), width: 240, sortValue: (r) => r.id, cell: (r) => <span className="mono cap-id" title={r.id}>{r.id}</span> },
              { id: 'status', header: t('Status'), sortValue: (r) => r.status, cell: (r) => <CapabilityBadge status={r.status} /> },
              { id: 'mech', header: t('Mechanism'), hideBelow: 'xl', cell: (r) => (r.mechanism ? <span className="mono">{r.mechanism}</span> : <span className="muted">—</span>) },
              { id: 'priv', header: t('Needs privilege'), hideBelow: 'lg', cell: (r) => (r.requires_privilege ? <Badge tone="warn">{t('requires privilege')}</Badge> : <span className="muted">{t('no')}</span>) },
              {
                id: 'detail',
                header: t('Detail'),
                cell: (r) =>
                  r.detail ? (
                    <div className="module-detail-cell">
                      <ErrorDetail raw={r.detail} say={agentText} tone={r.status === 'supported' ? 'muted' : 'warn'} compact />
                    </div>
                  ) : (
                    <span className="muted">—</span>
                  ),
              },
            ]}
          />
        </div>
      </Panel>
    </div>
  );
}

/** A module whose capabilities are all "not implemented" (or that says so) has nothing to turn on yet. */
export function isNotImplemented(m: ModuleReport, health: ModuleReport['health'] | undefined): boolean {
  const caps = m.capabilities ?? [];
  if (caps.length > 0 && caps.every((c) => c.status === 'not_implemented')) return true;
  return /not implemented/i.test(health?.detail ?? '') && caps.every((c) => c.status !== 'supported' && c.status !== 'limited');
}

/** Plain-language state of a module: why it is off or degraded, and where to change it. */
function ModuleDetail({ m, health, agentId }: { m: ModuleReport; health: ModuleReport['health'] | undefined; agentId: string }) {
  const id = m.manifest?.id ?? '';
  const detail = health?.detail ?? '';
  if (isNotImplemented(m, health)) {
    return (
      <div className="module-detail-cell">
        <span className="small muted">{t('Not implemented yet')}</span>
      </div>
    );
  }
  const off = !m.enabled || health?.state === 'disabled';
  if (off) {
    return (
      <div className="module-detail-cell">
        {/disabled by configuration/i.test(detail) || !detail ? (
          <span className="small muted">{t('Turned off in the module configuration')}</span>
        ) : (
          <ErrorDetail raw={detail} say={agentText} tone="muted" compact />
        )}
        {id ? (
          <Link className="small" to={`/modules?module=${encodeURIComponent(id)}&scope_type=agent&scope_id=${encodeURIComponent(agentId)}`}>
            {t('Configure')}
          </Link>
        ) : null}
      </div>
    );
  }
  if (!detail) return <span className="muted">—</span>;
  if (health?.state === 'degraded' || health?.state === 'failed' || health?.state === 'unavailable') {
    return (
      <div className="module-detail-cell">
        <ErrorDetail raw={detail} say={agentText} tone={health.state === 'failed' ? 'bad' : 'warn'} compact />
      </div>
    );
  }
  return <span className="small" style={{ whiteSpace: 'normal' }}>{agentText(detail)}</span>;
}

function ModulesTab({ modules, healthMap, agentId }: { modules: ModuleReport[]; healthMap: Record<string, ModuleReport['health']>; agentId: string }) {
  if (modules.length === 0) return <EmptyState title={t('No module reports')}>{t('The agent has not sent a Hello with module manifests yet.')}</EmptyState>;
  return (
    <Panel flush>
      <DataTable<ModuleReport>
        rows={modules}
        rowKey={(m) => m.manifest?.id ?? m.manifest?.name ?? 'unknown'}
        defaultSort={{ key: 'id', dir: 'asc' }}
        columns={[
          {
            id: 'id',
            header: t('Module'),
            sortValue: (m) => m.manifest?.id,
            cell: (m) => (
              <div style={{ minWidth: 0 }}>
                <div title={tServer(m.manifest?.description ?? '') || undefined}>{moduleName(m.manifest?.id ?? '', m.manifest?.name)}</div>
                <span className="mono faint small truncate">{m.manifest?.id} · v{m.manifest?.version}</span>
              </div>
            ),
          },
          { id: 'enabled', header: t('Enabled'), sortValue: (m) => (m.enabled ? 1 : 0), cell: (m) => <BoolBadge value={m.enabled} yes={t('Enabled')} no={t('Disabled')} /> },
          {
            id: 'health',
            header: t('Health'),
            sortValue: (m) => (healthMap[m.manifest?.id ?? ''] ?? m.health)?.state,
            cell: (m) => {
              const h = healthMap[m.manifest?.id ?? ''] ?? m.health;
              return <HealthBadge state={h?.state} detail={h?.detail} />;
            },
          },
          {
            id: 'detail',
            header: t('Detail'),
            cell: (m) => <ModuleDetail m={m} health={healthMap[m.manifest?.id ?? ''] ?? m.health} agentId={agentId} />,
          },
          { id: 'emitted', header: t('Emitted'), align: 'right', cell: (m) => <span className="mono">{formatNumber((healthMap[m.manifest?.id ?? ''] ?? m.health)?.events_emitted)}</span> },
          { id: 'dropped', header: t('Dropped'), align: 'right', hideBelow: 'xl', cell: (m) => <span className="mono">{formatNumber((healthMap[m.manifest?.id ?? ''] ?? m.health)?.events_dropped)}</span> },
          { id: 'errors', header: t('Errors'), align: 'right', hideBelow: 'lg', cell: (m) => <span className="mono">{formatNumber((healthMap[m.manifest?.id ?? ''] ?? m.health)?.errors)}</span> },
          { id: 'restarts', header: t('Restarts'), align: 'right', hideBelow: 'xl', cell: (m) => <span className="mono">{formatNumber((healthMap[m.manifest?.id ?? ''] ?? m.health)?.restarts)}</span> },
          { id: 'last', header: t('Last event'), hideBelow: 'xl', cell: (m) => <Time value={(healthMap[m.manifest?.id ?? ''] ?? m.health)?.last_event_at} /> },
        ]}
      />
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

const METRIC_GROUPS: { title: string; names: string[]; unit: string }[] = [
  { title: t('CPU & memory utilisation (%)'), names: ['cpu.usage_pct', 'mem.used_pct'], unit: '%' },
  { title: t('Disk utilisation (%)'), names: ['disk.used_pct'], unit: '%' },
  { title: t('Network throughput (bytes/s)'), names: ['net.rx_bytes_per_sec', 'net.tx_bytes_per_sec'], unit: 'bytes' },
];

const METRIC_BUCKET: Record<string, number> = { '1h': 60, '6h': 300, '24h': 900, '7d': 3600 };

function MetricGroup({ agentId, range, group }: { agentId: string; range: string; group: (typeof METRIC_GROUPS)[number] }) {
  const q = useApiQuery<MetricsResponse>(`/agents/${agentId}/metrics`, { names: group.names.join(','), range, bucket: METRIC_BUCKET[range] ?? 60 }, { refetchInterval: 60_000 });
  return (
    <Panel title={group.title}>
      <QueryState query={q}>{(d) => <MetricChart series={d.series ?? []} unit={group.unit} label={group.title} />}</QueryState>
    </Panel>
  );
}

function MetricsTab({ agentId }: { agentId: string }) {
  const [range, setRange] = useState('1h');
  return (
    <div className="stack">
      <Toolbar>
        <Select
          aria-label={t('Metrics time range')}
          value={range}
          onChange={(e) => setRange(e.target.value)}
          options={[
            { value: '1h', label: t('Last hour') },
            { value: '6h', label: t('Last 6 hours') },
            { value: '24h', label: t('Last 24 hours') },
            { value: '7d', label: t('Last 7 days') },
          ]}
        />
      </Toolbar>
      <div className="grid-2">
        {METRIC_GROUPS.map((g) => (
          <MetricGroup key={g.title} agentId={agentId} range={range} group={g} />
        ))}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Configuration & software
// ---------------------------------------------------------------------------

function ConfigTab({ agentId }: { agentId: string }) {
  const q = useApiQuery<EffectiveConfigResponse>(`/agents/${agentId}/config`);
  return (
    <QueryState query={q}>
      {(d) => {
        const { source_scope, config, ...rest } = d;
        const cfg = (config ?? rest) as Partial<AgentRuntimeConfig>;
        const modules = Object.entries(cfg.modules ?? {});
        return (
          <div className="stack">
            <div className="row-between">
              <p className="muted small" style={{ margin: 0 }}>
                <T text="What this agent actually uses: the server combines the settings for all agents, its system and this agent (version {version})." values={{ version: <span className="mono">{cfg.version ?? '—'}</span> }} />
              </p>
              <span className="row">
                <Link className="btn" to={`/modules?scope_type=agent&scope_id=${agentId}`}>
                  <Puzzle size={14} aria-hidden />
                  <span>{t('Customise modules for this agent')}</span>
                </Link>
                <Link className="btn" to={`/modules?tab=policy&scope_type=agent&scope_id=${agentId}`}>
                  <span>{t('Privacy & agent policy')}</span>
                </Link>
              </span>
            </div>
            <div className="grid-2">
              <Panel title={t('Runtime')}>
                <KeyValue
                  items={[
                    [t('Heartbeat interval'), cfg.heartbeat_interval_secs !== undefined ? `${cfg.heartbeat_interval_secs} s` : null],
                    [t('Batch max events'), formatNumber(cfg.batch_max_events)],
                    [t('Batch max delay'), cfg.batch_max_delay_ms !== undefined ? `${cfg.batch_max_delay_ms} ms` : null],
                    [t('Buffer limit'), cfg.buffer_max_mb !== undefined ? `${cfg.buffer_max_mb} MiB` : null],
                    [t('Collect command lines'), <BoolBadge value={cfg.privacy?.collect_cmdline} />],
                    [t('Collect user names'), <BoolBadge value={cfg.privacy?.collect_usernames} />],
                    [t('Collect raw records'), <BoolBadge value={cfg.privacy?.collect_raw} />],
                    [t('Max field length'), formatNumber(cfg.privacy?.max_field_len)],
                    [t('Redaction patterns'), <span className="mono small">{cfg.privacy?.redact_patterns?.length ?? 0}</span>],
                  ]}
                />
              </Panel>
              <Panel title={t('Modules')} flush>
                <DataTable<[string, { enabled: boolean; settings: Record<string, unknown> }]>
                  dense
                  rows={modules}
                  rowKey={([id]) => id}
                  empty={t('No module settings: built-in defaults are in use.')}
                  columns={[
                    { id: 'id', header: t('Module'), cell: ([id]) => <span className="mono">{id}</span> },
                    { id: 'en', header: t('Enabled'), cell: ([, m]) => <BoolBadge value={m.enabled} /> },
                    {
                      id: 'src',
                      header: t('Source scope'),
                      cell: ([id]) => {
                        const s = source_scope?.[id];
                        return s ? <Badge tone={s === 'agent' ? 'accent' : s === 'system' ? 'info' : 'neutral'}>{tid(`scope.${s}`, s)}</Badge> : <span className="muted">{t('default')}</span>;
                      },
                    },
                  ]}
                />
              </Panel>
            </div>
            <Panel title={t('Raw effective configuration')}>
              <JsonView value={cfg} />
            </Panel>
          </div>
        );
      }}
    </QueryState>
  );
}

function SoftwareTab({ agentId }: { agentId: string }) {
  const [q, setQ] = useState('');
  const sw = useApiQuery<ListResponse<SoftwarePackage>>(`/agents/${agentId}/software`, { q, limit: 500 });
  return (
    <div>
      <Toolbar>
        <SearchInput value={q} onChange={setQ} placeholder={t('Search packages…')} />
      </Toolbar>
      <Panel flush>
        <QueryState query={sw}>
          {(d) => (
            <DataTable<SoftwarePackage>
              rows={asItems(d)}
              rowKey={(p) => `${p.name}|${p.version}|${p.source}|${p.arch}`}
              defaultSort={{ key: 'name', dir: 'asc' }}
              empty={t('No software inventory reported (requires an inventory-capable module).')}
              columns={[
                { id: 'name', header: t('Package'), sortValue: (p) => p.name.toLowerCase(), cell: (p) => <span className="mono">{p.name}</span> },
                { id: 'ver', header: t('Version'), cell: (p) => <span className="mono">{p.version}</span> },
                { id: 'vendor', header: t('Vendor'), hideBelow: 'md', sortValue: (p) => p.vendor, cell: (p) => p.vendor || <span className="muted">—</span> },
                { id: 'src', header: t('Source'), sortValue: (p) => p.source, cell: (p) => <Badge>{p.source || '—'}</Badge> },
                { id: 'arch', header: t('Arch'), hideBelow: 'sm', cell: (p) => <span className="mono small">{p.arch || '—'}</span> },
                { id: 'first', header: t('First seen'), hideBelow: 'md', sortValue: (p) => p.first_seen, cell: (p) => <Time value={p.first_seen} /> },
                { id: 'last', header: t('Last seen'), sortValue: (p) => p.last_seen, cell: (p) => <Time value={p.last_seen} /> },
              ]}
            />
          )}
        </QueryState>
      </Panel>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

function AgentActions({ a }: { a: Agent }) {
  const toast = useToast();
  const navigate = useNavigate();
  const [renameOpen, setRenameOpen] = useState(false);
  const [moveOpen, setMoveOpen] = useState(false);
  const [name, setName] = useState(a.name);
  const [systemId, setSystemId] = useState(a.system_id);
  const inv = ['/agents', '/systems', '/dashboard'];

  const action = useApiMutation((verb: 'disable' | 'enable' | 'revoke') => api.post(`/agents/${a.id}/${verb}`), {
    invalidate: inv,
    onSuccess: (_r, verb) => toast.success(verb === 'revoke' ? t('Agent revoked') : verb === 'disable' ? t('Agent disabled') : t('Agent enabled')),
    onError: (e) => toast.error(t('Action failed'), errorMessage(e)),
  });
  const patch = useApiMutation((body: { name?: string; system_id?: string }) => api.patch<Agent>(`/agents/${a.id}`, body), {
    invalidate: inv,
    onSuccess: () => {
      toast.success(t('Agent updated'));
      setRenameOpen(false);
      setMoveOpen(false);
    },
  });
  const del = useApiMutation(() => api.del(`/agents/${a.id}`), {
    invalidate: inv,
    onSuccess: () => {
      toast.success(t('Agent record deleted'));
      navigate('/agents');
    },
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });

  const revoked = a.status === 'revoked';
  const buttons: ReactNode[] = [];
  if (!revoked) {
    buttons.push(
      <Button key="rename" icon={<Pencil size={14} />} onClick={() => { setName(a.name); patch.reset(); setRenameOpen(true); }}>
        {t('Rename')}
      </Button>,
      <Button key="move" icon={<MoveRight size={14} />} onClick={() => { setSystemId(a.system_id); patch.reset(); setMoveOpen(true); }}>
        {t('Move')}
      </Button>,
    );
    buttons.push(
      a.status === 'disabled' ? (
        <Button key="enable" icon={<CheckCircle2 size={14} />} loading={action.isPending && action.variables === 'enable'} onClick={() => action.mutate('enable')}>
          {t('Enable')}
        </Button>
      ) : (
        <ConfirmButton
          key="disable"
          icon={<Ban size={14} />}
          title={t('Disable agent?')}
          message={t('The agent is blocked from connecting until it is enabled again. Its identity remains valid.')}
          confirmLabel={t('Disable')}
          confirmVariant="primary"
          onConfirm={() => action.mutateAsync('disable')}
        >
          {t('Disable')}
        </ConfirmButton>
      ),
      <ConfirmButton
        key="revoke"
        variant="danger"
        icon={<ShieldX size={14} />}
        title={t('Revoke agent identity permanently?')}
        message={t('All certificates of this agent are revoked. The agent can never connect again with this identity; re-enrollment creates a new agent. This cannot be undone.')}
        confirmLabel={t('Revoke permanently')}
        onConfirm={() => action.mutateAsync('revoke')}
      >
        {t('Revoke')}
      </ConfirmButton>,
    );
  } else {
    buttons.push(
      <ConfirmButton
        key="delete"
        variant="danger"
        icon={<Trash2 size={14} />}
        title={t('Delete agent record?')}
        message={t('The revoked agent record is removed from the server. Stored events remain subject to retention.')}
        confirmLabel={t('Delete')}
        onConfirm={() => del.mutateAsync()}
      >
        {t('Delete record')}
      </ConfirmButton>,
    );
  }

  return (
    <>
      {buttons}
      <Modal
        open={renameOpen}
        onOpenChange={setRenameOpen}
        title={t('Rename agent')}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRenameOpen(false)}>{t('Cancel')}</Button>
            <Button variant="primary" loading={patch.isPending} disabled={!name.trim() || name === a.name} onClick={() => patch.mutate({ name: name.trim() })}>
              {t('Save')}
            </Button>
          </>
        }
      >
        <div className="form-stack">
          <Field label={t('Display name')} htmlFor="agent-name">
            <Input id="agent-name" value={name} onChange={(e) => setName(e.target.value)} autoFocus />
          </Field>
          {patch.error ? <InlineError error={patch.error} /> : null}
        </div>
      </Modal>
      <Modal
        open={moveOpen}
        onOpenChange={setMoveOpen}
        title={t('Move agent to another system')}
        description={t("The agent's effective configuration is recomputed from the new system's module settings.")}
        footer={
          <>
            <Button variant="ghost" onClick={() => setMoveOpen(false)}>{t('Cancel')}</Button>
            <Button variant="primary" loading={patch.isPending} disabled={!systemId || systemId === a.system_id} onClick={() => patch.mutate({ system_id: systemId })}>
              {t('Move')}
            </Button>
          </>
        }
      >
        <div className="form-stack">
          <Field label={t('Target system')} htmlFor="agent-move">
            <SystemSelect id="agent-move" value={systemId} onChange={setSystemId} required />
          </Field>
          {patch.error ? <InlineError error={patch.error} /> : null}
        </div>
      </Modal>
    </>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

function HostActions({ a }: { a: Agent }) {
  const q = useHostActions(a);
  return (
    <>
      <IsolationBanner agent={a} q={q} />
      <HostActionsPanel agent={a} q={q} />
    </>
  );
}

export default function AgentDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const [f, setF] = useUrlState({ tab: 'overview' });
  const tab = useKnownTab(f.tab, ['overview', 'capabilities', 'modules', 'metrics', 'config', 'software'], (v) => setF({ tab: v }));
  const q = useApiQuery<Agent>(`/agents/${id}`, undefined, { placeholderData: undefined, refetchInterval: 30_000 });

  if (q.error?.status === 404) return <DeviceInstead id={id} agent={q} />;
  return (
    <QueryState query={q} skeletonRows={10}>
      {(a) => {
        const modules = a.modules ?? [];
        const healthMap = (a.health?.modules ?? {}) as Record<string, ModuleReport['health']>;
        return (
          <div className="stack agent-page">
            <Link to="/agents" className="back-link">
              <ArrowLeft size={14} aria-hidden />{' '}{t('Agents')}
            </Link>
            <PageHeader
              icon={<OsBadge os={a.os_family} />}
              title={a.name || a.hostname}
              subtitle={
                <span className="row">
                  <OnlineBadge online={a.online} status={a.status} />
                  {a.often_off ? <OftenOffBadge /> : null}
                  <span className="mono">{a.hostname}</span>
                  <span>·</span>
                  <span>{[a.os_name, a.os_version].filter(Boolean).join(' ')}</span>
                  <span>·</span>
                  <SystemLink id={a.system_id} name={a.system_name} />
                  <span>·</span>
                  <span>
                    <T text="last seen {time}" values={{ time: <Time value={a.last_seen_at} /> }} />
                  </span>
                </span>
              }
              actions={
                <>
                  <PageGuideTrigger id="page-agent" />
                  <Link className="btn" to={`/logs?agent=${encodeURIComponent(a.id)}`}>
                    <ScrollText size={14} aria-hidden />
                    <span>{t('Events from this host')}</span>
                  </Link>
                  <Link className="btn" to={`/incidents?agent=${encodeURIComponent(a.id)}`}>
                    <Siren size={14} aria-hidden />
                    <span>{t('Incidents')}</span>
                  </Link>
                  {can('rules:write') && can('integrations:read') ? (
                    <Link className="btn" to={`/notifications?tab=maintenance&plan=agent:${a.id}`}>
                      <CalendarClock size={14} aria-hidden />
                      <span>{t('Plan maintenance')}</span>
                    </Link>
                  ) : null}
                  {can('agents:write') ? <AgentActions a={a} /> : null}
                </>
              }
            />
            {(() => {
              const sm = agentSentence(a, modules, healthMap);
              return <Summary tone={sm.tone}>{sm.text}</Summary>;
            })()}
            {can('agents:write') ? <OftenOffOffer agent={a} /> : null}
            {a.status === 'revoked' ? (
              <div className="banner banner-error">{t("This agent's identity has been revoked. It can no longer connect.")}</div>
            ) : a.status === 'disabled' ? (
              <div className="banner banner-warn">{t('This agent is administratively disabled and blocked from connecting.')}</div>
            ) : null}
            <HostActions a={a} />
            <PageGuide id="page-agent" title={t('How to read an agent page')}>
              <p>
                {t('An agent is the service on one computer. This page says whether it is connected, what it collects (its modules) and what it has sent lately. If something is off, open the Modules tab: each module says why, and links to where it is changed.')}
              </p>
              <FlowDiagram
                label={t('Where to look')}
                layout="pipeline"
                nodes={[
                  { id: 'conn', label: t('Connected?'), sublabel: t('status, last seen') },
                  { id: 'mods', label: t('Collecting?'), sublabel: t('modules and their state') },
                  { id: 'ev', label: t('Sending?'), sublabel: t('events per hour, dropped'), to: `/logs?agent=${encodeURIComponent(a.id)}` },
                ]}
              />
            </PageGuide>
            <Tabs
              value={tab}
              onValueChange={(v) => setF({ tab: v })}
              tabs={[
                { value: 'overview', label: t('Overview'), content: <OverviewTab a={a} modules={modules} healthMap={healthMap} canWrite={can('agents:write')} /> },
                { value: 'capabilities', label: t('Capabilities'), content: <CapabilitiesTab modules={modules} /> },
                { value: 'modules', label: t('Modules ({count})', { count: modules.length }), content: <ModulesTab modules={modules} healthMap={healthMap} agentId={a.id} /> },
                { value: 'metrics', label: t('Metrics'), content: <MetricsTab agentId={a.id} /> },
                { value: 'config', label: t('Configuration'), content: <ConfigTab agentId={a.id} /> },
                { value: 'software', label: t('Software'), content: <SoftwareTab agentId={a.id} /> },
              ]}
            />
          </div>
        );
      }}
    </QueryState>
  );
}
