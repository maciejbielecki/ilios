// Related events (snapshots taken when they were linked) and detections of an incident.

import { useState } from 'react';
import { Link } from 'react-router';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Detection, Incident, IncidentEventRow, Page } from '../../api/types';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { AgentRef } from '../../components/refs';
import { Badge, KeyValue, Modal, Mono, Panel } from '../../components/ui';
import { formatConfidence, formatDateTime, formatNumber, humanize, isoString } from '../../lib/format';
import { EventDrawer } from '../events/EventDrawer';

/** Server page size limit (`PageParams::limit` ≤ 500). */
const MAX_ROWS = 500;

function countTitle(label: string, shown: number, total: number): string {
  return total > shown ? `${label} (${formatNumber(shown)} of ${formatNumber(total)})` : `${label} (${formatNumber(total)})`;
}

export function RelatedEvents({ incident }: { incident: Incident }) {
  const q = useApiQuery<Page<IncidentEventRow>>(`/incidents/${incident.id}/events`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const [sel, setSel] = useState<IncidentEventRow | null>(null);
  const cols: Column<IncidentEventRow>[] = [
    {
      id: 'ts',
      header: 'Time',
      width: 158,
      cell: (l) => (
        <time className="mono nowrap small" title={isoString(l.ts)}>
          {formatDateTime(l.ts)}
        </time>
      ),
    },
    { id: 'sev', header: 'Sev.', width: 80, cell: (l) => <SeverityBadge value={l.severity ?? l.data?.severity} compact /> },
    {
      id: 'host',
      header: 'Host',
      width: 170,
      hideBelow: 'sm',
      cell: (l) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          {l.os ? <OsBadge os={l.os} /> : null}
          <span className="mono small truncate">{l.host || '—'}</span>
        </span>
      ),
    },
    { id: 'action', header: 'Action', width: 150, cell: (l) => <span className="mono small">{l.action ?? '—'}</span> },
    { id: 'msg', header: 'Message', cell: (l) => <span className="truncate" title={l.message ?? undefined}>{l.message || humanize(l.category ?? '')}</span> },
  ];
  const shown = asItems(q.data).length;
  return (
    <Panel title={q.data ? countTitle('Related events', shown, totalOf(q.data)) : 'Related events'} flush>
      <QueryState query={q} compact>
        {(d) => (
          <DataTable
            columns={cols}
            rows={asItems(d)}
            rowKey={(l) => l.id}
            onRowClick={setSel}
            activeKey={sel?.id}
            dense
            maxHeight="50vh"
            empty="No events are linked to this incident."
          />
        )}
      </QueryState>
      <EventDrawer open={sel !== null} onOpenChange={(o) => !o && setSel(null)} eventId={sel?.id ?? null} ts={sel?.ts} fallback={sel?.data ?? null} />
    </Panel>
  );
}

export function Detections({ incident }: { incident: Incident }) {
  const q = useApiQuery<Page<Detection>>(`/incidents/${incident.id}/detections`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const [sel, setSel] = useState<Detection | null>(null);
  // detections carry no OS; it is the OS of the agent, which is the incident's when they share the agent
  const osOf = (d: Detection) => (d.agent_id && d.agent_id === incident.agent_id ? incident.os_family : null);
  const cols: Column<Detection>[] = [
    { id: 'ts', header: 'When', width: 90, cell: (d) => <Time value={d.ts} /> },
    { id: 'sev', header: 'Sev.', width: 80, cell: (d) => <SeverityBadge value={d.severity} compact /> },
    {
      id: 'rule',
      header: 'Rule',
      cell: (d) => (
        <div style={{ minWidth: 0 }}>
          {d.source === 'rule' ? (
            <Link to={`/rules/${encodeURIComponent(d.rule_id)}`} onClick={(e) => e.stopPropagation()} className="truncate">
              {d.rule_name || d.rule_id}
            </Link>
          ) : (
            <span className="truncate">{d.rule_name || d.rule_id}</span>
          )}
          <span className="faint small truncate">{d.title}</span>
        </div>
      ),
    },
    {
      id: 'agent',
      header: 'Agent',
      width: 150,
      hideBelow: 'md',
      cell: (d) => (d.agent_id ? <AgentRef id={d.agent_id} name={d.agent_name ?? d.host} os={osOf(d)} /> : <span className="mono small">{d.host || '—'}</span>),
    },
    { id: 'src', header: 'Source', width: 100, hideBelow: 'md', cell: (d) => <span className="small">{humanize(d.source)}</span> },
    { id: 'conf', header: 'Conf.', width: 60, align: 'right', hideBelow: 'sm', cell: (d) => <span className="mono small">{formatConfidence(d.confidence)}</span> },
    { id: 'ev', header: 'Events', width: 64, align: 'right', hideBelow: 'sm', cell: (d) => <span className="mono small">{d.event_ids.length}</span> },
    { id: 'sup', header: '', width: 90, cell: (d) => (d.suppressed ? <Badge tone="muted">suppressed</Badge> : null) },
  ];
  const shown = asItems(q.data).length;
  return (
    <Panel title={q.data ? countTitle('Detections', shown, totalOf(q.data)) : 'Detections'} flush>
      <QueryState query={q} compact>
        {(d) => <DataTable columns={cols} rows={asItems(d)} rowKey={(x) => x.id} onRowClick={setSel} dense maxHeight="40vh" empty="No detections." />}
      </QueryState>
      <Modal open={sel !== null} onOpenChange={(o) => !o && setSel(null)} title={sel?.title ?? 'Detection'} wide>
        {sel ? (
          <div className="stack">
            {sel.summary ? <p style={{ margin: 0 }}>{sel.summary}</p> : null}
            <KeyValue
              cols={2}
              items={[
                ['Rule', <Mono>{sel.rule_id}</Mono>],
                ['Source', humanize(sel.source)],
                ['Severity', <SeverityBadge value={sel.severity} compact />],
                ['Confidence', formatConfidence(sel.confidence)],
                ['Agent', sel.agent_id ? <AgentRef id={sel.agent_id} name={sel.agent_name ?? sel.host} os={osOf(sel)} /> : null],
                ['System', sel.system_name ?? null],
                ['Detected', <Time value={sel.ts} absolute />],
                ['Suppressed', sel.suppressed ? 'yes' : 'no'],
              ]}
            />
            <div className="section-title">Context (matched values, counters, thresholds)</div>
            <JsonView value={sel.context} />
            <div className="section-title">Grouping key</div>
            <span className="mono small break">{sel.group_key}</span>
          </div>
        ) : null}
      </Modal>
    </Panel>
  );
}
