// Related events (snapshots taken when they were linked) and detections of an incident.

import { useRef, useState } from 'react';
import { Link } from 'react-router';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Detection, Incident, IncidentEventRow, Page } from '../../api/types';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { DataTable, type Column, type SortState } from '../../components/DataTable';
import { JsonView } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { Badge, KeyValue, Modal, Mono, Panel } from '../../components/ui';
import { useElementWidth } from '../../lib/useElementWidth';
import { formatConfidence, formatNumber, humanize } from '../../lib/format';
import { EventDrawer } from '../events/EventDrawer';
import { AgentLink } from './EntityRef';
import '../../styles/incident.css';
import { t } from '../../i18n';

/** Server page size limit (`PageParams::limit` ≤ 500). */
const MAX_ROWS = 500;

/** Both evidence tables: newest first, same page size, same (absolute) time format. */
const PAGE_SIZE = 10;
const NEWEST_FIRST: SortState = { key: 'ts', dir: 'desc' };

function countTitle(label: string, shown: number, total: number): string {
  return total > shown ? t('{label} ({shown} of {total})', { label, shown: formatNumber(shown), total: formatNumber(total) }) : `${label} (${formatNumber(total)})`;
}

/** `compact`: the table sits in a narrow column of a wide page, so the optional columns are left out. */
export function RelatedEvents({ incident, compact }: { incident: Incident; compact?: boolean }) {
  const q = useApiQuery<Page<IncidentEventRow>>(`/incidents/${incident.id}/events`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const [sel, setSel] = useState<IncidentEventRow | null>(null);
  const cols: Column<IncidentEventRow>[] = [
    {
      id: 'ts',
      header: t('Time'),
      width: 150,
      nowrap: true,
      sortValue: (l) => Date.parse(l.ts),
      cell: (l) => <Time value={l.ts} absolute />,
    },
    { id: 'sev', header: t('Sev.'), width: 80, cell: (l) => <SeverityBadge value={l.severity ?? l.data?.severity} compact /> },
    {
      id: 'host',
      header: t('Host'),
      width: 170,
      hideBelow: 'lg',
      cell: (l) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          {l.os ? <OsBadge os={l.os} /> : null}
          <span className="mono small truncate">{l.host || '—'}</span>
        </span>
      ),
    },
    { id: 'action', header: t('Action'), width: 150, hideBelow: 'md', nowrap: true, cell: (l) => <span className="mono small">{l.action ?? '—'}</span> },
    { id: 'msg', header: t('Message'), cell: (l) => <span className="truncate" title={l.message ?? undefined}>{l.message || humanize(l.category ?? '')}</span> },
  ];
  if (compact) cols.splice(cols.findIndex((c) => c.id === 'host'), 2);
  const shown = asItems(q.data).length;
  return (
    <Panel title={q.data ? countTitle(t('Related events'), shown, totalOf(q.data)) : t('Related events')} flush>
      <QueryState query={q} compact>
        {(d) => (
          <DataTable
            columns={cols}
            rows={asItems(d)}
            rowKey={(l) => l.id}
            onRowClick={setSel}
            activeKey={sel?.id}
            dense
            defaultSort={NEWEST_FIRST}
            pageSize={PAGE_SIZE}
            empty={t('No events are linked to this incident.')}
          />
        )}
      </QueryState>
      <EventDrawer open={sel !== null} onOpenChange={(o) => !o && setSel(null)} eventId={sel?.id ?? null} ts={sel?.ts} fallback={sel?.data ?? null} />
    </Panel>
  );
}

export function Detections({ incident, compact }: { incident: Incident; compact?: boolean }) {
  const q = useApiQuery<Page<Detection>>(`/incidents/${incident.id}/detections`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const [sel, setSel] = useState<Detection | null>(null);
  // detections carry no OS; it is the OS of the agent, which is the incident's when they share the agent
  const osOf = (d: Detection) => (d.agent_id && d.agent_id === incident.agent_id ? incident.os_family : null);
  const cols: Column<Detection>[] = [
    { id: 'ts', header: t('Time'), width: 150, nowrap: true, sortValue: (d) => Date.parse(d.ts), cell: (d) => <Time value={d.ts} absolute /> },
    { id: 'sev', header: t('Sev.'), width: 80, cell: (d) => <SeverityBadge value={d.severity} compact /> },
    {
      id: 'rule',
      header: t('Rule'),
      cell: (d) => (
        <div style={{ minWidth: 0 }}>
          {d.source === 'rule' ? (
            <Link to={`/rules/${encodeURIComponent(d.rule_id)}`} onClick={(e) => e.stopPropagation()} className="break">
              {d.rule_name || d.rule_id}
            </Link>
          ) : (
            <span className="break">{d.rule_name || d.rule_id}</span>
          )}
          <span className="faint small break" style={{ display: 'block' }}>{d.title}</span>
        </div>
      ),
    },
    {
      id: 'agent',
      header: t('Agent'),
      width: 150,
      hideBelow: 'lg',
      cell: (d) => (d.agent_id ? <AgentLink id={d.agent_id} name={d.agent_name} host={d.host} os={osOf(d)} kind={d.agent_kind} /> : <span className="mono small">{d.host || '—'}</span>),
    },
    { id: 'src', header: t('Source'), width: 100, hideBelow: 'xl', cell: (d) => <span className="small">{humanize(d.source)}</span> },
    { id: 'conf', header: t('Conf.'), width: 60, align: 'right', hideBelow: 'lg', nowrap: true, cell: (d) => <span className="mono small">{formatConfidence(d.confidence)}</span> },
    { id: 'ev', header: t('Events'), width: 64, align: 'right', hideBelow: 'xl', nowrap: true, cell: (d) => <span className="mono small">{d.event_ids.length}</span> },
    { id: 'sup', header: '', width: 90, nowrap: true, cell: (d) => (d.suppressed ? <Badge tone="muted">{t('suppressed')}</Badge> : null) },
  ];
  // the table's own box decides, not the viewport: in a narrow column the secondary columns go (0 = not measured, e.g. jsdom)
  const boxRef = useRef<HTMLDivElement>(null);
  const boxWidth = useElementWidth(boxRef);
  const roomy = !compact && (!boxWidth || boxWidth >= 760);
  const slim = !roomy ? cols.filter((c) => !['agent', 'src', 'conf', 'ev'].includes(c.id)) : cols;
  const shown = asItems(q.data).length;
  return (
    <Panel title={q.data ? countTitle(t('Detections'), shown, totalOf(q.data)) : t('Detections')} flush>
      <div ref={boxRef}>
      <QueryState query={q} compact>
        {(d) => <DataTable columns={slim} rows={asItems(d)} rowKey={(x) => x.id} onRowClick={setSel} dense defaultSort={NEWEST_FIRST} pageSize={PAGE_SIZE} empty={t('No detections.')} />}
      </QueryState>
      </div>
      <Modal open={sel !== null} onOpenChange={(o) => !o && setSel(null)} title={sel?.title ?? t('Detection')} wide>
        {sel ? (
          <div className="stack">
            {sel.summary ? <p style={{ margin: 0 }}>{sel.summary}</p> : null}
            <KeyValue
              cols={2}
              items={[
                [t('Rule'), <Mono>{sel.rule_id}</Mono>],
                [t('Source'), humanize(sel.source)],
                [t('Severity'), <SeverityBadge value={sel.severity} compact />],
                [t('Confidence'), formatConfidence(sel.confidence)],
                [sel.agent_kind === 'device' ? t('Device') : t('Agent'), sel.agent_id ? <AgentLink id={sel.agent_id} name={sel.agent_name} host={sel.host} os={osOf(sel)} kind={sel.agent_kind} /> : null],
                [t('System'), sel.system_name ?? null],
                [t('Detected'), <Time value={sel.ts} absolute />],
                [t('Suppressed'), sel.suppressed ? t('yes') : t('no')],
              ]}
            />
            <div className="section-title">{t('Context (matched values, counters, thresholds)')}</div>
            <JsonView value={sel.context} />
            <div className="section-title">{t('Grouping key')}</div>
            <span className="mono small break">{sel.group_key}</span>
          </div>
        ) : null}
      </Modal>
    </Panel>
  );
}
