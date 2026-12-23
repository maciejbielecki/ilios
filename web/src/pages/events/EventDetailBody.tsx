// The event detail for the docked pane: the sentence and the few facts that matter first, then (for a process)
// where it came from and what it started, then the detections and incidents it belongs to, and only then
// the full field list and the raw JSON behind disclosures. Below the docking width the stage 1 drawer
// (EventDrawer) is used unchanged.

import { useMemo, type ReactNode } from 'react';
import { FilePlus2 } from 'lucide-react';
import { Link, useLocation, useNavigate } from 'react-router';
import { useApiQuery } from '../../api/hooks';
import { sourcePath } from '../../api/intake';
import { useAuth } from '../../auth/AuthContext';
import type { Detection, EventRow, IliosEvent } from '../../api/types';
import { OsBadge, SeverityBadge, Time } from '../../components/badges';
import { CodeBlock, JsonView } from '../../components/JsonView';
import { ErrorPanel } from '../../components/QueryState';
import { TreeDiagram } from '../../components/TreeDiagram';
import { Badge, Button, Disclosure, KeyValue, Mono, Skeleton } from '../../components/ui';
import { humanize } from '../../lib/format';
import { StopProcessButton } from '../agents/HostActionDialogs';
import { CommandBlock, EventDetails, unwrap, type EventResponse } from './EventDrawer';
import { fullEvent } from './eventFields';
import { actionLabel, eventText, keyFacts } from './eventReadable';
import { incidentsOf } from './eventRelated';
import { ancestryOf, ancestryTreeNodes, buildProcessGraph, findProcNode } from './processTree';
import { t, tn } from '../../i18n';

export function eventHref(search: string, pathname: string, id: string): string {
  const sp = new URLSearchParams(search);
  sp.set('event', id);
  return `${pathname}?${sp.toString()}`;
}

export function EventDetailBody({
  eventId,
  ts,
  row,
  rows,
  detections,
  detectionsNote,
}: {
  eventId: string;
  ts?: string | null;
  row: EventRow | null;
  /** The loaded rows (for the process ancestry). */
  rows: readonly EventRow[];
  /** Detections of the period, by event id; undefined when they could not be loaded. */
  detections: ReadonlyMap<string, readonly Detection[]> | undefined;
  /** "Only the newest 200 detections were checked." */
  detectionsNote?: string | null;
}) {
  const { can } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const q = useApiQuery<EventResponse>(`/events/${eventId}`, { ts: ts ?? undefined }, { placeholderData: undefined, retry: false });
  const fetched = unwrap(q.data);
  const fb = row ? { ev: fullEvent(row), row } : null;
  const shown = fetched ?? (q.isError ? fb : null);

  const graph = useMemo(() => {
    if (!shown || shown.ev.category !== 'process') return null;
    const extra = shown.row ?? (row as EventRow | null);
    return buildProcessGraph(extra && !rows.some((r) => r.id === extra.id) ? [...rows, extra] : rows);
  }, [shown, rows, row]);

  if (!shown) return q.isError ? <ErrorPanel error={q.error} onRetry={() => void q.refetch()} /> : <Skeleton rows={10} />;
  const ev = shown.ev;
  const facts = keyFacts(ev, shown.row);
  const related = detections?.get(ev.id) ?? [];
  const incidents = incidentsOf(related);

  let ancestry: ReactNode = null;
  if (graph && graph.nodes.size > 0) {
    const asRow = shown.row ?? row;
    const node = asRow ? findProcNode(graph, asRow) : graph.nodes.get(ev.id) ?? null;
    if (node && (node.parent || node.children.length > 0)) {
      const a = ancestryOf(graph, node);
      ancestry = (
        <section aria-label={t('Where this process came from')}>
          <div className="section-title">{t('Where it came from')}</div>
          <TreeDiagram
            label={t('Parent, this process and the processes it started')}
            nodes={ancestryTreeNodes(a, { href: (id) => eventHref(location.search, location.pathname, id) })}
            defaultOpenDepth={9}
            maxChildren={8}
          />
          <p className="small muted ev-note">{t('Built from the events loaded in the list; processes started before them are not shown.')}</p>
        </section>
      );
    }
  }

  return (
    <div className="stack ev-detail">
      <div>
        <p className="ev-sentence">
          {eventText(ev)}
        </p>
        <div className="row">
          <SeverityBadge value={ev.severity} />
          {shown.row?.agent_kind === 'device' ? <Badge>{t('Device')}</Badge> : <OsBadge os={ev.os} />}
          <Badge>{humanize(ev.category)}</Badge>
          <span className="small muted" title={ev.action}>
            {actionLabel(ev.action)} · <span className="mono">{ev.action}</span>
          </span>
        </div>
      </div>

      {!fetched && q.isError ? (
        <div className="banner banner-warn" role="note">
          {t('The stored event could not be loaded ({reason}); showing the copy captured with this record.', { reason: q.error.status ? t('HTTP {status}', { status: q.error.status }) : q.error.message })}
        </div>
      ) : null}

      <div className="row">
        {can('rules:write') ? (
          <Button size="sm" icon={<FilePlus2 size={13} aria-hidden />} onClick={() => navigate(`/rules/new?event=${encodeURIComponent(ev.id)}`, { state: { event: ev } })}>
            {t('Create rule from this event')}
          </Button>
        ) : null}
        {fetched ? <StopProcessButton ev={ev} row={shown.row ?? row} /> : null}
        {ev.agent_id ? (
          <Link className="btn btn-ghost btn-sm" to={sourcePath(ev.agent_id, shown.row?.agent_kind)} title={shown.row?.agent_kind === 'device' ? undefined : t('Open the agent that reported this event')}>
            {shown.row?.agent_kind === 'device' ? t('Open device') : t('Open agent')}
          </Link>
        ) : null}
      </div>

      <section aria-label={t('Key facts')}>
        <KeyValue
          items={facts.map(
            (f): [ReactNode, ReactNode] => [
              f.label,
              f.kind === 'time' ? <Time value={f.value} absolute /> : f.kind === 'block' ? <CommandBlock>{f.value}</CommandBlock> : f.kind === 'mono' ? <Mono className="ev-wrap">{f.value}</Mono> : f.value,
            ],
          )}
        />
      </section>

      {ancestry}

      <section aria-label={t('Related detections and incidents')}>
        <div className="section-title">{t('Related')}</div>
        {detections === undefined ? (
          <p className="small muted">{t('Detections are not available to your account or could not be loaded.')}</p>
        ) : related.length === 0 ? (
          <p className="small muted">{[t('No detection rule matched this event.'), detectionsNote].filter(Boolean).join(' ')}</p>
        ) : (
          <ul className="ev-related">
            {related.map((d) => (
              <li key={d.id}>
                <SeverityBadge value={d.severity} compact /> <strong>{d.rule_name}</strong>
                {d.title && d.title !== d.rule_name ? <span className="muted"> — {d.title}</span> : null}
                {d.incident_id ? (
                  <>
                    {' '}
                    <Link to={`/incidents/${d.incident_id}`}>{t('Open incident {ref}', { ref: d.incident_ref ?? '' })}</Link>
                  </>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {incidents.length > 1 ? <p className="small muted">{tn(incidents.length, 'These detections belong to {n} incident.', 'These detections belong to {n} incidents.')}</p> : null}
      </section>

      <Disclosure title={t('All fields')}>
        <EventDetails ev={ev} row={shown.row} hideHeadline />
      </Disclosure>
      <Disclosure title={t('Raw JSON')}>
        <JsonView value={ev as IliosEvent} maxHeight="60vh" />
      </Disclosure>
      {ev.raw ? (
        <Disclosure title={t('Raw record')}>
          <CodeBlock copy maxHeight="60vh">
            {ev.raw}
          </CodeBlock>
        </Disclosure>
      ) : null}
    </div>
  );
}
