// Blocks of the Events page around the table: quick questions, the "what happened" strip (activity + top
// values that filter the table), the process tree and the page guide.

import { useState, type CSSProperties } from 'react';
import { Link, useLocation } from 'react-router';
import { Database, HardDrive, Radar, Server, ShieldCheck } from 'lucide-react';
import type { QueryParams } from '../../api/client';
import type { TimeSeries, TopValue } from '../../api/types';
import { BarList, TimeSeriesChart } from '../../components/charts';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide } from '../../components/PageGuide';
import { QueryState } from '../../components/QueryState';
import { TreeDiagram } from '../../components/TreeDiagram';
import { Panel, Skeleton, Term } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { carryCommonFilters, type ExplorerView } from './eventFields';
import { presetActive, presetHref, presetsFor } from './eventPresets';
import { busiestBucket, busiestPhrase } from './eventSummary';
import { eventHref } from './EventDetailBody';
import { buildProcessGraph, hostTreeNodes } from './processTree';
import type { EventRow } from '../../api/types';
import type { UseQueryResult } from '@tanstack/react-query';

/** One row at 1280 (page 989px): title 130 + 3 chips of about 170 + "More questions" 110 = 750. */
const VISIBLE_QUESTIONS = 3;

export function QuickQuestions({ view, filters }: { view: ExplorerView; filters: Record<string, string> }) {
  const location = useLocation();
  const common = carryCommonFilters(location.search);
  const { here, elsewhere } = presetsFor(view);
  const rest = [...here.slice(VISIBLE_QUESTIONS), ...elsewhere];
  const link = (p: (typeof here)[number]) => (
    <Link key={p.id} to={presetHref(p, common)} className="chip events-question" title={p.help} aria-current={presetActive(p, view, filters) ? 'true' : undefined}>
      {p.label}
    </Link>
  );
  return (
    <nav className="events-questions" aria-label="Quick questions">
      <span className="small muted events-questions-title">Start with a question:</span>
      {here.slice(0, VISIBLE_QUESTIONS).map(link)}
      {rest.length > 0 ? (
        <details className="events-more-questions">
          <summary className="small">More questions</summary>
          <div className="events-questions-list">{rest.map(link)}</div>
        </details>
      ) : null}
    </nav>
  );
}

export interface FacetCard {
  field: string;
  title: string;
  query: UseQueryResult<TopValue[] | { items: TopValue[] }, Error>;
  onPick: (value: string) => void;
  /** The value in words (the raw id stays in the tooltip). */
  label?: (value: string) => string;
}

function valuesOf(d: TopValue[] | { items: TopValue[] } | undefined): TopValue[] {
  const list = Array.isArray(d) ? d : Array.isArray(d?.items) ? d.items : [];
  return list.filter((x) => x.value !== null && x.value !== '');
}

const STRIP_KEY = 'ilios.events.stripOpen';
function readStripOpen(): boolean {
  try {
    return localStorage.getItem(STRIP_KEY) === '1';
  } catch {
    return false;
  }
}

/**
 * The strip is one compact row (about 104px: 8 + 20 busiest line + 68 chart + 8): the activity sparkline on the left,
 * and on the right the three or four most common values of each facet as chips with their counts (a chip filters
 * the table). "Details" opens the full bar lists below it; the choice is remembered.
 */
export function EventOverview({
  histogram,
  bucket,
  groupBy,
  label,
  cards,
  limit,
}: {
  histogram: UseQueryResult<TimeSeries, Error>;
  bucket: string;
  groupBy: 'category' | 'severity';
  label: string;
  cards: FacetCard[];
  limit: number;
}) {
  const busiest = histogram.data ? busiestPhrase(busiestBucket(histogram.data), bucket) : null;
  const [open, setOpen] = useState(readStripOpen);
  const toggle = () =>
    setOpen((o) => {
      try {
        localStorage.setItem(STRIP_KEY, o ? '0' : '1');
      } catch {
        /* storage unavailable: the choice lasts for this visit */
      }
      return !o;
    });
  return (
    <section className="events-strip" aria-label="What happened">
      <div className="events-compact">
        <div className="events-compact-hist" id="ev-hist">
          <div className="events-compact-title small">
            <strong>Activity over time</strong>
            {busiest ? <span className="events-busiest">{busiest}</span> : null}
  <button type="button" className="events-details-toggle small" aria-expanded={open} aria-controls="events-cards" onClick={toggle}>
              {open ? 'Hide details' : 'Details'}
            </button>
          </div>
          <QueryState query={histogram} compact skeletonRows={2}>
            {(d) => <TimeSeriesChart data={d} groupBy={groupBy} height={68} label={label} />}
          </QueryState>
        </div>
        <div className="events-chips" role="group" aria-label="Most common values">
          {cards.map((c) => (
            <div key={c.field} className="events-chipgroup" role="group" aria-label={c.title}>
              <span className="small muted events-chipgroup-title">{c.title}</span>
              <QueryState query={c.query} compact skeletonRows={1}>
                {(d) => {
                  const items = valuesOf(d).slice(0, 3);
                  if (items.length === 0) return <span className="small muted">No values in this range.</span>;
                  return (
                    <>
                      {items.map((x) => (
                        <button key={String(x.value)} type="button" className="chip events-valuechip" title={`Show only ${String(x.value)} (${formatNumber(x.count)})`} onClick={() => c.onPick(String(x.value))}>
                          <span className="truncate">{c.label ? c.label(String(x.value)) : String(x.value)}</span>
                          <span className="events-valuechip-n">{formatNumber(x.count)}</span>
                        </button>
                      ))}
                    </>
                  );
                }}
              </QueryState>
            </div>
          ))}
        </div>
      </div>
      {open ? (
        <div className="events-cards" id="events-cards" role="group" aria-label="Top values" style={{ '--cards': cards.length } as CSSProperties}>
          {cards.map((c) => (
            <Panel key={c.field} title={c.title}>
              <QueryState query={c.query} compact skeletonRows={4}>
                {(d) => (
                  <BarList
                    mono={!c.label}
                    empty="No values in this range."
                    items={valuesOf(d)
                      .slice(0, limit)
                      .map((x) => ({
                        key: String(x.value),
                        label: c.label ? c.label(String(x.value)) : String(x.value),
                        title: `Show only ${String(x.value)}`,
                        value: x.count,
                        onClick: () => c.onPick(String(x.value)),
                      }))}
                  />
                )}
              </QueryState>
            </Panel>
          ))}
        </div>
      ) : null}
    </section>
  );
}

export function ProcessTreeView({ rows, detections, loading }: { rows: readonly EventRow[]; detections: ReadonlyMap<string, number>; loading: boolean }) {
  const location = useLocation();
  const graph = buildProcessGraph(rows);
  if (loading) return <div style={{ padding: 12 }}><Skeleton rows={6} /></div>;
  const shownHosts = graph.hosts.slice(0, 6);
  if (graph.hosts.length === 0) {
    return (
      <div className="events-empty">
        <p className="events-empty-title">No process starts to draw a tree from.</p>
        <p className="events-empty-text">
          The tree is built from the loaded <span className="mono">process_start</span> events that carry a process id{graph.skipped ? ` (${graph.skipped} loaded without one)` : ''}. Switch to the table, load more events or widen the filters.
        </p>
      </div>
    );
  }
  return (
    <div className="events-tree">
      <p className="small muted">
        {formatNumber(graph.hosts.reduce((n, h) => n + h.count, 0))} process starts from the loaded events, one tree per host. A process whose parent is not among them hangs under “parent not in view”; a badge means a detection rule matched it.
        {graph.skipped ? ` ${graph.skipped} starts without a process id are left out.` : ''}
      </p>
      {shownHosts.map((h) => (
        <section key={h.host} className="events-tree-host" aria-label={`Processes on ${h.host}`}>
          <h3 className="events-tree-title">
            <span className="mono">{h.host}</span> <span className="small muted">{h.count} processes{h.orphans ? `, ${h.orphans} with a parent not in view` : ''}</span>
          </h3>
          <TreeDiagram
            label={`Process tree of ${h.host}`}
            nodes={hostTreeNodes(graph, h, { detections, href: (id) => eventHref(location.search, location.pathname, id) })}
            defaultOpenDepth={3}
            maxChildren={12}
          />
        </section>
      ))}
      {graph.hosts.length > shownHosts.length ? <p className="small muted">…and {graph.hosts.length - shownHosts.length} more hosts. Filter by host to see them.</p> : null}
    </div>
  );
}

export function EventsGuide({ id }: { id: string }) {
  const [more, setMore] = useState(false);
  return (
    <PageGuide id={id} title="How events work">
      <p>
        An event is one thing that happened on a machine. Read each row as when · where · what happened; click a bar to show only that host, process or action, or a row for its full story.{' '}
        <button type="button" className="events-guide-toggle" aria-expanded={more} onClick={() => setMore((m) => !m)}>
          {more ? 'Hide where events come from' : 'Where events come from'}
        </button>
      </p>
      {more ? (
        <div className="events-guide-more">
          <p>
            A <Term help="A small part of the agent that watches one kind of thing, for example processes or the Windows event log.">collector</Term> on the host sees it, the agent sends it here, the server keeps it for the retention period (30 days by default) and the detection rules read every new event.
          </p>
          <FlowDiagram
            label="Where events come from"
            layout="pipeline"
            nodes={[
              { id: 'mod', label: 'Collector on a host', sublabel: 'sees what happens', icon: HardDrive, to: '/modules' },
              { id: 'agent', label: 'Agent', sublabel: 'sends it securely', icon: Radar, to: '/agents' },
              { id: 'server', label: 'Server', sublabel: 'keeps it for the retention period', icon: Server },
              { id: 'events', label: 'This page', sublabel: 'you read and filter it', icon: Database },
              { id: 'rules', label: 'Detection rules', sublabel: 'read every event', icon: ShieldCheck, to: '/rules' },
            ]}
          />
          <ol className="page-guide-steps" role="list">
            <li>
              <strong>Severity</strong> is how serious ILIOS thinks the event is; a red cross means the action failed.
            </li>
            <li>
              <strong>Repeats are folded.</strong> Identical events from the same process within a minute become one row marked ×N. Click ×N to unfold them, or switch “Group repeats” off.
            </li>
          </ol>
        </div>
      ) : null}
    </PageGuide>
  );
}

export type { QueryParams };
