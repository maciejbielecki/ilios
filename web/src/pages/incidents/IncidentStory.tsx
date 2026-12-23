// "What happened" as a picture: who and where → what ran → what it touched → what noticed it, and the
// ancestry of the processes. Built from the evidence the Evidence tab shows (same queries, same cache), so the
// picture and the tables always agree. When the evidence is too thin to draw anything the block is absent.
//
// The graph and the process tree are separate blocks so that a wide page can put them in different places
// (the graph beside the header, the tree at the top of the Evidence column); the tab layout shows both in one panel.

import { useMemo, useState } from 'react';
import { Cog, FileText, Globe, KeyRound, Monitor, ShieldAlert, Terminal, User, type LucideIcon } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Detection, Incident, IncidentEventRow, Page } from '../../api/types';
import { FlowDiagram, type FlowNode } from '../../components/FlowDiagram';
import { TreeDiagram, type TreeNode } from '../../components/TreeDiagram';
import { Panel, Skeleton } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { buildProcessTree, buildStory, evidenceWindow, overflowSentence, storyIntro, type ProcTreeNode, type StoryKind } from './storyModel';
import { listOr, t, tn } from '../../i18n';

/** Same page size as the Evidence tab: one request is shared by both. */
const MAX_ROWS = 500;

const ICON: Record<StoryKind, LucideIcon> = {
  host: Monitor,
  user: User,
  process: Terminal,
  file: FileText,
  network: Globe,
  registry: KeyRound,
  service: Cog,
  rule: ShieldAlert,
};

function toTree(n: ProcTreeNode): TreeNode {
  return { id: n.id, label: n.label, meta: n.meta, highlight: n.highlight, tone: n.tone, badge: n.badge, to: n.to, icon: Terminal, children: n.children?.map(toTree) };
}

/** The picture and the tree of an incident, from the queries the Evidence tab makes. */
export function useStory(incident: Incident) {
  const events = useApiQuery<Page<IncidentEventRow>>(`/incidents/${incident.id}/events`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const detections = useApiQuery<Page<Detection>>(`/incidents/${incident.id}/detections`, { limit: MAX_ROWS }, { placeholderData: undefined });
  const eventRows = events.data ? asItems(events.data) : null;
  const detectionRows = detections.data ? asItems(detections.data) : null;
  const built = useMemo(() => {
    if (!eventRows) return null;
    const dets = detectionRows ?? [];
    const win = evidenceWindow(eventRows);
    return { graph: buildStory(eventRows, dets, win), tree: buildProcessTree(eventRows, dets, win) };
  }, [eventRows, detectionRows]);
  return {
    pending: events.isPending && !events.data,
    graph: built?.graph ?? null,
    tree: built?.tree ?? null,
    loaded: eventRows?.length ?? 0,
    total: events.data ? totalOf(events.data) : 0,
  };
}

type Story = ReturnType<typeof useStory>;

function GraphBody({ story, maxHeight }: { story: Story; maxHeight: number }) {
  const { graph, loaded, total } = story;
  if (!graph) return null;
  const nodes: FlowNode[] = graph.nodes.map((n) => ({ id: n.id, label: n.label, sublabel: n.sublabel, value: n.value ? `×${formatNumber(n.value)}` : undefined, icon: ICON[n.kind], tone: n.tone, to: n.to, title: n.title ?? n.label, column: n.column }));
  return (
    <div className="stack story">
      <p className="muted small story-intro">
        {storyIntro(graph.columns)}
        {loaded < total ? ` ${t('Built from the first {loaded} of {total} events.', { loaded: formatNumber(loaded), total: formatNumber(total) })}` : ''}
      </p>
      <FlowDiagram label={t('How the activity of this incident fits together')} layout="columns" columns={graph.columns} nodes={nodes} edges={graph.edges} maxHeight={maxHeight} />
      {graph.omitted.length ? (
        <p className="muted small story-more">
          {graph.omitted.length > 1
            ? t('The evidence does not record {what}, so there is no column for them.', { what: listOr(graph.omitted) })
            : t('The evidence does not record {what}, so there is no column for it.', { what: graph.omitted.join() })}
        </p>
      ) : null}
      {graph.overflow.length ? <p className="muted small story-more">{`${overflowSentence(graph.overflow)}. ${t('The tables under Evidence list everything.')}`}</p> : null}
    </div>
  );
}

function TreeBody({ story, maxHeight }: { story: Story; maxHeight?: number }) {
  const [whole, setWhole] = useState(false);
  const { tree } = story;
  if (!tree) return null;
  return (
    <div className="stack-sm">
      <div className="section-title">{t('Which process started which')}</div>
      <p className="muted small story-more">{t('The highlighted process is the first one a rule fired on; other processes a rule fired on carry a “detected” badge.')}</p>
      <div className="story-tree" style={maxHeight && !whole ? { maxHeight, overflow: 'auto' } : undefined}>
        <TreeDiagram key={whole ? 'whole' : 'short'} label={t('Process ancestry')} nodes={tree.roots.map(toTree)} defaultOpenDepth={whole ? 99 : 2} />
      </div>
      {maxHeight ? (
        <button type="button" className="link-button small" aria-expanded={whole} onClick={() => setWhole((w) => !w)}>
          {whole ? t('Show the short tree') : t('Show the whole tree')}
        </button>
      ) : null}
      {tree.hidden > 0 ? <p className="muted small story-more">{tn(tree.hidden, '{n} more process is not drawn.', '{n} more processes are not drawn.')}</p> : null}
    </div>
  );
}

/** Wide pages: the graph only (the tree sits in the Evidence column). */
export function StoryGraphPanel({ story, maxHeight }: { story: Story; maxHeight: number }) {
  if (story.pending) {
    return (
      <Panel title={t('What happened')}>
        <Skeleton rows={4} />
      </Panel>
    );
  }
  if (!story.graph) return null;
  return (
    <Panel title={t('What happened')}>
      <GraphBody story={story} maxHeight={maxHeight} />
    </Panel>
  );
}

/** Wide pages: the process tree, short by default (two levels open, its own scroll), the whole tree on request. */
export function ProcessTreePanel({ story }: { story: Story }) {
  if (!story.tree) return null;
  return (
    <Panel title={t('Process ancestry')}>
      <TreeBody story={story} maxHeight={560} />
    </Panel>
  );
}

/** Tab layout: both in one panel, as before. */
export function IncidentStory({ incident }: { incident: Incident }) {
  const story = useStory(incident);
  if (story.pending) {
    return (
      <Panel title={t('What happened')}>
        <Skeleton rows={4} />
      </Panel>
    );
  }
  if (!story.graph && !story.tree) return null;
  return (
    <Panel title={t('What happened')}>
      <div className="stack">
        <GraphBody story={story} maxHeight={520} />
        <TreeBody story={story} />
      </div>
    </Panel>
  );
}
