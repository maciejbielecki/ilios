// FlowDiagram: nodes and edges, declared as data. No dependencies, themed by the CSS tokens, sized by its
// own container (never the viewport), and always backed by a structured list for screen readers.
//
//   <FlowDiagram
//     label="How an alert reaches you"
//     layout="pipeline"
//     nodes={[
//       { id: 'agents', label: 'Agents', icon: Radio, value: 12, tone: 'ok', to: '/agents' },
//       { id: 'rules', label: 'Rules', sublabel: 'decide what is suspicious', value: 48, to: '/rules' },
//       { id: 'notify', label: 'Notifications', tone: 'off', action: { label: 'Set up', to: '/notifications' } },
//     ]}
//   />
//
//   <FlowDiagram                                  // layered graph: triggers → policies → channels
//     label="Who is told about what"
//     layout="columns"
//     columns={['When this happens', 'Then', 'Send to']}
//     nodes={[{ id: 't1', label: 'Critical incident', column: 0 }, { id: 'c1', label: 'Email', column: 2 }]}
//     edges={[{ from: 't1', to: 'c1', label: 'immediately' }]}
//   />
//
// layout="pipeline": one row, arrows between consecutive nodes. All nodes are the same width (at most 240 px:
//   a wider container gets a compact strip, centred, or left-aligned with `align="start"`). An arrow is 28 px
//   wide, 76 px only when *its* edge has a label. When the container is narrower than the nodes need
//   (124 px per node + the arrows that are really there) it first becomes *compact*: still one row, nodes of at
//   least 100 px, 20 px arrows without labels (the label moves into the source node's tooltip; the screen-reader
//   text always has it), no icons, a smaller value, a two-line sublabel. Only below n·100 + (n−1)·20
//   (`pipelineCompactMinWidth`) is it a vertical list with the arrows pointing down (nodes at most 420 px wide). `edges` are optional: an edge between two *consecutive* nodes styles that
//   arrow (label / tone / dashed / muted); other edges are ignored.
// layout="columns": 2–4 columns (`node.column`, 0-based; a column is at most 360 px wide, the gap between
//   columns grows from 36 up to 220 px, then the whole graph is centred). Edges are SVG curves between measured node
//   positions (recomputed on resize, on node-list changes and when fonts load). Hover or keyboard focus on a
//   node highlights its edges and neighbours and dims the rest. A node without edges is marked "not
//   connected". Beyond `maxHeight` the diagram scrolls inside itself. Narrower than `narrowBelow` (560 px)
//   it is replaced by a grouped list: "X → sends to A (label); B". Highlighted edges are always fully opaque.
//
// Accessibility: the diagram is a labelled group; every node is a list item that announces its label,
// value, state and where it leads ("Leads to: A and B"). The SVG is decorative (aria-hidden): the lists
// carry all the information. Nodes with `to` are links; in `columns` other nodes are focusable too so that
// the highlighting can be reached by keyboard.

import { useCallback, useId, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { Link } from 'react-router';
import type { LucideIcon } from 'lucide-react';
import { useNarrow } from '../lib/useElementWidth';
import { cx } from './ui';
import { TONE_WORD, ToneGlyph, joinList, type Tone } from './diagramShared';
import { t } from '../i18n';

export type { Tone } from './diagramShared';

export interface FlowNode {
  id: string;
  label: string;
  sublabel?: string;
  icon?: LucideIcon;
  /** A big number or a short text ("3 / 5", "Off"). */
  value?: string | number;
  tone?: Tone;
  /** Makes the whole node a link. */
  to?: string;
  /** A small link under the node, e.g. `{ label: 'Set up', to: '/notifications' }`. */
  action?: { label: string; to: string };
  /** Tooltip. */
  title?: string;
  /** Column index (0-based) for `layout="columns"`; default 0. */
  column?: number;
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  tone?: Tone;
  dashed?: boolean;
  muted?: boolean;
}

export interface FlowDiagramProps {
  nodes: readonly FlowNode[];
  edges?: readonly FlowEdge[];
  layout?: 'pipeline' | 'columns';
  /** Column headings for `layout="columns"` (index = `node.column`). */
  columns?: readonly string[];
  /** Accessible name of the diagram (required: it is the title of the structured list). */
  label: string;
  /** `columns`: scroll inside the diagram above this height (default 560). */
  maxHeight?: number | string;
  /** `columns`: container width (px) under which the grouped list replaces the graph (default 560). */
  narrowBelow?: number;
  /** Where the diagram sits when the container is wider than the diagram needs (default `'center'`). */
  align?: 'center' | 'start';
  className?: string;
}

// Pipeline arithmetic (px). The strip needs  n * NODE_MIN + Σ gaps,  where a gap is ARROW, or ARROW_LABELLED when
// that edge has a label. (The old code added a full arrow after the last node through padding, which this sum
// now matches: there is none.) The CSS caps (--flow-node-max etc. in diagram.css) are the same numbers.
export const NODE_MIN = 124; // px a pipeline node needs
export const ARROW = 28;
export const ARROW_LABELLED = 76;

export const NODE_MIN_COMPACT = 100;
export const ARROW_COMPACT = 20;

/** Minimum container width (px) of the compact one-row pipeline: n·100 + (n−1)·20. Below it: vertical. */
export function pipelineCompactMinWidth(nodes: readonly FlowNode[]): number {
  return nodes.length * NODE_MIN_COMPACT + Math.max(0, nodes.length - 1) * ARROW_COMPACT;
}

/** Minimum container width (px) of the full one-row pipeline: below it the pipeline is compact (or vertical). */
export function pipelineMinWidth(nodes: readonly FlowNode[], edges: readonly FlowEdge[]): number {
  let sum = nodes.length * NODE_MIN;
  for (let i = 0; i + 1 < nodes.length; i++) sum += pipelineEdge(nodes, edges, i)?.label ? ARROW_LABELLED : ARROW;
  return sum;
}

function pipelineEdge(nodes: readonly FlowNode[], edges: readonly FlowEdge[], i: number): FlowEdge | undefined {
  const a = nodes[i];
  const b = nodes[i + 1];
  return a && b ? edges.find((e) => e.from === a.id && e.to === b.id) : undefined;
}

interface Pos {
  l: number;
  r: number;
  y: number;
}

function edgePath(a: Pos, b: Pos): { d: string; mx: number; my: number } {
  if (b.l - a.r >= 12) {
    const dx = b.l - a.r;
    const c = Math.max(20, dx * 0.5);
    return { d: `M${a.r} ${a.y} C${a.r + c} ${a.y} ${b.l - c} ${b.y} ${b.l} ${b.y}`, mx: (a.r + b.l) / 2, my: (a.y + b.y) / 2 };
  }
  // same column (or backwards): leave and enter on the right-hand side with a bulge
  const x = Math.max(a.r, b.r) + 30;
  return { d: `M${a.r} ${a.y} C${x} ${a.y} ${x} ${b.y} ${b.r} ${b.y}`, mx: x - 6, my: (a.y + b.y) / 2 };
}

function stateText(n: FlowNode): string {
  const w = n.tone ? TONE_WORD[n.tone] : '';
  return w ? t('State: {state}.', { state: w }) : '';
}

interface NodeBoxProps {
  node: FlowNode;
  /** Appended (visually hidden) to the node's accessible text. */
  srExtra?: string;
  unlinked?: boolean;
  focusable?: boolean;
  nodeRef?: (el: HTMLElement | null) => void;
  /** Tooltip of the whole node (compact pipeline: the label and the edge label that no longer fit). */
  tip?: string;
  /** Compact: the sublabel gets a tooltip too (it is clamped to two lines). */
  clampSub?: boolean;
}

function NodeBox({ node, srExtra, unlinked, focusable, nodeRef, tip, clampSub }: NodeBoxProps) {
  const Icon = node.icon;
  const cls = cx('flow-node', node.tone && `tone-${node.tone}`, node.to && 'is-link', unlinked && 'is-unlinked');
  const body = (
    <>
      <span className="flow-node-head">
        {Icon ? <Icon size={16} className="flow-node-icon" aria-hidden /> : null}
        <span className="flow-node-label" title={node.label}>
          {node.label}
        </span>
        <ToneGlyph tone={node.tone} />
      </span>
      {node.value !== undefined ? <span className="flow-node-value">{node.value}</span> : null}
      {node.sublabel ? (
        <span className="flow-node-sub" title={clampSub ? node.sublabel : undefined}>
          {node.sublabel}
        </span>
      ) : null}
      {unlinked ? <span className="flow-unlinked-tag">{t('not connected')}</span> : null}
      <span className="sr-only">
        {' '}
        {stateText(node)} {srExtra ?? ''}
      </span>
    </>
  );
  if (node.to) {
    return (
      <Link to={node.to} className={cls} title={tip ?? node.title} ref={nodeRef as (el: HTMLAnchorElement | null) => void}>
        {body}
      </Link>
    );
  }
  return (
    <div className={cls} title={tip ?? node.title} tabIndex={focusable ? 0 : undefined} ref={nodeRef as (el: HTMLDivElement | null) => void}>
      {body}
    </div>
  );
}

function ActionLink({ node }: { node: FlowNode }) {
  if (!node.action) return null;
  return (
    <Link to={node.action.to} className="flow-action" aria-label={`${node.action.label}: ${node.label}`}>
      {node.action.label}
    </Link>
  );
}

function PipelineArrow({ edge, vertical, compact }: { edge?: FlowEdge; vertical: boolean; compact: boolean }) {
  return (
    <span
      className={cx('flow-arrow', edge?.tone && `tone-${edge.tone}`, edge?.dashed && 'is-dashed', edge?.muted && 'is-muted', vertical && 'is-vertical')}
      aria-hidden
    >
      {edge?.label && !compact ? <span className="flow-arrow-label">{edge.label}</span> : null}
      <svg width="28" height="16" viewBox="0 0 28 16" focusable="false">
        <path className="flow-arrow-line" d="M1 8H23" />
        <path className="flow-arrow-head" d="M19 3l5 5-5 5" />
      </svg>
    </span>
  );
}

function Pipeline({ nodes, edges, narrow, compact }: { nodes: readonly FlowNode[]; edges: readonly FlowEdge[]; narrow: boolean; compact: boolean }) {
  return (
    <>
      {nodes.map((n, i) => {
        const next = nodes[i + 1];
        const edge = next ? pipelineEdge(nodes, edges, i) : undefined;
        const lead = next ? t('Leads to: {names}.', { names: edge?.label ? `${next.label} (${edge.label})` : next.label }) : t('End of the flow.');
        return (
          <li className={cx('flow-item', edge?.label && 'has-arrow-label')} key={n.id}>
            <div className="flow-cell">
              <NodeBox
                node={n}
                srExtra={lead}
                clampSub={compact}
                tip={compact ? [n.title ?? n.label, edge?.label && next ? `${edge.label} → ${next.label}` : ''].filter(Boolean).join('\n') : undefined}
              />
              <ActionLink node={n} />
            </div>
            {next ? <PipelineArrow edge={edge} vertical={narrow} compact={compact} /> : null}
          </li>
        );
      })}
    </>
  );
}

const TONES: Tone[] = ['ok', 'warn', 'bad', 'off', 'neutral'];

export function FlowDiagram({
  nodes,
  edges = [],
  layout = 'pipeline',
  columns,
  label,
  maxHeight = 560,
  narrowBelow = 560,
  align = 'center',
  className,
}: FlowDiagramProps) {
  const rootRef = useRef<HTMLDivElement>(null);
  const hasArrowLabels = layout === 'pipeline' && edges.some((e) => e.label);
  const pipelineMin = pipelineMinWidth(nodes, edges);
  // pipeline: wide -> compact (below pipelineMin) -> vertical (below the compact need), each with its own margin
  const belowFull = useNarrow(rootRef, pipelineMin);
  const belowCompact = useNarrow(rootRef, pipelineCompactMinWidth(nodes));
  const narrowColumns = useNarrow(rootRef, narrowBelow);
  const narrow = layout === 'columns' ? narrowColumns : belowCompact;
  const compact = layout === 'pipeline' && belowFull && !belowCompact;

  if (layout === 'pipeline') {
    return (
      <div className={cx('flow', align === 'start' && 'is-start', className)} ref={rootRef}>
        <ol role="list" aria-label={label} className={cx('flow-pipeline', narrow && 'is-vertical', compact && 'is-compact', hasArrowLabels && 'has-labels')}>
          <Pipeline nodes={nodes} edges={edges} narrow={narrow} compact={compact} />
        </ol>
      </div>
    );
  }
  return (
    <div className={cx('flow', align === 'start' && 'is-start', className)} ref={rootRef}>
      <ColumnsFlow nodes={nodes} edges={edges} columns={columns} label={label} maxHeight={maxHeight} narrow={narrow} />
    </div>
  );
}

function ColumnsFlow({
  nodes,
  edges,
  columns,
  label,
  maxHeight,
  narrow,
}: {
  nodes: readonly FlowNode[];
  edges: readonly FlowEdge[];
  columns: readonly string[] | undefined;
  label: string;
  maxHeight: number | string;
  narrow: boolean;
}) {
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const innerRef = useRef<HTMLDivElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const els = useRef(new Map<string, HTMLElement>());
  const [geo, setGeo] = useState<{ pos: Record<string, Pos>; overflowing: boolean }>({ pos: {}, overflowing: false });
  const [active, setActive] = useState<string | null>(null);

  const model = useMemo(() => {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const valid = edges.filter((e) => byId.has(e.from) && byId.has(e.to));
    const out = new Map<string, FlowEdge[]>();
    const inc = new Map<string, FlowEdge[]>();
    for (const e of valid) {
      out.set(e.from, [...(out.get(e.from) ?? []), e]);
      inc.set(e.to, [...(inc.get(e.to) ?? []), e]);
    }
    const colCount = Math.max(columns?.length ?? 0, ...nodes.map((n) => (n.column ?? 0) + 1), 1);
    const cols: FlowNode[][] = Array.from({ length: colCount }, () => []);
    for (const n of nodes) cols[Math.max(0, n.column ?? 0)]?.push(n);
    return { byId, valid, out, inc, cols };
  }, [nodes, edges, columns]);

  const layoutKey = nodes.map((n) => `${n.id}:${n.column ?? 0}`).join('|') + (narrow ? '#narrow' : '');

  const measure = useCallback(() => {
    const inner = innerRef.current;
    if (!inner) return;
    const ir = inner.getBoundingClientRect();
    const pos: Record<string, Pos> = {};
    els.current.forEach((el, id) => {
      const r = el.getBoundingClientRect();
      pos[id] = { l: Math.round(r.left - ir.left), r: Math.round(r.right - ir.left), y: Math.round(r.top - ir.top + r.height / 2) };
    });
    const sc = scrollRef.current;
    const overflowing = !!sc && (sc.scrollHeight > sc.clientHeight + 1 || sc.scrollWidth > sc.clientWidth + 1);
    setGeo((prev) => {
      const same =
        prev.overflowing === overflowing &&
        Object.keys(pos).length === Object.keys(prev.pos).length &&
        Object.entries(pos).every(([k, v]) => {
          const p = prev.pos[k];
          return p && p.l === v.l && p.r === v.r && p.y === v.y;
        });
      return same ? prev : { pos, overflowing };
    });
  }, []);

  // Positions are read from the laid-out DOM (so they are right in a real engine, not guessed), before paint.
  useLayoutEffect(() => {
    if (narrow) return;
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => measure());
    if (innerRef.current) ro.observe(innerRef.current);
    if (scrollRef.current) ro.observe(scrollRef.current);
    els.current.forEach((el) => ro.observe(el));
    const fonts = typeof document !== 'undefined' ? document.fonts : undefined;
    let alive = true;
    void fonts?.ready.then(() => {
      if (alive) measure();
    });
    return () => {
      alive = false;
      ro.disconnect();
    };
  }, [layoutKey, narrow, measure]);

  const neighbours = useMemo(() => {
    if (!active) return null;
    const s = new Set<string>([active]);
    for (const e of model.valid) {
      if (e.from === active) s.add(e.to);
      if (e.to === active) s.add(e.from);
    }
    return s;
  }, [active, model.valid]);

  // "On-call (immediately); Daily digest (always)": the edge label travels with the name, and a label or a
  // comma anywhere switches the separator to semicolons (a comma-joined list would be ambiguous).
  const names = (list: readonly FlowEdge[] | undefined, side: 'to' | 'from') => {
    const l = list ?? [];
    return joinList(
      l.map((e) => {
        const name = model.byId.get(e[side])?.label ?? e[side];
        return e.label ? `${name} (${e.label})` : name;
      }),
      l.some((e) => e.label),
    );
  };

  function connectionsText(n: FlowNode): string {
    const o = model.out.get(n.id);
    const i = model.inc.get(n.id);
    if (!o && !i) return t('Not connected to anything.');
    return [o ? t('Leads to: {names}.', { names: names(o, 'to') }) : '', i ? t('Fed by: {names}.', { names: names(i, 'from') }) : ''].filter(Boolean).join(' ');
  }

  const headingOf = (ci: number) => columns?.[ci];

  if (narrow) {
    return (
      <div className="flow-groups" role="group" aria-label={label}>
        {model.cols.map((col, ci) =>
          col.length === 0 ? null : (
            <section className="flow-group" key={ci}>
              {headingOf(ci) ? <h3 className="flow-col-title">{headingOf(ci)}</h3> : null}
              <ul role="list" className="flow-nodes" aria-label={headingOf(ci) ?? t('Group {n}', { n: ci + 1 })}>
                {col.map((n) => {
                  const o = model.out.get(n.id);
                  const i = model.inc.get(n.id);
                  const unlinked = !o && !i;
                  return (
                    <li className="flow-item" key={n.id}>
                      <NodeBox node={n} unlinked={unlinked} />
                      <ActionLink node={n} />
                      <p className="flow-sends">
                        {o ? t('→ sends to {names}', { names: names(o, 'to') }) : i ? t('← receives from {names}', { names: names(i, 'from') }) : t('Not connected to anything')}
                      </p>
                    </li>
                  );
                })}
              </ul>
            </section>
          ),
        )}
      </div>
    );
  }

  const hot = (e: FlowEdge) => active !== null && (e.from === active || e.to === active);
  const drawn = [...model.valid].sort((a, b) => Number(hot(a)) - Number(hot(b)));
  const scrollStyle: CSSProperties = { maxHeight };
  const cols = model.cols.length;

  return (
    <div className="flow-wrap" role="group" aria-label={label}>
      <div
        className="flow-scroll"
        ref={scrollRef}
        style={scrollStyle}
        tabIndex={geo.overflowing ? 0 : undefined}
        role={geo.overflowing ? 'region' : undefined}
        aria-label={geo.overflowing ? t('{label} (scrollable)', { label }) : undefined}
      >
        <div className="flow-inner" ref={innerRef}>
          <svg className="flow-edges" aria-hidden focusable="false">
            <defs>
              {TONES.map((tone) => (
                <marker key={tone} id={`${uid}-${tone}`} className={`flow-marker tone-${tone}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto">
                  <path d="M0 0L8 4L0 8z" />
                </marker>
              ))}
            </defs>
            {drawn.map((e, i) => {
              const a = geo.pos[e.from];
              const b = geo.pos[e.to];
              if (!a || !b) return null;
              const { d, mx, my } = edgePath(a, b);
              const state = active === null ? '' : hot(e) ? 'is-hot' : 'is-dim';
              return (
                <g key={`${e.from}>${e.to}#${i}`} className={cx('flow-edge', `tone-${e.tone ?? 'neutral'}`, e.dashed && 'is-dashed', e.muted && 'is-muted', state)} data-edge={`${e.from}>${e.to}`}>
                  <path d={d} markerEnd={`url(#${uid}-${e.tone ?? 'neutral'})`} />
                  {e.label ? (
                    <text x={mx} y={my} textAnchor="middle" dominantBaseline="central" className="flow-edge-label">
                      {e.label}
                    </text>
                  ) : null}
                </g>
              );
            })}
          </svg>
          <div className="flow-cols" style={{ gridTemplateColumns: `repeat(${cols}, minmax(0, var(--flow-col-max)))`, '--cols': cols, '--gaps': Math.max(1, cols - 1) } as CSSProperties}>
            {model.cols.map((col, ci) => (
              <section className="flow-col" key={ci}>
                {headingOf(ci) ? <h3 className="flow-col-title">{headingOf(ci)}</h3> : null}
                <ul role="list" className="flow-nodes" aria-label={headingOf(ci) ?? t('Column {n}', { n: ci + 1 })}>
                  {col.map((n) => {
                    const unlinked = !model.out.has(n.id) && !model.inc.has(n.id);
                    const dim = neighbours !== null && !neighbours.has(n.id);
                    return (
                      <li
                        key={n.id}
                        className={cx('flow-item', dim && 'is-dim', active === n.id && 'is-active')}
                        data-node={n.id}
                        aria-description={unlinked ? t('Not connected to anything') : undefined}
                        onMouseEnter={() => setActive(n.id)}
                        onMouseLeave={() => setActive((a) => (a === n.id ? null : a))}
                        onFocus={() => setActive(n.id)}
                        onBlur={(ev) => {
                          if (!ev.currentTarget.contains(ev.relatedTarget as Node | null)) setActive((a) => (a === n.id ? null : a));
                        }}
                      >
                        <NodeBox
                          node={n}
                          unlinked={unlinked}
                          focusable
                          srExtra={connectionsText(n)}
                          nodeRef={(el) => {
                            if (el) els.current.set(n.id, el);
                            else els.current.delete(n.id);
                          }}
                        />
                        <ActionLink node={n} />
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
