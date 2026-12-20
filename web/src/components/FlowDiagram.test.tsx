import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { Radio } from 'lucide-react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { installLayout } from '../test/layout';
import { ARROW, ARROW_COMPACT, ARROW_LABELLED, FlowDiagram, NODE_MIN, NODE_MIN_COMPACT, pipelineCompactMinWidth, pipelineMinWidth, type FlowEdge, type FlowNode } from './FlowDiagram';

let layout: ReturnType<typeof installLayout>;
beforeEach(() => {
  layout = installLayout(1200);
  // a fake layout: node boxes are 120 x 40, laid out by column / row index; the diagram's inner box is at 0,0
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    let left = 0;
    let top = 0;
    let w = 600;
    let h = 400;
    if (this.classList.contains('flow-node')) {
      const li = this.closest('li');
      const col = this.closest('section');
      const ci = col ? Array.from(col.parentElement!.children).indexOf(col) : 0;
      const ri = li ? Array.from(li.parentElement!.children).indexOf(li) : 0;
      left = ci * 200;
      top = ri * 60;
      w = 120;
      h = 40;
    }
    return { left, top, right: left + w, bottom: top + h, width: w, height: h, x: left, y: top, toJSON: () => ({}) } as DOMRect;
  });
});
afterEach(() => {
  layout.restore();
  vi.restoreAllMocks();
});

const wrap = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);

const PIPE: FlowNode[] = [
  { id: 'agents', label: 'Agents', sublabel: 'watch machines', icon: Radio, value: 14, tone: 'ok', to: '/agents' },
  { id: 'rules', label: 'Rules', value: 48 },
  { id: 'notify', label: 'Notifications', tone: 'bad', value: 'Off', action: { label: 'Set up', to: '/notifications' }, title: 'Nobody is told' },
];

describe('FlowDiagram pipeline', () => {
  it('is a labelled ordered list with one item per node', () => {
    wrap(<FlowDiagram label="How it works" nodes={PIPE} />);
    const list = screen.getByRole('list', { name: 'How it works' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(3);
  });

  it('announces label, value, state and where each node leads', () => {
    wrap(<FlowDiagram label="How it works" nodes={PIPE} edges={[{ from: 'agents', to: 'rules', label: 'events' }]} />);
    const agents = screen.getByRole('link', { name: /Agents/ });
    expect(agents).toHaveAttribute('href', '/agents');
    expect(agents).toHaveTextContent('14');
    expect(agents).toHaveTextContent('State: OK.');
    expect(agents).toHaveTextContent('Leads to: Rules (events).');
    expect(screen.getByText(/End of the flow/)).toBeInTheDocument();
    expect(screen.getByTitle('Nobody is told')).toBeInTheDocument();
  });

  it('renders the action under the node as a link with a distinguishing name', () => {
    wrap(<FlowDiagram label="How it works" nodes={PIPE} />);
    const a = screen.getByRole('link', { name: 'Set up: Notifications' });
    expect(a).toHaveAttribute('href', '/notifications');
    expect(a).toHaveTextContent('Set up');
  });

  it('keeps the arrows out of the accessibility tree and styles an edge between consecutive nodes', () => {
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} edges={[{ from: 'agents', to: 'rules', dashed: true, tone: 'warn', label: 'sometimes' }]} />);
    const arrows = container.querySelectorAll('.flow-arrow');
    expect(arrows).toHaveLength(2);
    arrows.forEach((a) => expect(a).toHaveAttribute('aria-hidden', 'true'));
    expect(arrows[0]).toHaveClass('is-dashed', 'tone-warn');
    expect(container.querySelector('.flow-pipeline')).toHaveClass('has-labels');
  });

  it('shows no link wrapper for a node without `to`', () => {
    wrap(<FlowDiagram label="x" nodes={PIPE} />);
    expect(screen.queryByRole('link', { name: /^Rules/ })).toBeNull();
    expect(screen.getByText('Rules')).toBeInTheDocument();
  });

  it('becomes a vertical list when the container is too narrow, and back again', () => {
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} />);
    const ol = container.querySelector('.flow-pipeline')!;
    expect(ol).not.toHaveClass('is-vertical');
    layout.setWidth(300); // 3 nodes need 3 * 124 + 2 * 28 = 428
    expect(ol).toHaveClass('is-vertical');
    expect(container.querySelector('.flow-arrow')).toHaveClass('is-vertical');
    layout.setWidth(900);
    expect(ol).not.toHaveClass('is-vertical');
  });

  it('marks only the item of a labelled edge as having a wide arrow', () => {
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} edges={[{ from: 'agents', to: 'rules', label: 'events' }, { from: 'agents', to: 'notify', label: 'ignored: not consecutive' }]} />);
    const items = container.querySelectorAll('.flow-pipeline > .flow-item');
    expect(items[0]).toHaveClass('has-arrow-label');
    expect(items[1]).not.toHaveClass('has-arrow-label');
    expect(items[2]).not.toHaveClass('has-arrow-label'); // the last item has no arrow
    expect(items[2]!.querySelector('.flow-arrow')).toBeNull();
  });

  it('computes the horizontal need as n nodes + the real arrows (28 px, or 76 px only for a labelled edge)', () => {
    expect(pipelineMinWidth(PIPE, [])).toBe(3 * NODE_MIN + 2 * ARROW); // 428
    expect(pipelineMinWidth(PIPE, [{ from: 'agents', to: 'rules', label: 'events' }])).toBe(3 * NODE_MIN + ARROW_LABELLED + ARROW); // 476
    expect(pipelineMinWidth(PIPE, [{ from: 'agents', to: 'notify', label: 'not consecutive' }])).toBe(428);
    const seven = Array.from({ length: 7 }, (_, i) => ({ id: `n${i}`, label: `S${i}` }));
    const two: FlowEdge[] = [{ from: 'n1', to: 'n2', label: 'a' }, { from: 'n3', to: 'n4', label: 'b' }];
    expect(pipelineMinWidth(seven, two)).toBe(7 * 124 + 2 * 76 + 4 * 28); // 1132
  });

  it('has three bands: full below nothing, compact below the real sum, vertical below the compact sum, each with its margin', () => {
    const edges: FlowEdge[] = [{ from: 'agents', to: 'rules', label: 'events' }];
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} edges={edges} />);
    const ol = container.querySelector('.flow-pipeline')!;
    const mode = () => (ol.classList.contains('is-vertical') ? 'vertical' : ol.classList.contains('is-compact') ? 'compact' : 'full');
    layout.setWidth(475); // full need: 3 * 124 + 76 + 28 = 476
    expect(mode()).toBe('compact');
    layout.setWidth(476 + 23);
    expect(mode()).toBe('compact'); // inside the 24 px band
    layout.setWidth(476 + 24);
    expect(mode()).toBe('full');
    layout.setWidth(476);
    expect(mode()).toBe('full');
    layout.setWidth(475);
    expect(mode()).toBe('compact');
    layout.setWidth(339); // compact need: 3 * 100 + 2 * 20 = 340
    expect(mode()).toBe('vertical');
    layout.setWidth(340 + 23);
    expect(mode()).toBe('vertical');
    layout.setWidth(340 + 24);
    expect(mode()).toBe('compact');
  });

  it('computes the compact need as n * 100 + (n - 1) * 20 (820 px for the seven-stage pipeline)', () => {
    const seven = Array.from({ length: 7 }, (_, i) => ({ id: `n${i}`, label: `S${i}` }));
    expect(pipelineCompactMinWidth(seven)).toBe(820);
    expect(pipelineCompactMinWidth(PIPE)).toBe(340);
    expect(pipelineCompactMinWidth([])).toBe(0);
    expect(NODE_MIN_COMPACT).toBe(100);
    expect(ARROW_COMPACT).toBe(20);
  });

  it('compact: the arrow loses its label, the label moves to the source node tooltip, the sentence for screen readers stays', () => {
    const edges: FlowEdge[] = [{ from: 'agents', to: 'rules', label: 'events' }];
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} edges={edges} />);
    expect(container.querySelector('.flow-arrow-label')).toHaveTextContent('events');
    layout.setWidth(400);
    expect(container.querySelector('.flow-pipeline')).toHaveClass('is-compact');
    expect(container.querySelector('.flow-arrow-label')).toBeNull();
    const agents = screen.getByRole('link', { name: /Agents/ });
    expect(agents).toHaveAttribute('title', 'Agents\nevents → Rules');
    expect(agents).toHaveTextContent('Leads to: Rules (events).');
    // a node without an edge label still gets its own text as tooltip (the label may be cut)
    expect(screen.getByText('Rules').closest('.flow-node')).toHaveAttribute('title', 'Rules');
    layout.setWidth(1200);
    expect(agents).not.toHaveAttribute('title');
  });

  it('puts the full label of a node in its title (the label is cut with an ellipsis, never broken)', () => {
    wrap(<FlowDiagram label="x" nodes={PIPE} />);
    expect(screen.getByText('Notifications')).toHaveAttribute('title', 'Notifications');
  });

  it('left-aligns on request', () => {
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} align="start" />);
    expect(container.querySelector('.flow')).toHaveClass('is-start');
  });

  it('centres by default', () => {
    const { container } = wrap(<FlowDiagram label="x" nodes={PIPE} />);
    expect(container.querySelector('.flow')).not.toHaveClass('is-start');
  });

  it('needs more room for more nodes', () => {
    const eight = Array.from({ length: 8 }, (_, i) => ({ id: `n${i}`, label: `Stage ${i}` }));
    const { container } = wrap(<FlowDiagram label="x" nodes={eight} />);
    expect(container.querySelector('.flow-pipeline')).not.toHaveClass('is-vertical');
    layout.setWidth(900); // 8 * 124 + 7 * 28 = 1188
    expect(container.querySelector('.flow-pipeline')).toHaveClass('is-vertical');
  });
});

const COLS: FlowNode[] = [
  { id: 't1', label: 'Critical incident', column: 0 },
  { id: 't2', label: 'Agent offline', column: 0 },
  { id: 'p1', label: 'On-call', column: 1 },
  { id: 'c1', label: 'Email', column: 2, tone: 'ok', to: '/notifications' },
  { id: 'c2', label: 'Syslog', column: 2 },
];
const EDGES: FlowEdge[] = [
  { from: 't1', to: 'p1', label: 'always', tone: 'bad' },
  { from: 'p1', to: 'c1', dashed: true },
  { from: 'p1', to: 'c2', muted: true },
  { from: 'ghost', to: 'c1' },
];

describe('FlowDiagram columns', () => {
  const cols = (props: Partial<React.ComponentProps<typeof FlowDiagram>> = {}) => (
    <FlowDiagram layout="columns" label="Routing" columns={['When', 'Policy', 'Send to']} nodes={COLS} edges={EDGES} {...props} />
  );

  it('has a heading and a list per column', () => {
    wrap(cols());
    expect(screen.getByRole('group', { name: 'Routing' })).toBeInTheDocument();
    for (const h of ['When', 'Policy', 'Send to']) {
      expect(screen.getByRole('heading', { name: h })).toBeInTheDocument();
      expect(screen.getByRole('list', { name: h })).toBeInTheDocument();
    }
    expect(within(screen.getByRole('list', { name: 'Send to' })).getAllByRole('listitem')).toHaveLength(2);
  });

  it('draws one curve per valid edge from the measured positions and ignores edges to unknown nodes', () => {
    const { container } = wrap(cols());
    const edges = container.querySelectorAll('.flow-edge');
    expect(edges).toHaveLength(3);
    const first = container.querySelector('[data-edge="t1>p1"] path')!;
    // t1 (col 0) right edge x=120, y=20  ->  p1 (col 1) left edge x=200, y=20
    expect(first.getAttribute('d')).toMatch(/^M120 20 C.* 200 20$/);
    expect(container.querySelector('svg.flow-edges')).toHaveAttribute('aria-hidden', 'true');
    expect(container.querySelector('[data-edge="t1>p1"] text')).toHaveTextContent('always');
    expect(container.querySelector('[data-edge="p1>c1"]')).toHaveClass('is-dashed');
    expect(container.querySelector('[data-edge="p1>c2"]')).toHaveClass('is-muted');
  });

  it('draws arrowheads with a marker per tone, with unique ids', () => {
    const { container } = wrap(cols());
    const markers = container.querySelectorAll('marker');
    expect(markers).toHaveLength(5);
    const id = markers[0]!.id;
    expect(id).not.toMatch(/[:]/);
    const bad = container.querySelector('[data-edge="t1>p1"] path')!;
    expect(bad.getAttribute('marker-end')).toMatch(/-bad\)$/);
  });

  it('announces where each node leads and what feeds it', () => {
    wrap(cols());
    const li = screen.getByText('On-call').closest('li')!;
    expect(li).toHaveTextContent('Leads to: Email and Syslog.');
    // the edge label travels with the name (it used to be dropped)
    expect(li).toHaveTextContent('Fed by: Critical incident (always).');
  });

  it('keeps edge labels in the grouped list and joins labelled or comma-containing names with semicolons', () => {
    const nodes: FlowNode[] = [
      { id: 't', label: 'Critical incident', column: 0 },
      { id: 'a', label: 'On-call', column: 1 },
      { id: 'b', label: 'Daily digest', column: 1 },
      { id: 'c', label: 'On-call, immediately', column: 1 },
      { id: 'd', label: 'Email', column: 1 },
    ];
    const edges: FlowEdge[] = [
      { from: 't', to: 'a', label: 'immediately' },
      { from: 't', to: 'b', label: 'always' },
      { from: 'a', to: 'd' },
      { from: 'b', to: 'd' },
      { from: 'a', to: 'c' },
      { from: 'b', to: 'c' },
    ];
    wrap(<FlowDiagram layout="columns" label="Routing" nodes={nodes} edges={edges} narrowBelow={5000} />);
    expect(screen.getByText('→ sends to On-call (immediately); Daily digest (always)')).toBeInTheDocument();
    // no labels, but a name with a comma: not "On-call, immediately and Email"
    expect(screen.getAllByText('→ sends to Email; On-call, immediately')).toHaveLength(2);
  });

  it('says the same in the screen-reader text of the graph', () => {
    const nodes: FlowNode[] = [
      { id: 't', label: 'Critical', column: 0 },
      { id: 'a', label: 'On-call', column: 1 },
      { id: 'b', label: 'Daily digest', column: 1 },
      { id: 'c', label: 'Pager, night', column: 2 },
      { id: 'd', label: 'Email', column: 2 },
    ];
    const edges: FlowEdge[] = [
      { from: 't', to: 'a', label: 'immediately' },
      { from: 't', to: 'b', label: 'always' },
      { from: 'a', to: 'c' },
      { from: 'a', to: 'd' },
    ];
    wrap(<FlowDiagram layout="columns" label="Routing" nodes={nodes} edges={edges} />);
    expect(screen.getByText('Critical').closest('li')).toHaveTextContent('Leads to: On-call (immediately); Daily digest (always).');
    expect(screen.getByText('On-call').closest('li')).toHaveTextContent('Leads to: Pager, night; Email.');
  });

  it('lays out columns of at most --flow-col-max with a gap that grows: the grid is sized by variables, not 1fr', () => {
    const { container } = wrap(cols());
    const grid = container.querySelector('.flow-cols') as HTMLElement;
    expect(grid.style.gridTemplateColumns).toBe('repeat(3, minmax(0, var(--flow-col-max)))');
    expect(grid.style.getPropertyValue('--cols')).toBe('3');
    expect(grid.style.getPropertyValue('--gaps')).toBe('2');
  });

  it('a highlighted muted edge is hot (the stylesheet makes hot edges opaque)', () => {
    const { container } = wrap(cols());
    fireEvent.mouseEnter(screen.getByText('On-call').closest('li')!);
    expect(container.querySelector('[data-edge="p1>c2"]')).toHaveClass('is-muted', 'is-hot');
  });

  it('left-aligns on request', () => {
    const { container } = wrap(cols({ align: 'start' }));
    expect(container.querySelector('.flow')).toHaveClass('is-start');
  });

  it('marks a node without edges as not connected (visibly and for assistive technology)', () => {
    wrap(cols());
    const li = screen.getByText('Agent offline').closest('li')!;
    expect(li).toHaveAttribute('aria-description', 'Not connected to anything');
    expect(within(li).getByText('not connected')).toBeInTheDocument();
    expect(li).toHaveTextContent('Not connected to anything.');
    expect(screen.getByText('On-call').closest('li')).not.toHaveAttribute('aria-description');
  });

  it('highlights a hovered node: its edges and neighbours stay, the rest dims', () => {
    const { container } = wrap(cols());
    const li = (t: string) => screen.getByText(t).closest('li')!;
    fireEvent.mouseEnter(li('On-call'));
    expect(container.querySelector('[data-edge="t1>p1"]')).toHaveClass('is-hot');
    expect(container.querySelector('[data-edge="p1>c2"]')).toHaveClass('is-hot');
    expect(li('Critical incident')).not.toHaveClass('is-dim');
    expect(li('Agent offline')).toHaveClass('is-dim');
    fireEvent.mouseLeave(li('On-call'));
    expect(container.querySelector('.is-dim')).toBeNull();
    expect(container.querySelector('.is-hot')).toBeNull();
  });

  it('highlights on keyboard focus too, and clears when focus leaves', () => {
    const { container } = wrap(cols());
    const link = screen.getByRole('link', { name: /Email/ });
    act(() => link.focus());
    expect(container.querySelector('[data-edge="p1>c1"]')).toHaveClass('is-hot');
    expect(screen.getByText('Syslog').closest('li')).toHaveClass('is-dim');
    act(() => link.blur());
    expect(container.querySelector('.is-hot')).toBeNull();
  });

  it('makes nodes without a link reachable by keyboard', () => {
    wrap(cols());
    expect(screen.getByText('On-call').closest('.flow-node')).toHaveAttribute('tabindex', '0');
  });

  it('recomputes on a resize of the container', () => {
    const { container } = wrap(cols());
    const before = container.querySelector('[data-edge="t1>p1"] path')!.getAttribute('d');
    vi.mocked(HTMLElement.prototype.getBoundingClientRect).mockImplementation(function (this: HTMLElement) {
      const base = { top: 0, bottom: 0, width: 100, height: 40, x: 0, y: 0, toJSON: () => ({}) };
      return this.classList.contains('flow-node')
        ? ({ ...base, left: 50, right: 150 } as DOMRect)
        : ({ ...base, left: 0, right: 300 } as DOMRect);
    });
    layout.setWidth(1100);
    expect(container.querySelector('[data-edge="t1>p1"] path')!.getAttribute('d')).not.toBe(before);
  });

  it('scrolls inside itself beyond maxHeight and makes the scroller focusable only then', () => {
    const { container } = wrap(cols({ maxHeight: 300 }));
    const sc = container.querySelector('.flow-scroll') as HTMLElement;
    expect(sc.style.maxHeight).toBe('300px');
    expect(sc).not.toHaveAttribute('tabindex');
  });

  it('survives 30 nodes per column', () => {
    const nodes: FlowNode[] = [];
    const edges: FlowEdge[] = [];
    for (let i = 0; i < 30; i++) {
      nodes.push({ id: `a${i}`, label: `A${i}`, column: 0 }, { id: `b${i}`, label: `B${i}`, column: 1 });
      edges.push({ from: `a${i}`, to: `b${i}` });
    }
    const { container } = wrap(<FlowDiagram layout="columns" label="big" nodes={nodes} edges={edges} />);
    expect(container.querySelectorAll('.flow-edge')).toHaveLength(30);
    expect(screen.getAllByRole('listitem')).toHaveLength(60);
  });

  it('falls back to a grouped list when the container is narrower than 560 px', () => {
    const { container } = wrap(cols());
    layout.setWidth(420);
    expect(container.querySelector('svg.flow-edges')).toBeNull();
    expect(screen.getByRole('group', { name: 'Routing' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Policy' })).toBeInTheDocument();
    expect(screen.getByText('→ sends to Email and Syslog')).toBeInTheDocument();
    expect(screen.getAllByText('← receives from On-call')).toHaveLength(2);
    expect(screen.getByText('Not connected to anything', { selector: 'p' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Email/ })).toBeInTheDocument();
    layout.setWidth(900);
    expect(container.querySelector('svg.flow-edges')).not.toBeNull();
  });

  it('honours a custom narrowBelow', () => {
    const { container } = wrap(cols({ narrowBelow: 1300 }));
    expect(container.querySelector('svg.flow-edges')).toBeNull();
  });

  it('lists a node with only incoming edges as "receives from"', () => {
    wrap(cols({ narrowBelow: 5000 }));
    expect(screen.getAllByText('← receives from On-call')).toHaveLength(2);
  });
});
