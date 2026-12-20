import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, useLocation } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { TreeDiagram, type TreeNode } from './TreeDiagram';

const TREE: TreeNode[] = [
  {
    id: 'sys', label: 'systemd', meta: 'pid 1', children: [
      { id: 'sshd', label: 'sshd', children: [
        { id: 'bash', label: 'bash', highlight: true, tone: 'warn', badge: 'suspicious', to: '/processes?pid=4021', children: [{ id: 'curl', label: 'curl' }] },
      ] },
      { id: 'cron', label: 'cron' },
    ],
  },
];

function Where() {
  const l = useLocation();
  return <output data-testid="where">{l.pathname + l.search}</output>;
}
const wrap = (ui: React.ReactElement) => render(<MemoryRouter><Where />{ui}</MemoryRouter>);
const item = (name: string | RegExp) => screen.getByRole('treeitem', { name });

describe('TreeDiagram', () => {
  it('is a labelled tree of treeitems with level, size and position', () => {
    wrap(<TreeDiagram label="Process tree" nodes={TREE} />);
    expect(screen.getByRole('tree', { name: 'Process tree' })).toBeInTheDocument();
    const sys = item(/^systemd/);
    expect(sys).toHaveAttribute('aria-level', '1');
    expect(sys).toHaveAttribute('aria-expanded', 'true');
    const cron = item(/^cron/);
    expect(cron).toHaveAttribute('aria-level', '2');
    expect(cron).toHaveAttribute('aria-posinset', '2');
    expect(cron).toHaveAttribute('aria-setsize', '2');
    expect(cron).not.toHaveAttribute('aria-expanded');
  });

  it('opens the ancestors of the highlighted node and marks it', () => {
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    const bash = item(/^bash/);
    expect(bash).toHaveAttribute('aria-current', 'true');
    expect(bash).toHaveTextContent('This is the item you are looking at.');
    expect(bash).toHaveTextContent('State: Needs attention.');
    expect(bash).toHaveTextContent('suspicious');
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'true');
  });

  it('keeps branches closed by default below defaultOpenDepth', () => {
    const plain: TreeNode[] = [{ id: 'a', label: 'a', children: [{ id: 'b', label: 'b', children: [{ id: 'c', label: 'c' }] }] }];
    wrap(<TreeDiagram label="t" nodes={plain} />);
    expect(item(/^b/)).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('treeitem', { name: /^c/ })).toBeNull();
  });

  it('has one tab stop (the highlighted row) and moves with the arrow keys', async () => {
    const user = userEvent.setup();
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    const stops = screen.getAllByRole('treeitem').filter((e) => e.getAttribute('tabindex') === '0');
    expect(stops).toHaveLength(1);
    expect(stops[0]).toBe(item(/^bash/));
    await user.tab();
    expect(item(/^bash/)).toHaveFocus();
    await user.keyboard('{ArrowDown}');
    expect(item(/^curl/)).toHaveFocus();
    await user.keyboard('{ArrowDown}');
    expect(item(/^cron/)).toHaveFocus();
    await user.keyboard('{ArrowUp}{ArrowUp}');
    expect(item(/^bash/)).toHaveFocus();
    await user.keyboard('{Home}');
    expect(item(/^systemd/)).toHaveFocus();
    await user.keyboard('{End}');
    expect(item(/^cron/)).toHaveFocus();
  });

  it('collapses with ArrowLeft, goes to the parent, expands with ArrowRight and enters the first child', async () => {
    const user = userEvent.setup();
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    item(/^sshd/).focus();
    await user.keyboard('{ArrowLeft}');
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('treeitem', { name: /^bash/ })).toBeNull();
    await user.keyboard('{ArrowLeft}');
    expect(item(/^systemd/)).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(item(/^sshd/)).toHaveFocus(); // already open: moves to the first child
    await user.keyboard('{ArrowRight}');
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'true');
    await user.keyboard('{ArrowRight}');
    expect(item(/^bash/)).toHaveFocus();
  });

  it('Enter follows a node link, Enter / Space toggle a branch without one', async () => {
    const user = userEvent.setup();
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    item(/^sshd/).focus();
    await user.keyboard('{Enter}');
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'false');
    await user.keyboard(' ');
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'true');
    item(/^bash/).focus();
    await user.keyboard('{Enter}');
    expect(screen.getByTestId('where')).toHaveTextContent('/processes?pid=4021');
  });

  it('renders a node with `to` as a link out of the tab order', () => {
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    const link = within(item(/^bash/)).getByRole('link', { name: 'bash' });
    expect(link).toHaveAttribute('href', '/processes?pid=4021');
    expect(link).toHaveAttribute('tabindex', '-1');
  });

  it('toggles by clicking the chevron', async () => {
    const user = userEvent.setup();
    const { container } = wrap(<TreeDiagram label="t" nodes={TREE} />);
    const chev = within(item(/^sshd/)).getByText('', { selector: '.tree-chev' });
    expect(chev).toHaveClass('open');
    await user.click(chev);
    expect(item(/^sshd/)).toHaveAttribute('aria-expanded', 'false');
    expect(container.querySelectorAll('.tree-chev.open').length).toBe(1);
  });

  it('draws connectors: guides for continuing ancestors, an elbow per child, "last" on the final sibling', () => {
    const { container } = wrap(<TreeDiagram label="t" nodes={TREE} />);
    const rows = container.querySelectorAll('[role=treeitem]');
    const elbows = (r: Element) => r.querySelectorAll('.tree-elbow');
    expect(elbows(rows[0]!)).toHaveLength(0); // root
    expect(elbows(item(/^cron/))[0]).toHaveClass('last');
    expect(elbows(item(/^sshd/))[0]).not.toHaveClass('last');
    // bash: child of sshd (not last) -> one continuing guide at level 2, then its own last elbow
    const bash = item(/^bash/);
    expect(bash.querySelectorAll('.tree-guide.cont')).toHaveLength(1);
    expect(elbows(bash)[0]).toHaveClass('last');
  });

  describe('large trees', () => {
    const many: TreeNode[] = [{ id: 'r', label: 'root', children: Array.from({ length: 40 }, (_, i) => ({ id: `c${i}`, label: `child ${i}` })) }];

    it('caps siblings with "Show N more" and reveals the rest, moving focus to the first revealed row', async () => {
      const user = userEvent.setup();
      wrap(<TreeDiagram label="t" nodes={many} maxChildren={12} />);
      expect(screen.getAllByRole('treeitem')).toHaveLength(1 + 12 + 1);
      const more = item('Show 28 more');
      await user.click(more);
      expect(screen.getAllByRole('treeitem')).toHaveLength(41);
      expect(item('child 12')).toHaveFocus();
      expect(screen.queryByText(/Show \d+ more/)).toBeNull();
    });

    it('"Show more" works from the keyboard', async () => {
      const user = userEvent.setup();
      wrap(<TreeDiagram label="t" nodes={many} maxChildren={5} />);
      item('Show 35 more').focus();
      await user.keyboard('{Enter}');
      expect(screen.getAllByRole('treeitem')).toHaveLength(41);
    });

    it('stops at maxDepth with a "Show N deeper" row', async () => {
      const user = userEvent.setup();
      const deep: TreeNode[] = [{ id: 'a', label: 'a', children: [{ id: 'b', label: 'b', children: [{ id: 'c', label: 'c', children: [{ id: 'd', label: 'd' }, { id: 'e', label: 'e' }] }] }] }];
      wrap(<TreeDiagram label="t" nodes={deep} maxDepth={2} defaultOpenDepth={9} />);
      expect(screen.queryByRole('treeitem', { name: /^c/ })).toBeNull();
      await user.click(item('Show 3 deeper'));
      expect(item(/^c/)).toBeInTheDocument();
      expect(item('e')).toBeInTheDocument();
    });

    it('stays small for a few hundred nodes', () => {
      const big: TreeNode[] = [{ id: 'r', label: 'r', children: Array.from({ length: 40 }, (_, i) => ({ id: `a${i}`, label: `a${i}`, children: Array.from({ length: 8 }, (_, j) => ({ id: `a${i}-${j}`, label: `w${j}` })) })) }];
      wrap(<TreeDiagram label="t" nodes={big} />);
      expect(screen.getAllByRole('treeitem').length).toBeLessThan(30);
    });
  });

  it('keeps the full text of a long label and meta in title, one line each', () => {
    const long = 'curl http://203.0.113.9/a/very/long/path/that/never/ends/install-persistence.sh --output /tmp/x';
    wrap(<TreeDiagram label="t" nodes={[{ id: 'r', label: 'root', children: [{ id: 'l', label: long, meta: 'pid 4030 · uid 0 · /usr/bin/curl', badge: 'blocked' }] }]} />);
    const label = screen.getByText(long);
    expect(label).toHaveAttribute('title', long);
    expect(label).toHaveClass('tree-label');
    expect(screen.getByText('pid 4030 · uid 0 · /usr/bin/curl')).toHaveAttribute('title', 'pid 4030 · uid 0 · /usr/bin/curl');
    // the accessible name is still the whole text
    expect(item(new RegExp(`^${long.slice(0, 12)}`))).toHaveTextContent(long);
  });

  it('gives a linked label the title too', () => {
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    expect(screen.getByRole('link', { name: 'bash' })).toHaveAttribute('title', 'bash');
  });

  it('marks the first child of a parent, so its connector can start at the parent chevron', () => {
    const { container } = wrap(<TreeDiagram label="t" nodes={TREE} />);
    const elbow = (name: RegExp) => item(name).querySelector('.tree-elbow')!;
    expect(elbow(/^sshd/)).toHaveClass('first');
    expect(elbow(/^cron/)).not.toHaveClass('first');
    expect(elbow(/^cron/)).toHaveClass('last');
    expect(elbow(/^bash/)).toHaveClass('first', 'last');
    expect(container.querySelectorAll('.tree-row:not(.tree-more) .tree-elbow.first')).toHaveLength(3); // sshd, bash, curl
  });

  it('marks the "Show N more" row as a last, not a first, child', () => {
    const kids = Array.from({ length: 5 }, (_, i) => ({ id: `k${i}`, label: `kid${i}` }));
    const { container } = wrap(<TreeDiagram label="t" nodes={[{ id: 'r', label: 'root', children: kids }]} maxChildren={2} />);
    const more = container.querySelector('.tree-more .tree-elbow')!;
    expect(more).toHaveClass('last');
    expect(more).not.toHaveClass('first');
  });

  it('highlights and announces only the first `highlight` node, and warns in development', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const nodes: TreeNode[] = [
      { id: 'r', label: 'root', children: [
        { id: 'a', label: 'first', highlight: true, tone: 'bad', badge: 'blocked' },
        { id: 'b', label: 'second', highlight: true, tone: 'bad' },
        { id: 'c', label: 'third', highlight: true },
      ] },
    ];
    const { container } = wrap(<TreeDiagram label="Procs" nodes={nodes} />);
    expect(container.querySelectorAll('[aria-current]')).toHaveLength(1);
    expect(item(/^first/)).toHaveAttribute('aria-current', 'true');
    expect(item(/^second/)).not.toHaveAttribute('aria-current');
    expect(container.querySelectorAll('.is-highlight')).toHaveLength(1);
    expect(container.textContent!.match(/This is the item you are looking at/g)).toHaveLength(1);
    expect(item(/^second/)).toHaveTextContent('State: Problem.');
    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]![0]).toMatch(/3 nodes set `highlight`/);
    warn.mockRestore();
  });

  it('does not warn for a single highlight', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    wrap(<TreeDiagram label="t" nodes={TREE} />);
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it('announces a state only for tones that mean something (ok / warn / bad), unless the node says otherwise', () => {
    const nodes: TreeNode[] = [
      { id: 'r', label: 'root', children: [
        { id: 'p', label: 'parent not in view (svchost.exe)', meta: 'pid 712', tone: 'off', children: [{ id: 'x', label: 'x' }] },
        { id: 'n', label: 'plain' },
        { id: 'u', label: 'neutral one', tone: 'neutral' },
        { id: 'g', label: 'good one', tone: 'ok' },
        { id: 'o', label: 'really off', tone: 'off', announceState: true },
        { id: 's', label: 'silent bad', tone: 'bad', announceState: false },
      ] },
    ];
    wrap(<TreeDiagram label="t" nodes={nodes} />);
    expect(item(/^parent not in view/)).not.toHaveTextContent('State:');
    expect(item(/^parent not in view/)).toHaveTextContent('1 child.');
    expect(item(/^plain/)).not.toHaveTextContent('State:');
    expect(item(/^neutral one/)).not.toHaveTextContent('State:');
    expect(item(/^good one/)).toHaveTextContent('State: OK.');
    expect(item(/^really off/)).toHaveTextContent('State: Off.');
    expect(item(/^silent bad/)).not.toHaveTextContent('State:');
  });
});
