// TreeDiagram: a hierarchy with connector lines (process trees, system → agents → modules).
//
//   <TreeDiagram
//     label="Process tree"
//     nodes={[
//       { id: 'sshd', label: 'sshd', meta: 'pid 811', icon: Terminal, children: [
//         { id: 'bash', label: 'bash', meta: 'pid 4021', tone: 'warn', highlight: true, badge: 'suspicious', to: '/processes?pid=4021',
//           children: [{ id: 'curl', label: 'curl', meta: 'pid 4030' }] },
//       ] },
//     ]}
//     maxChildren={12}    // "Show N more" after 12 siblings
//     maxDepth={6}        // "Show N deeper" below level 6
//   />
//
// Semantics: `role="tree"` with flat `treeitem`s carrying aria-level / aria-setsize / aria-posinset (valid
// without nested groups, and what lets the connector lines be plain CSS on each row). One tab stop (roving
// tabindex). Keys: ↑ ↓ move, → opens a branch or enters it, ← closes it or goes to the parent, Home / End,
// Enter follows the node's link (or toggles a branch without one), Space toggles. The node the page is
// about (`highlight`) is `aria-current`, is marked, and its ancestors start expanded.
// `highlight` means "the one item you are looking at" (the process of this incident, the agent of this page):
// it sets aria-current and announces "This is the item you are looking at.". It is NOT a way to flag problems:
// use `tone` ('bad' / 'warn') and `badge` for those. If several nodes set it, only the first one in tree order is
// highlighted and announced (a console warning in development builds).
// Roots are level 1. By default levels below `defaultOpenDepth` start open.
// A tone is spoken only when it means something: ok / warn / bad. `off` and `neutral` (and no tone) announce
// nothing; `announceState` overrides that per node.
// A row is always one line (28 px): a long label or `meta` is cut with an ellipsis and its full text is the
// element's `title`; the screen-reader name is the full text either way.

import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Link, useNavigate } from 'react-router';
import { ChevronRight, type LucideIcon } from 'lucide-react';
import { cx } from './ui';
import { TONE_WORD, ToneGlyph, type Tone } from './diagramShared';
import { t, tn } from '../i18n';

export interface TreeNode {
  id: string;
  label: string;
  meta?: string;
  icon?: LucideIcon;
  tone?: Tone;
  /** Makes the label a link (Enter on the row follows it). */
  to?: string;
  children?: readonly TreeNode[];
  /** The node the page is about. Its ancestors start expanded. */
  highlight?: boolean;
  badge?: string | number;
  /**
   * Whether the tone is spoken ("State: Problem."). Default: ok / warn / bad are, `off` and `neutral` are not (a
   * placeholder row such as "parent not in view" is dimmed with `off`, it has no state to announce). `true` also
   * speaks `off`; `false` is silent for every tone (the glyph stays as a visual cue).
   */
  announceState?: boolean;
}

export interface TreeDiagramProps {
  nodes: readonly TreeNode[];
  /** Accessible name of the tree. */
  label: string;
  /** Show at most this many siblings, then a "Show N more" row (default 12). */
  maxChildren?: number;
  /** Levels (roots = 1) shown before a "Show N deeper" row (default 8). */
  maxDepth?: number;
  /** Levels (roots = 1) that start expanded: 2 = roots open, their children closed (default 2). */
  defaultOpenDepth?: number;
  className?: string;
}

type Row =
  | {
      kind: 'node';
      key: string;
      node: TreeNode;
      level: number;
      parent: string | null;
      pos: number;
      size: number;
      guides: boolean[];
      last: boolean;
      expandable: boolean;
      expanded: boolean;
    }
  | { kind: 'more'; key: string; level: number; parent: string | null; guides: boolean[]; count: number; reveal: 'siblings' | 'depth'; target: string; firstChild: string };

/** The first child of its parent: its vertical connector starts at the bottom edge of the parent's chevron. */
function isFirstChild(r: Row): boolean {
  return r.kind === 'node' ? r.pos === 1 : r.reveal === 'depth';
}

function countHighlights(nodes: readonly TreeNode[]): number {
  return nodes.reduce((s, n) => s + (n.highlight ? 1 : 0) + countHighlights(n.children ?? []), 0);
}

function countAll(n: TreeNode): number {
  return (n.children ?? []).reduce((s, c) => s + 1 + countAll(c), 0);
}

function ancestorsOfHighlight(nodes: readonly TreeNode[]): Set<string> {
  const out = new Set<string>();
  const walk = (n: TreeNode): boolean => {
    let found = !!n.highlight;
    for (const c of n.children ?? []) if (walk(c)) found = true;
    if (found && (n.children?.length ?? 0) > 0) out.add(n.id);
    return found;
  };
  nodes.forEach(walk);
  return out;
}

export function TreeDiagram({ nodes, label, maxChildren = 12, maxDepth = 8, defaultOpenDepth = 2, className }: TreeDiagramProps) {
  const navigate = useNavigate();
  const [toggled, setToggled] = useState<Record<string, boolean>>({});
  const [allSiblings, setAllSiblings] = useState<ReadonlySet<string>>(new Set());
  const [deeper, setDeeper] = useState<ReadonlySet<string>>(new Set());
  const [focusKey, setFocusKey] = useState<string | null>(null);
  const rowEls = useRef(new Map<string, HTMLElement>());
  const pendingFocus = useRef<string | null>(null);
  const forced = useMemo(() => ancestorsOfHighlight(nodes), [nodes]);

  const rows = useMemo(() => {
    const out: Row[] = [];
    const isOpen = (n: TreeNode, level: number) => toggled[n.id] ?? (forced.has(n.id) || level < defaultOpenDepth);
    const walk = (list: readonly TreeNode[], level: number, parent: string | null, guides: boolean[], parentId: string, unlocked: boolean) => {
      const shown = allSiblings.has(parentId) ? list : list.slice(0, maxChildren);
      const rest = list.length - shown.length;
      shown.forEach((n, i) => {
        const last = i === shown.length - 1 && rest === 0;
        const kids = n.children ?? [];
        const expanded = kids.length > 0 && isOpen(n, level);
        out.push({ kind: 'node', key: `n:${n.id}`, node: n, level, parent, pos: i + 1, size: list.length, guides, last, expandable: kids.length > 0, expanded });
        if (!expanded) return;
        const childGuides = level === 1 ? [] : [...guides, !last];
        if (level >= maxDepth && !unlocked && !deeper.has(n.id)) {
          out.push({ kind: 'more', key: `d:${n.id}`, level: level + 1, parent: `n:${n.id}`, guides: childGuides, count: kids.reduce((s, c) => s + 1 + countAll(c), 0), reveal: 'depth', target: n.id, firstChild: `n:${kids[0]!.id}` });
        } else {
          walk(kids, level + 1, `n:${n.id}`, childGuides, n.id, unlocked || deeper.has(n.id));
        }
      });
      if (rest > 0) {
        out.push({ kind: 'more', key: `m:${parentId}`, level, parent, guides, count: rest, reveal: 'siblings', target: parentId, firstChild: `n:${list[maxChildren]!.id}` });
      }
    };
    walk(nodes, 1, null, [], '', false);
    return out;
  }, [nodes, toggled, allSiblings, deeper, forced, maxChildren, maxDepth, defaultOpenDepth]);

  const highlightKey = rows.find((r) => r.kind === 'node' && r.node.highlight)?.key;
  const highlighted = useMemo(() => countHighlights(nodes), [nodes]);
  useEffect(() => {
    if (highlighted > 1 && import.meta.env.DEV) {
      console.warn(`TreeDiagram "${label}": ${highlighted} nodes set \`highlight\`; only the first is highlighted. Use tone + badge to flag problems.`);
    }
  }, [highlighted, label]);
  const tabKey = focusKey && rows.some((r) => r.key === focusKey) ? focusKey : (highlightKey ?? rows[0]?.key ?? null);

  // Keyboard moves focus after the state that makes the target row visible has rendered.
  useEffect(() => {
    const key = pendingFocus.current;
    if (!key) return;
    pendingFocus.current = null;
    rowEls.current.get(key)?.focus();
  });

  function focusRow(key: string) {
    pendingFocus.current = key;
    setFocusKey(key);
    rowEls.current.get(key)?.focus();
  }

  function activateMore(r: Extract<Row, { kind: 'more' }>) {
    if (r.reveal === 'siblings') setAllSiblings((s) => new Set(s).add(r.target));
    else setDeeper((s) => new Set(s).add(r.target));
    focusRow(r.firstChild);
  }

  function setOpen(id: string, open: boolean) {
    setToggled((entry) => ({ ...entry, [id]: open }));
  }

  function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-key]');
    if (!el || e.altKey || e.ctrlKey || e.metaKey) return;
    const i = rows.findIndex((r) => r.key === el.dataset.key);
    const row = rows[i];
    if (!row) return;
    const go = (idx: number) => {
      const entry = rows[Math.max(0, Math.min(rows.length - 1, idx))];
      if (entry) focusRow(entry.key);
    };
    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault();
        go(i + 1);
        break;
      case 'ArrowUp':
        e.preventDefault();
        go(i - 1);
        break;
      case 'Home':
        e.preventDefault();
        go(0);
        break;
      case 'End':
        e.preventDefault();
        go(rows.length - 1);
        break;
      case 'ArrowRight':
        if (row.kind !== 'node' || !row.expandable) break;
        e.preventDefault();
        if (!row.expanded) setOpen(row.node.id, true);
        else go(i + 1);
        break;
      case 'ArrowLeft':
        e.preventDefault();
        if (row.kind === 'node' && row.expanded) setOpen(row.node.id, false);
        else if (row.parent) focusRow(row.parent);
        break;
      case 'Enter':
        e.preventDefault();
        if (row.kind === 'more') activateMore(row);
        else if (row.node.to) navigate(row.node.to);
        else if (row.expandable) setOpen(row.node.id, !row.expanded);
        break;
      case ' ':
        e.preventDefault();
        if (row.kind === 'more') activateMore(row);
        else if (row.expandable) setOpen(row.node.id, !row.expanded);
        break;
      default:
    }
  }

  return (
    <div className={cx('tree', className)} role="tree" aria-label={label} onKeyDown={onKeyDown}>
      {rows.map((r) => {
        const common = {
          'data-key': r.key,
          role: 'treeitem' as const,
          tabIndex: r.key === tabKey ? 0 : -1,
          'aria-level': r.level,
          ref: (el: HTMLDivElement | null) => {
            if (el) rowEls.current.set(r.key, el);
            else rowEls.current.delete(r.key);
          },
          onFocus: () => setFocusKey(r.key),
        };
        const lines = (
          <>
            {r.guides.map((g, gi) => (
              <span key={gi} className={cx('tree-guide', g && 'cont')} aria-hidden />
            ))}
            {r.level > 1 ? <span className={cx('tree-elbow', (r.kind === 'more' || r.last) && 'last', isFirstChild(r) && 'first')} aria-hidden /> : null}
          </>
        );
        if (r.kind === 'more') {
          return (
            <div key={r.key} {...common} className="tree-row tree-more" onClick={() => activateMore(r)}>
              {lines}
              <span className="tree-chev" aria-hidden />
              <span className="tree-more-text">{r.reveal === 'siblings' ? t('Show {count} more', { count: r.count }) : t('Show {count} deeper', { count: r.count })}</span>
            </div>
          );
        }
        const n = r.node;
        const Icon = n.icon;
        const spoken = n.announceState ?? (n.tone === 'ok' || n.tone === 'warn' || n.tone === 'bad');
        const tone = n.tone && spoken ? TONE_WORD[n.tone] : '';
        const isCurrent = !!n.highlight && r.key === highlightKey;
        return (
          <div
            key={r.key}
            {...common}
            className={cx('tree-row', isCurrent && 'is-highlight', n.tone && `tone-${n.tone}`)}
            aria-setsize={r.size}
            aria-posinset={r.pos}
            aria-expanded={r.expandable ? r.expanded : undefined}
            aria-current={isCurrent ? 'true' : undefined}
          >
            {lines}
            <span
              className={cx('tree-chev', r.expandable && 'has-kids', r.expanded && 'open')}
              aria-hidden
              onClick={
                r.expandable
                  ? (e) => {
                      e.stopPropagation();
                      setOpen(n.id, !r.expanded);
                      setFocusKey(r.key);
                    }
                  : undefined
              }
            >
              {r.expandable ? <ChevronRight size={14} /> : null}
            </span>
            {Icon ? <Icon size={14} className="tree-icon" aria-hidden /> : null}
            {n.to ? (
              <Link to={n.to} className="tree-label" tabIndex={-1} title={n.label}>
                {n.label}
              </Link>
            ) : (
              <span className="tree-label" title={n.label}>
                {n.label}
              </span>
            )}
            {n.meta ? (
              <span className="tree-meta" title={n.meta}>
                {n.meta}
              </span>
            ) : null}
            {n.badge !== undefined ? <span className="tree-badge">{n.badge}</span> : null}
            <ToneGlyph tone={n.tone} />
            <span className="sr-only">
              {[
                '',
                tone && t('State: {state}.', { state: tone }),
                isCurrent && t('This is the item you are looking at.'),
                r.expandable && tn(n.children!.length, '{n} child.', '{n} children.'),
              ].filter((part) => part === '' || part).join(' ')}
            </span>
          </div>
        );
      })}
    </div>
  );
}
