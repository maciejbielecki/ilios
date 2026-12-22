// PageGuide: the "How this works" block that lets a new user understand a page without the documentation.
// First visit: expanded, with a "Got it" button. Afterwards it is collapsed and the page shows a small
// "How this works" button (PageGuideTrigger, usually in the page header actions) that opens it again.
// Block and trigger share state through `usePageGuide(id)`, persisted in localStorage as `ilios.guide.<id>`.
//
//   const GUIDE = 'incidents';
//   <PageHeader title="Incidents" actions={<PageGuideTrigger id={GUIDE} />} />
//   <PageGuide id={GUIDE} title="How incidents work" steps={[
//     { title: 'Rules raise alerts', text: 'Each match is one alert.' },
//     { title: 'Alerts are grouped', text: 'Related alerts become one incident.' },
//   ]}>
//     Incidents are what you work on. <FlowDiagram label="…" nodes={…} />
//   </PageGuide>
//
//   resetPageGuides();   // a "Show the explanations again" control: every guide is expanded again
//
// Below 600 px of viewport the guide shows only its first paragraph (the first child) and a "Show more" button
// that reveals the rest (the other children, the steps, the picture); "Got it" is always there.
//
// "Got it" (or closing with the trigger) is remembered; opening it again with the trigger is for this visit
// only, so a user who dismissed a guide does not get it back on the next visit.

import { Children, useCallback, useId, useState, useSyncExternalStore, type ReactNode } from 'react';
import { CircleHelp } from 'lucide-react';
import { Button, cx } from './ui';
import { useMediaQuery } from '../lib/useMediaQuery';
import { t } from '../i18n';

const PREFIX = 'ilios.guide.';
const listeners = new Set<() => void>();
const memory = new Map<string, string>(); // used when localStorage is unavailable
const reopened = new Set<string>(); // opened again with the trigger, not persisted

function notify() {
  listeners.forEach((l) => l());
}

function readDismissed(id: string): boolean {
  try {
    return localStorage.getItem(PREFIX + id) === 'dismissed';
  } catch {
    return memory.get(id) === 'dismissed';
  }
}

function writeDismissed(id: string, dismissed: boolean) {
  try {
    if (dismissed) localStorage.setItem(PREFIX + id, 'dismissed');
    else localStorage.removeItem(PREFIX + id);
  } catch {
    if (dismissed) memory.set(id, 'dismissed');
    else memory.delete(id);
  }
}

/** Expand every guide again (and forget which ones were dismissed). */
export function resetPageGuides(): void {
  reopened.clear();
  memory.clear();
  try {
    const keys: string[] = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k?.startsWith(PREFIX)) keys.push(k);
    }
    keys.forEach((k) => localStorage.removeItem(k));
  } catch {
    // storage unavailable: the in-memory state is already cleared
  }
  notify();
}

export interface PageGuideState {
  /** Whether the block is shown now. */
  expanded: boolean;
  /** "Got it": collapse and remember it. */
  dismiss: () => void;
  /** Open it again (this visit only). */
  show: () => void;
  /** Collapse (remembered) when expanded, otherwise open (this visit only). */
  toggle: () => void;
}

export function usePageGuide(id: string): PageGuideState {
  const expanded = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      const onStorage = (e: StorageEvent) => {
        if (e.key === null || e.key.startsWith(PREFIX)) cb();
      };
      window.addEventListener('storage', onStorage);
      return () => {
        listeners.delete(cb);
        window.removeEventListener('storage', onStorage);
      };
    },
    () => !readDismissed(id) || reopened.has(id),
    () => true,
  );
  const dismiss = useCallback(() => {
    reopened.delete(id);
    writeDismissed(id, true);
    notify();
  }, [id]);
  const show = useCallback(() => {
    reopened.add(id);
    notify();
  }, [id]);
  const toggle = useCallback(() => {
    if (!readDismissed(id) || reopened.has(id)) dismiss();
    else show();
  }, [id, dismiss, show]);
  return { expanded, dismiss, show, toggle };
}

export interface PageGuideStep {
  title: string;
  text?: ReactNode;
}

export interface PageGuideProps {
  /** Storage key suffix: `ilios.guide.<id>`. Unique per page. */
  id: string;
  title: string;
  /** Two or three short sentences, usually followed by a small FlowDiagram. */
  children?: ReactNode;
  /** Optional numbered steps. */
  steps?: readonly PageGuideStep[];
  className?: string;
}

const blockId = (id: string) => `page-guide-${id}`;

export function PageGuide({ id, title, children, steps, className }: PageGuideProps) {
  const { expanded, dismiss } = usePageGuide(id);
  const titleId = useId();
  const moreId = useId();
  const small = useMediaQuery('(max-width: 599px)');
  const [more, setMore] = useState(false);
  const kids = Children.toArray(children);
  const hasSteps = !!steps && steps.length > 0;
  const collapsible = small && (kids.length > 1 || hasSteps);
  const stepsList = steps && steps.length > 0 ? (
    <ol className="page-guide-steps" role="list">
      {steps.map((s) => (
        <li key={s.title}>
          <strong>{s.title}</strong>
          {s.text ? <span> {s.text}</span> : null}
        </li>
      ))}
    </ol>
  ) : null;
  if (!expanded) return null;
  function gotIt() {
    dismiss();
    // the block is about to disappear: hand the focus to the trigger (or the main region) instead of <body>
    queueMicrotask(() => {
      const trigger = Array.from(document.querySelectorAll<HTMLElement>('[data-guide-trigger]')).find((el) => el.dataset.guideTrigger === id);
      const target = trigger ?? document.querySelector<HTMLElement>('main, [role="main"]');
      target?.focus();
    });
  }
  return (
    <section className={cx('page-guide', className)} id={blockId(id)} aria-labelledby={titleId}>
      <div className="page-guide-head">
        <CircleHelp size={16} aria-hidden className="page-guide-icon" />
        <h2 className="page-guide-title" id={titleId}>
          {title}
        </h2>
      </div>
      <div className="page-guide-body">
        {collapsible ? (
          <>
            {kids[0]}
            <button type="button" className="page-guide-more" aria-expanded={more} aria-controls={more ? moreId : undefined} onClick={() => setMore((m) => !m)}>
              {more ? t('Show less') : t('Show more')}
            </button>
            {more ? (
              <div id={moreId} className="page-guide-rest">
                {kids.slice(1)}
                {stepsList}
              </div>
            ) : null}
          </>
        ) : (
          <>
            {children}
            {stepsList}
          </>
        )}
      </div>
      <div className="page-guide-foot">
        <Button size="sm" variant="secondary" onClick={gotIt}>
          {t('Got it')}
        </Button>
      </div>
    </section>
  );
}

/** The small "How this works" button for the page header: toggles the guide with the same `id`. */
export function PageGuideTrigger({ id, label = t('How this works') }: { id: string; label?: string }) {
  const { expanded, toggle } = usePageGuide(id);
  return (
    <button type="button" className="btn btn-ghost btn-sm" aria-expanded={expanded} aria-controls={expanded ? blockId(id) : undefined} data-guide-trigger={id} onClick={toggle}>
      <CircleHelp size={14} aria-hidden />
      <span>{label}</span>
    </button>
  );
}
