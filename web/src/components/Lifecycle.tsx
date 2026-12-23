// Lifecycle: a stepper that shows where something is in its life (an incident, an approval, an enrolment).
//
//   <Lifecycle
//     label="Incident progress"
//     steps={[
//       { id: 'detected', label: 'Detected', state: 'done', caption: 'by rule R-17, 09:12' },
//       { id: 'triage', label: 'Triage', state: 'current', caption: 'unassigned',
//         next: <>Someone has to look at this. <Button size="sm">Assign to me</Button></> },
//       { id: 'contain', label: 'Contain', state: 'upcoming' },
//       { id: 'closed', label: 'Closed', state: 'upcoming' },
//     ]}
//   />
//
// Horizontal while the container has room (≈132 px per step), a vertical list below that (measured on the
// component's own box, not the viewport). A horizontal step is at most 240 px wide: a wider container leaves the
// strip at n × 240 px, left-aligned under the page header whose text starts at the same edge (`align="center"`
// centres it instead). `next` is shown for the `current` step and for a `failed` one (what to do now, with its
// buttons; when a failed and a current step both have one, the failed step's is shown): under the row when horizontal, with a caret pointing at that step's marker; inside the step when
// vertical. The current marker is filled (upcoming ones are hollow rings), so the state is not only a colour.
// Accessibility: an ordered list; the current step is `aria-current="step"`; every step announces its state
// in words (Done / Current step / Upcoming / Skipped / Failed), so colour and glyph are never the only cue.

import { useRef, type CSSProperties, type ReactNode } from 'react';
import { Check, Minus, X } from 'lucide-react';
import { useNarrow } from '../lib/useElementWidth';
import { cx } from './ui';
import { t } from '../i18n';

export type LifecycleState = 'done' | 'current' | 'upcoming' | 'skipped' | 'failed';

export interface LifecycleStep {
  id: string;
  label: string;
  state: LifecycleState;
  /** One line: who / when / what. */
  caption?: string;
  /** For `current` (and `failed`): a sentence saying what to do now, plus its action buttons. */
  next?: ReactNode;
}

export interface LifecycleProps {
  steps: readonly LifecycleStep[];
  /** Accessible name of the list. */
  label: string;
  /** Where the strip sits when the container is wider than n × 240 px (default `'start'`). */
  align?: 'start' | 'center';
  className?: string;
}

const STATE_WORD: Record<LifecycleState, string> = {
  done: t('Done'),
  current: t('Current step'),
  upcoming: t('Upcoming'),
  skipped: t('Skipped'),
  failed: t('Failed'),
};

const STEP_MIN = 132; // px a step needs; the CSS cap per step (--lc-step-max) is 240

function Marker({ state, index }: { state: LifecycleState; index: number }) {
  return (
    <span className={cx('lc-marker', `is-${state}`)} aria-hidden>
      {state === 'done' ? <Check size={13} strokeWidth={3} /> : state === 'failed' ? <X size={13} strokeWidth={3} /> : state === 'skipped' ? <Minus size={13} strokeWidth={3} /> : index + 1}
    </span>
  );
}

export function Lifecycle({ steps, label, align = 'start', className }: LifecycleProps) {
  const ref = useRef<HTMLDivElement>(null);
  const vertical = useNarrow(ref, steps.length * STEP_MIN);
  // a failed step's `next` wins over the current step's: it is what has to be dealt with first (and the caret points at it)
  const withNext = steps.find((s) => s.next && s.state === 'failed') ?? steps.find((s) => s.next && s.state === 'current');
  const nextClass = (s: LifecycleStep) => cx('lc-next', s.state === 'failed' && 'is-failed');
  // The steps share the strip equally (flex 1 1 0), so step i starts at i / n of its width: the caret of the
  // `next` block is placed from that (see .lc-next::before), no measuring needed.
  const strip = { '--lc-n': steps.length, '--lc-i': Math.max(0, withNext ? steps.indexOf(withNext) : 0) } as CSSProperties;
  return (
    <div className={cx('lc', vertical && 'is-vertical', align === 'center' && 'is-center', className)} ref={ref}>
      <div className="lc-strip" style={strip}>
        <ol role="list" aria-label={label} className="lc-steps">
          {steps.map((s, i) => (
            <li key={s.id} className={cx('lc-step', `is-${s.state}`)} aria-current={s.state === 'current' ? 'step' : undefined}>
              <Marker state={s.state} index={i} />
              <div className="lc-text">
                <span className="lc-label">{s.label}</span>
                <span className="sr-only"> {STATE_WORD[s.state]}.</span>
                {s.caption ? <span className="lc-caption">{s.caption}</span> : null}
                {vertical && s === withNext ? <div className={cx(nextClass(s), 'lc-next-inline')}>{s.next}</div> : null}
              </div>
            </li>
          ))}
        </ol>
        {!vertical && withNext ? (
          <div className={nextClass(withNext)} role="group" aria-label={t('What to do now: {label}', { label: withNext.label })}>
            {withNext.next}
          </div>
        ) : null}
      </div>
    </div>
  );
}
