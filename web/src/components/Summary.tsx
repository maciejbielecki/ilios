// Summary: one plain-language sentence (or two) at the top of a page that says what the numbers mean:
// "3 incidents need a decision; everything else is quiet." It is not an alert: nothing is announced.
// `ui.tsx` has `.banner` blocks (errors/notices, no icon, margin-bottom) and `EmptyState`/`InlineError`;
// none is a calm lead line, so this is new. It reuses the banner tone colours.
//
//   <Summary tone="warn" icon={ShieldAlert} actions={<Link className="btn btn-sm" to="/incidents">Review</Link>}>
//     <strong>3 incidents</strong> are waiting for a decision. Nothing else needs you.
//   </Summary>
//
// The tone is also spoken ("Needs attention: …"), never colour alone. Every tone has an icon: the neutral one
// gets a quiet info icon by default. Layout: the icon sits on the first text line; the text is at most 110ch
// wide and the actions follow it directly (on a very wide screen they are not parked 3000 px away at the right
// edge); when the container is narrow the actions wrap below the text, aligned with the text, not the icon.

import type { ReactNode } from 'react';
import { Info, type LucideIcon } from 'lucide-react';
import { cx } from './ui';
import { TONE_WORD, ToneGlyph, type Tone } from './diagramShared';

export interface SummaryProps {
  tone?: Tone;
  /** Leading icon; defaults to the tone's status glyph (info icon for neutral). */
  icon?: LucideIcon;
  /** Buttons / links next to the text (wrap below it on a narrow container). */
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function Summary({ tone = 'neutral', icon, actions, children, className }: SummaryProps) {
  const word = TONE_WORD[tone];
  const Icon = icon ?? (tone === 'neutral' ? Info : undefined);
  return (
    <div className={cx('summary', `tone-${tone}`, className)}>
      <span className="summary-icon" aria-hidden>
        {Icon ? <Icon size={18} /> : <ToneGlyph tone={tone} size={14} />}
      </span>
      <div className="summary-body">
        <p className="summary-text">
          {word ? <span className="sr-only">{word}: </span> : null}
          {children}
        </p>
        {actions ? <div className="summary-actions">{actions}</div> : null}
      </div>
    </div>
  );
}
