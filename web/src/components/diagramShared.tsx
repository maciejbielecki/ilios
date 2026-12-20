// Pieces shared by the diagram components (FlowDiagram, TreeDiagram, Lifecycle, Summary).

import { Check, Minus, TriangleAlert, X, type LucideIcon } from 'lucide-react';

/** Health of a thing a diagram shows. Always paired with a glyph and text, never colour alone. */
export type Tone = 'ok' | 'warn' | 'bad' | 'off' | 'neutral';

/** Spoken/visible word for a tone ('' for neutral: nothing to announce). */
export const TONE_WORD: Record<Tone, string> = {
  ok: 'OK',
  warn: 'Needs attention',
  bad: 'Problem',
  off: 'Off',
  neutral: '',
};

const TONE_ICON: Record<Exclude<Tone, 'neutral'>, LucideIcon> = {
  ok: Check,
  warn: TriangleAlert,
  bad: X,
  off: Minus,
};

/** The small status glyph for a tone (decorative: the word is announced separately). */
export function ToneGlyph({ tone, size = 12 }: { tone: Tone | undefined; size?: number }) {
  if (!tone || tone === 'neutral') return null;
  const Icon = TONE_ICON[tone];
  return (
    <span className={`tone-glyph tone-${tone}`} aria-hidden>
      <Icon size={size} strokeWidth={3} />
    </span>
  );
}

/** "A", "A and B", "A, B and C". (Also used by pages: its output is unchanged.) */
export function joinNames(names: readonly string[]): string {
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/**
 * Like `joinNames`, but safe for names that contain a comma ("On-call, immediately"): such a list would be
 * ambiguous, so the names are joined with semicolons: "On-call, immediately; Daily digest".
 * `semicolons` forces that form (the caller knows the entries carry labels in parentheses).
 */
export function joinList(names: readonly string[], semicolons = false): string {
  if (names.length > 1 && (semicolons || names.some((n) => n.includes(',')))) return names.join('; ');
  return joinNames(names);
}
