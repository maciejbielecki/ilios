// Dates inside sentences. In English `lib/format` follows the browser's locale ("19.12.2026", "17 gru"), which is
// wrong inside an English sentence, so the sentences of these pages use a fixed form with the name of the month.

import { formatRelative } from '../../lib/format';
import { language, t } from '../../i18n';

const MONTH = new Intl.DateTimeFormat('en-US', { month: 'short' });

/** "20 Dec", or "20 Dec 2025" when it is not this year; in Polish "20 grudnia". */
export function sentenceDate(v: string | number | Date | null | undefined, now: number = Date.now()): string {
  const d = v instanceof Date ? v : new Date(v ?? NaN);
  if (Number.isNaN(d.getTime())) return t('an unknown date');
  const thisYear = d.getFullYear() === new Date(now).getFullYear();
  if (language() === 'pl') return new Intl.DateTimeFormat('pl-PL', { day: 'numeric', month: 'long', year: thisYear ? undefined : 'numeric' }).format(d);
  return `${d.getDate()} ${MONTH.format(d)}${thisYear ? '' : ` ${d.getFullYear()}`}`;
}

/** "5m ago", "3h ago", "4d ago"; older than two months: "20 Dec 2025". */
export function sentenceRelative(v: string | number | Date | null | undefined, now: number = Date.now()): string {
  if (v === null || v === undefined || v === '') return t('never');
  const d = v instanceof Date ? v : new Date(v);
  if (Number.isNaN(d.getTime())) return t('never');
  if (Math.abs(now - d.getTime()) >= 86400_000 * 60) return sentenceDate(d, now);
  return formatRelative(d, now);
}
