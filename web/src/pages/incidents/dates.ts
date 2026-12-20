// Dates inside English sentences. `lib/format` formats with the browser's locale ("19.12.2026", "17 gru"),
// which is wrong inside an English sentence, so sentences built by these pages use fixed English names.

import { formatRelative } from '../../lib/format';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** "20 Dec", or "20 Dec 2025" when it is not this year. */
export function dateEn(v: string | number | Date | null | undefined, now: number = Date.now()): string {
  const d = v instanceof Date ? v : new Date(v ?? NaN);
  if (Number.isNaN(d.getTime())) return 'an unknown date';
  const year = d.getFullYear() === new Date(now).getFullYear() ? '' : ` ${d.getFullYear()}`;
  return `${d.getDate()} ${MONTHS[d.getMonth()]}${year}`;
}

/** "5m ago", "3h ago", "4d ago"; older than two months: "20 Dec 2025". */
export function relativeEn(v: string | number | Date | null | undefined, now: number = Date.now()): string {
  if (v === null || v === undefined || v === '') return 'never';
  const d = v instanceof Date ? v : new Date(v);
  if (Number.isNaN(d.getTime())) return 'never';
  if (Math.abs(now - d.getTime()) >= 86400_000 * 60) return dateEn(d, now);
  return formatRelative(d, now);
}
