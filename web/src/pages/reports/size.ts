import { locale } from '../../i18n';

const oneDigit = new Intl.NumberFormat(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false });

/** Human size of a report body: `2156` → "2.2 KB". */
export function formatReportSize(n: number | null | undefined): string {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—';
  if (n < 1000) return `${n} B`;
  if (n < 1_000_000) return `${oneDigit.format(n / 1000)} KB`;
  return `${oneDigit.format(n / 1_000_000)} MB`;
}
