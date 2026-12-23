import { SEVERITIES, type Severity } from '../api/types';
import { t, tc } from '../i18n';

/** Normalize a severity from the API (string, alias or 0..4 number). */
export function normalizeSeverity(v: unknown): Severity {
  if (typeof v === 'number' && Number.isFinite(v)) {
    const i = Math.max(0, Math.min(4, Math.round(v)));
    return SEVERITIES[i] as Severity;
  }
  if (typeof v === 'string') {
    const s = v.trim().toLowerCase();
    if ((SEVERITIES as readonly string[]).includes(s)) return s as Severity;
    if (s === 'informational') return 'info';
    if (s === 'moderate') return 'medium';
    if (/^\d$/.test(s)) return normalizeSeverity(Number(s));
  }
  return 'info';
}

export function severityRank(v: unknown): number {
  return SEVERITIES.indexOf(normalizeSeverity(v));
}

export const SEVERITY_LABEL: Record<Severity, string> = {
  info: t('Info'),
  low: t('Low'),
  medium: t('Medium'),
  high: t('High'),
  critical: t('Critical'),
};

/** Short code shown inside dense badges, e.g. `CRIT`. Distinct text for every level. */
export const SEVERITY_CODE: Record<Severity, string> = {
  info: 'INFO',
  low: tc('short', 'LOW'),
  medium: tc('short', 'MED'),
  high: tc('short', 'HIGH'),
  critical: tc('short', 'CRIT'),
};

export function severityLabel(v: unknown): string {
  return SEVERITY_LABEL[normalizeSeverity(v)];
}

/** Compare for sorting: higher severity first when `desc`. */
export function compareSeverity(a: unknown, b: unknown): number {
  return severityRank(a) - severityRank(b);
}

/** Severities at or above `min`. */
export function severitiesAtLeast(min: unknown): Severity[] {
  return SEVERITIES.slice(severityRank(min)) as Severity[];
}
