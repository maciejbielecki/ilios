// Formatting helpers. Timestamps from the API are RFC 3339 UTC; the UI shows
// local time with the full ISO value available as a tooltip.

import { language, locale, t, tid, tn } from '../i18n';

const dtf = new Intl.DateTimeFormat(locale(), {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
});
const tf = new Intl.DateTimeFormat(locale(), { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const shortDf = new Intl.DateTimeFormat(locale(), { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
const nf = new Intl.NumberFormat(locale());
const nf1 = new Intl.NumberFormat(locale(), { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false });
// Compact numbers are axis labels: "2.4M" / "600K", in Polish "2,4 mln" / "600 tys." (`charts.tsx` makes room for them).
const cf = new Intl.NumberFormat(language() === 'pl' ? 'pl' : 'en', { notation: 'compact', maximumFractionDigits: 1 });

function toDate(v: string | number | Date | null | undefined): Date | null {
  if (v === null || v === undefined || v === '') return null;
  const d = v instanceof Date ? v : new Date(typeof v === 'number' && v < 1e12 ? v * 1000 : v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDateTime(v: string | number | Date | null | undefined): string {
  const d = toDate(v);
  return d ? dtf.format(d) : '—';
}

export function formatTime(v: string | number | Date | null | undefined): string {
  const d = toDate(v);
  return d ? tf.format(d) : '—';
}

export function formatShortDateTime(v: string | number | Date | null | undefined): string {
  const d = toDate(v);
  return d ? shortDf.format(d) : '—';
}

export function isoString(v: string | number | Date | null | undefined): string {
  const d = toDate(v);
  return d ? d.toISOString() : '';
}

/** "12s ago", "5m ago", "3h ago", "4d ago", or "in 5m" for future values. */
export function formatRelative(v: string | number | Date | null | undefined, now: number = Date.now()): string {
  const d = toDate(v);
  if (!d) return t('never');
  const diff = Math.round((now - d.getTime()) / 1000);
  const abs = Math.abs(diff);
  const past = diff >= 0;
  if (abs < 5) return t('just now');
  if (abs < 60) return past ? t('{n}s ago', { n: abs }) : t('in {n}s', { n: abs });
  if (abs < 3600) {
    const n = Math.floor(abs / 60);
    return past ? t('{n}m ago', { n }) : t('in {n}m', { n });
  }
  if (abs < 86400) {
    const n = Math.floor(abs / 3600);
    return past ? t('{n}h ago', { n }) : t('in {n}h', { n });
  }
  if (abs < 86400 * 60) {
    const n = Math.floor(abs / 86400);
    return past ? tn(n, '{n}d ago', '{n}d ago') : tn(n, 'in {n}d', 'in {n}d');
  }
  return formatDateTime(d);
}

export function formatNumber(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? nf.format(v) : '—';
}

export function formatCompact(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? cf.format(v) : '—';
}

export function formatBytes(v: number | null | undefined): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let n = v;
  let i = 0;
  while (Math.abs(n) >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${i === 0 ? n : nf1.format(n)} ${units[i]}`;
}

export function formatDuration(secs: number | null | undefined): string {
  if (typeof secs !== 'number' || !Number.isFinite(secs)) return '—';
  const s = Math.round(secs);
  if (s < 60) return t('{s}s', { s });
  if (s < 3600) return t('{m}m {s}s', { m: Math.floor(s / 60), s: s % 60 });
  if (s < 86400) return t('{h}h {m}m', { h: Math.floor(s / 3600), m: Math.floor((s % 3600) / 60) });
  return t('{d}d {h}h', { d: Math.floor(s / 86400), h: Math.floor((s % 86400) / 3600) });
}

export function formatPercent(v: number | null | undefined, digits = 0): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '—';
  return `${(v <= 1 && v >= 0 ? v * 100 : v).toFixed(digits)}%`;
}

/** Confidence 0..1 → "87%". */
export function formatConfidence(v: number | null | undefined): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '—';
  return `${Math.round(v * 100)}%`;
}

export function shortId(id: string | null | undefined): string {
  return id ? id.slice(0, 8) : '—';
}

/** `scheduled_task` → `Scheduled task`; in Polish the entry `word.scheduled_task` of `i18n/pl/codes.ts`, when there is one. */
export function humanize(s: string | null | undefined): string {
  if (!s) return '—';
  const txt = s.replace(/[_.-]+/g, ' ').trim();
  return tid(`word.${s.toLowerCase()}`, txt.charAt(0).toUpperCase() + txt.slice(1));
}

export function incidentRef(i: { ref?: string; number?: number; id?: string }): string {
  if (i.ref) return i.ref;
  if (typeof i.number === 'number') return `INC-${String(i.number).padStart(6, '0')}`;
  return shortId(i.id);
}

/** Convert a value for `<input type="datetime-local">` to RFC 3339 UTC. */
export function localInputToIso(v: string): string | undefined {
  if (!v) return undefined;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function isoToLocalInput(v: string | null | undefined): string {
  const d = toDate(v ?? null);
  if (!d) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Who proposed a remediation: the user's name when one is known, otherwise the kind of proposer (AI, rule, user). */
export function proposerLabel(r: { proposed_by_type: string; proposed_by_name?: string | null }): string {
  return r.proposed_by_type === 'user' && r.proposed_by_name ? r.proposed_by_name : humanize(r.proposed_by_type);
}
