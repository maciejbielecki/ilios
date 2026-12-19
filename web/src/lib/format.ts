// Formatting helpers. Timestamps from the API are RFC 3339 UTC; the UI shows
// local time with the full ISO value available as a tooltip.

const dtf = new Intl.DateTimeFormat(undefined, {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
});
const tf = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const shortDf = new Intl.DateTimeFormat(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
const nf = new Intl.NumberFormat();
// Compact numbers are axis labels in an English UI: always "2.4M" / "600K". Locale-specific
// compact forms ("2,4 mln", "600 tys.") are longer and get clipped by the chart axis.
const cf = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });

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
  if (!d) return 'never';
  const diff = Math.round((now - d.getTime()) / 1000);
  const abs = Math.abs(diff);
  let s: string;
  if (abs < 5) return 'just now';
  if (abs < 60) s = `${abs}s`;
  else if (abs < 3600) s = `${Math.floor(abs / 60)}m`;
  else if (abs < 86400) s = `${Math.floor(abs / 3600)}h`;
  else if (abs < 86400 * 60) s = `${Math.floor(abs / 86400)}d`;
  else return formatDateTime(d);
  return diff >= 0 ? `${s} ago` : `in ${s}`;
}

export function formatNumber(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? nf.format(v) : '—';
}

/** `1 system`, `2 systems`, `— systems`: a formatted count with the noun in the right number. */
export function formatCount(v: number | null | undefined, singular: string, plural = `${singular}s`): string {
  return `${formatNumber(v)} ${v === 1 ? singular : plural}`;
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
  return `${i === 0 ? n : n.toFixed(1)} ${units[i]}`;
}

export function formatDuration(secs: number | null | undefined): string {
  if (typeof secs !== 'number' || !Number.isFinite(secs)) return '—';
  const s = Math.round(secs);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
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

/** `scheduled_task` → `Scheduled task`. */
export function humanize(s: string | null | undefined): string {
  if (!s) return '—';
  const t = s.replace(/[_.-]+/g, ' ').trim();
  return t.charAt(0).toUpperCase() + t.slice(1);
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
