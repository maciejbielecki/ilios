// Charts built on Recharts. Colours come from the validated categorical
// palette (fixed slot order) or from reserved severity / OS colours. Every
// chart offers a table view so values never depend on colour alone.

import { useMemo, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { BarChart3, Table2 } from 'lucide-react';
import { SEVERITIES, type TimeSeries } from '../api/types';
import { formatCompact, formatNumber, formatShortDateTime, formatTime, humanize } from '../lib/format';
import { useElementWidth } from '../lib/useElementWidth';
import { useIsWide } from '../lib/useMediaQuery';
import { CHART_INK, OS_COLORS, OTHER_COLOR, SERIES, SEVERITY_COLORS, useResolvedTheme, type ResolvedTheme } from '../lib/theme';
import { IconButton } from './ui';
import { language, t } from '../i18n';

/** Pixels more for the axis: "600 tys." and "1,2 mln" are longer than "600K" and "1.2M". */
const LONGER_NUMBERS = language() === 'pl' ? 16 : 0;

export type GroupBy = 'category' | 'severity' | 'system' | 'os' | string | undefined;

/** Fixed category → slot mapping (colour follows the entity, never its rank). */
const CATEGORY_SLOT: Record<string, number> = {
  process: 0, network: 1, file: 2, authentication: 3, database: 4, application: 5, service: 6,
};
const MAX_SLOTS = 7; // slot 8 is kept free; anything beyond folds into "Other"

export interface PreparedSeries {
  key: string;
  label: string;
  color: string;
}

/** Fold series into at most 8 colour-stable series and build chart rows. */
export function prepareTimeSeries(
  ts: TimeSeries,
  groupBy: GroupBy,
  theme: ResolvedTheme,
  labelFor?: (key: string) => string,
): { rows: Record<string, number | string>[]; series: PreparedSeries[] } {
  const palette = SERIES[theme];
  const assigned: { key: string; color: string; values: number[] }[] = [];
  const other: number[] = ts.buckets.map(() => 0);
  let hasOther = false;

  const keys = ts.series.map((s) => s.key);
  let order: string[];
  if (groupBy === 'severity') order = [...keys].sort((a, b) => SEVERITIES.indexOf(a as never) - SEVERITIES.indexOf(b as never));
  else order = [...keys].sort((a, b) => a.localeCompare(b));

  let nextSlot = 0;
  for (const key of order) {
    const s = ts.series.find((x) => x.key === key);
    if (!s) continue;
    let color: string | undefined;
    if (groupBy === 'severity') color = SEVERITY_COLORS[theme][key];
    else if (groupBy === 'os') color = OS_COLORS[theme][key];
    else if (groupBy === 'category') {
      const slot = CATEGORY_SLOT[key];
      color = slot !== undefined ? palette[slot] : undefined;
    } else if (nextSlot < MAX_SLOTS) {
      color = palette[nextSlot++];
    }
    if (color) assigned.push({ key, color, values: s.values });
    else {
      hasOther = true;
      s.values.forEach((v, i) => (other[i] = (other[i] ?? 0) + (Number(v) || 0)));
    }
  }

  const series: PreparedSeries[] = assigned.map((a) => ({
    key: a.key,
    label: labelFor?.(a.key) ?? (groupBy === 'severity' || groupBy === 'category' || groupBy === 'os' ? humanize(a.key) : a.key),
    color: a.color,
  }));
  if (hasOther) series.push({ key: '__other', label: t('Other'), color: OTHER_COLOR[theme] });

  const rows = ts.buckets.map((b, i) => {
    const row: Record<string, number | string> = { ts: b };
    for (const a of assigned) row[a.key] = Number(a.values[i] ?? 0);
    if (hasOther) row.__other = other[i] ?? 0;
    return row;
  });
  return { rows, series };
}

function useInk() {
  const theme = useResolvedTheme();
  return { theme, ink: CHART_INK[theme] };
}

/** Pixel value of a custom property on `<html>` (`--fs-xs: 12px` -> 12), or `fallback` when it is not set (jsdom, SSR). */
export function readTokenPx(name: string, fallback: number): number {
  if (typeof document === 'undefined' || typeof getComputedStyle !== 'function') return fallback;
  const v = parseFloat(getComputedStyle(document.documentElement).getPropertyValue(name));
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

/**
 * Font sizes (px) for the chart text, following the type scale: ticks and legend use `--fs-xs`, the tooltip
 * `--fs-sm`. Below 1920 px that is 11 / 12, exactly what stage 1 hard-coded; from 1920 px the tokens go up one
 * step (12 / 13) and so does the chart. SVG text cannot use CSS variables in Recharts props, hence the hook.
 */
export function useChartType(): { tick: number; tooltip: number } {
  useIsWide(1920); // the tokens change at this breakpoint: subscribing re-renders, and the tokens are re-read
  return { tick: readTokenPx('--fs-xs', 11), tooltip: readTokenPx('--fs-sm', 12) };
}

/** Widest a chart may be relative to its height (width / height). */
export const CHART_MAX_ASPECT = 3.2;
/** ...and it never grows taller than this multiple of its base height. */
const CHART_MAX_GROWTH = 2.2;

/**
 * Height for a chart `width` px wide: the base height, taller on a wide screen when a 1500 x 220 strip would be
 * unreadable. Below 1920 px (and until the width is known) it is the base height, as in stage 1.
 */
export function chartHeight(base: number, width: number | null, wide: boolean, maxAspect = CHART_MAX_ASPECT): number {
  if (!wide || !width) return base;
  return Math.round(Math.min(base * CHART_MAX_GROWTH, Math.max(base, width / maxAspect)));
}

function bucketLabel(v: unknown, spanMs: number): string {
  return spanMs > 36 * 3600 * 1000 ? formatShortDateTime(String(v)) : formatTime(String(v));
}

function ChartFrame({
  children,
  table,
  height,
  label,
}: {
  children: ReactNode;
  table: ReactNode;
  height: number;
  label: string;
}) {
  const [showTable, setShowTable] = useState(false);
  const ref = useRef<HTMLElement>(null);
  const width = useElementWidth(ref);
  const wide = useIsWide(1920);
  const h = chartHeight(height, width, wide);
  return (
    <figure className="chart" aria-label={label} ref={ref}>
      <div className="chart-tools">
        <IconButton label={showTable ? t('Show chart') : t('Show as table')} onClick={() => setShowTable((v) => !v)}>
          {showTable ? <BarChart3 size={14} /> : <Table2 size={14} />}
        </IconButton>
      </div>
      {showTable ? (
        <div className="chart-table" style={{ maxHeight: h + 40 }}>
          {table}
        </div>
      ) : (
        <div style={{ width: '100%', height: h }}>{children}</div>
      )}
    </figure>
  );
}

export function TimeSeriesChart({
  data,
  groupBy,
  height = 220,
  kind = 'bar',
  label = t('Time series'),
  labelFor,
}: {
  data: TimeSeries;
  groupBy?: GroupBy;
  height?: number;
  kind?: 'bar' | 'area';
  label?: string;
  labelFor?: (key: string) => string;
}) {
  const { theme, ink } = useInk();
  const type = useChartType();
  const { rows, series } = useMemo(() => prepareTimeSeries(data, groupBy, theme, labelFor), [data, groupBy, theme, labelFor]);
  const span = data.buckets.length > 1 ? Date.parse(data.buckets[data.buckets.length - 1]!) - Date.parse(data.buckets[0]!) : 0;
  const total = rows.reduce((acc, r) => acc + series.reduce((s, x) => s + (Number(r[x.key]) || 0), 0), 0);

  if (rows.length === 0 || series.length === 0) {
    return <div className="chart-empty">{t('No data in this time range.')}</div>;
  }

  const common = {
    data: rows,
    margin: { top: 8, right: 8, bottom: 0, left: -8 },
  };
  const axes = (
    <>
      <CartesianGrid stroke={ink.grid} vertical={false} />
      <XAxis
        dataKey="ts"
        tickFormatter={(v) => bucketLabel(v, span)}
        stroke={ink.axis}
        tick={{ fill: ink.text, fontSize: type.tick }}
        tickLine={false}
        minTickGap={28}
      />
      <YAxis
        stroke={ink.axis}
        tick={{ fill: ink.text, fontSize: type.tick }}
        tickLine={false}
        axisLine={false}
        tickFormatter={(v) => formatCompact(Number(v))}
        allowDecimals={false}
        width={48 + LONGER_NUMBERS}
      />
      <Tooltip
        cursor={{ fill: ink.grid, opacity: 0.5 }}
        contentStyle={{ background: ink.surface, border: `1px solid ${ink.grid}`, borderRadius: 6, fontSize: type.tooltip }}
        labelStyle={{ color: ink.text }}
        labelFormatter={(v) => formatShortDateTime(String(v))}
        formatter={(v, name) => [formatNumber(Number(v)), name]}
      />
      {series.length > 1 ? <Legend iconType="square" iconSize={9} wrapperStyle={{ fontSize: type.tick, color: ink.text }} /> : null}
    </>
  );

  const table = (
    <table className="table dense">
      <thead>
        <tr>
          <th>{t('Bucket')}</th>
          {series.map((s) => (
            <th key={s.key} style={{ textAlign: 'right' }}>
              {s.label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={String(r.ts)}>
            <td className="mono">{formatShortDateTime(String(r.ts))}</td>
            {series.map((s) => (
              <td key={s.key} className="mono" style={{ textAlign: 'right' }}>
                {formatNumber(Number(r[s.key]))}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <ChartFrame table={table} height={height} label={t('{label}, total {total}', { label, total: formatNumber(total) })}>
      <ResponsiveContainer>
        {kind === 'area' ? (
          <AreaChart {...common}>
            {axes}
            {series.map((s) => (
              <Area
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stackId="1"
                stroke={s.color}
                strokeWidth={2}
                fill={s.color}
                fillOpacity={0.18}
                isAnimationActive={false}
              />
            ))}
          </AreaChart>
        ) : (
          <BarChart {...common} barCategoryGap={2}>
            {axes}
            {series.map((s, i) => (
              <Bar
                key={s.key}
                dataKey={s.key}
                name={s.label}
                stackId="1"
                fill={s.color}
                stroke={ink.surface}
                strokeWidth={1}
                radius={i === series.length - 1 ? [3, 3, 0, 0] : 0}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        )}
      </ResponsiveContainer>
    </ChartFrame>
  );
}

export interface MetricSeries {
  name: string;
  labels?: Record<string, string>;
  points: [string | number, number][];
}

function seriesName(s: MetricSeries): string {
  const l = s.labels && Object.keys(s.labels).length ? ` {${Object.entries(s.labels).map(([k, v]) => `${k}=${v}`).join(', ')}}` : '';
  return `${s.name}${l}`;
}

/** Line chart for agent metrics; one chart per unit family is the caller's job (no dual axes). */
export function MetricChart({
  series,
  height = 180,
  unit,
  label = t('Metric'),
}: {
  series: MetricSeries[];
  height?: number;
  unit?: string;
  label?: string;
}) {
  const { theme, ink } = useInk();
  const type = useChartType();
  const prepared = useMemo(() => {
    const sorted = [...series].sort((a, b) => seriesName(a).localeCompare(seriesName(b)));
    const names = sorted.slice(0, MAX_SLOTS).map(seriesName);
    const byTs = new Map<number, Record<string, number>>();
    sorted.slice(0, MAX_SLOTS).forEach((s, i) => {
      for (const [txt, v] of s.points) {
        const ms = typeof txt === 'number' ? (txt < 1e12 ? txt * 1000 : txt) : Date.parse(txt);
        if (!Number.isFinite(ms)) continue;
        const row = byTs.get(ms) ?? { ts: ms };
        row[`s${i}`] = v;
        byTs.set(ms, row);
      }
    });
    const rows = [...byTs.values()].sort((a, b) => (a.ts ?? 0) - (b.ts ?? 0));
    return { rows, names, truncated: sorted.length > MAX_SLOTS };
  }, [series]);
  const palette = SERIES[theme];
  const fmt = (v: number) => (unit === 'bytes' ? formatCompact(v) : `${Number(v).toFixed(Math.abs(v) < 10 ? 1 : 0)}${unit && unit !== 'bytes' ? unit : ''}`);

  if (prepared.rows.length === 0) return <div className="chart-empty">{t('No samples in this time range.')}</div>;

  const table = (
    <table className="table dense">
      <thead>
        <tr>
          <th>{t('Time')}</th>
          {prepared.names.map((n) => (
            <th key={n} style={{ textAlign: 'right' }}>
              {n}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {prepared.rows.map((r) => (
          <tr key={r.ts}>
            <td className="mono">{formatShortDateTime(r.ts ?? 0)}</td>
            {prepared.names.map((n, i) => (
              <td key={n} className="mono" style={{ textAlign: 'right' }}>
                {r[`s${i}`] === undefined ? '—' : fmt(r[`s${i}`] as number)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );

  return (
    <ChartFrame table={table} height={height} label={label}>
      <ResponsiveContainer>
        <LineChart data={prepared.rows} margin={{ top: 8, right: 8, bottom: 0, left: -8 }}>
          <CartesianGrid stroke={ink.grid} vertical={false} />
          <XAxis
            dataKey="ts"
            type="number"
            domain={['dataMin', 'dataMax']}
            scale="time"
            tickFormatter={(v) => formatTime(Number(v))}
            stroke={ink.axis}
            tick={{ fill: ink.text, fontSize: type.tick }}
            tickLine={false}
            minTickGap={28}
          />
          <YAxis
            stroke={ink.axis}
            tick={{ fill: ink.text, fontSize: type.tick }}
            tickLine={false}
            axisLine={false}
            tickFormatter={(v) => fmt(Number(v))}
            width={52 + LONGER_NUMBERS}
          />
          <Tooltip
            contentStyle={{ background: ink.surface, border: `1px solid ${ink.grid}`, borderRadius: 6, fontSize: type.tooltip }}
            labelStyle={{ color: ink.text }}
            labelFormatter={(v) => formatShortDateTime(Number(v))}
            formatter={(v, name) => [fmt(Number(v)), name]}
          />
          {prepared.names.length > 1 ? <Legend iconType="plainline" wrapperStyle={{ fontSize: type.tick, color: ink.text }} /> : null}
          {prepared.names.map((n, i) => (
            <Line
              key={n}
              type="monotone"
              dataKey={`s${i}`}
              name={n}
              stroke={palette[i]}
              strokeWidth={2}
              dot={false}
              connectNulls
              isAnimationActive={false}
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </ChartFrame>
  );
}

export interface BarListItem {
  key: string;
  label: ReactNode;
  value: number;
  href?: string;
  onClick?: () => void;
  extra?: ReactNode;
  title?: string;
}

/** Horizontal top-N list: label, magnitude bar, value. Plain HTML, fully accessible. */
export function BarList({ items, empty = t('No data.'), mono }: { items: BarListItem[]; empty?: ReactNode; mono?: boolean }) {
  if (items.length === 0) return <div className="chart-empty">{empty}</div>;
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ol className="barlist">
      {items.map((it) => {
        const inner = (
          <>
            <span className="barlist-bar" style={{ width: `${(it.value / max) * 100}%` }} aria-hidden />
            <span className={`barlist-label${mono ? ' mono' : ''}`} title={it.title}>
              {it.label}
            </span>
            {it.extra ? <span className="barlist-extra">{it.extra}</span> : null}
            <span className="barlist-value mono">{formatNumber(it.value)}</span>
          </>
        );
        return (
          <li key={it.key}>
            {it.href ? (
              <Link to={it.href} className="barlist-row">
                {inner}
              </Link>
            ) : it.onClick ? (
              <button type="button" className="barlist-row" onClick={it.onClick}>
                {inner}
              </button>
            ) : (
              <div className="barlist-row">{inner}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
