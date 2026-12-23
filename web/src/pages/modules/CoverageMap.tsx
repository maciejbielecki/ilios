// The coverage map: data sources (rows) against hosts or OS groups (columns), one state dot per cell. Every cell
// is a button that opens that module for that host in the detail panel; the dot is never the only cue (glyph,
// legend and a spoken "Module on host: state" label).

import { Check, Minus, TriangleAlert, type LucideIcon } from 'lucide-react';
import { cx } from '../../components/ui';
import { CELL_WORD, type CellState, type CoverageColumn, type CoverageRow } from './coverage';
import { t, tn } from '../../i18n';

const GLYPH: Record<CellState, LucideIcon | null> = { working: Check, limited: Check, attention: TriangleAlert, off: Minus, na: null, unknown: null };
const LEGEND: CellState[] = ['working', 'limited', 'attention', 'off', 'na'];

function Dot({ state }: { state: CellState }) {
  const G = GLYPH[state];
  return (
    <span className={cx('cov-dot', `is-${state}`)} aria-hidden>
      {G ? <G size={12} strokeWidth={3} /> : state === 'na' ? '–' : '?'}
    </span>
  );
}

export function CoverageMap({
  rows,
  columns,
  onOpen,
  activeModule,
  activeColumn,
}: {
  rows: readonly CoverageRow[];
  columns: readonly CoverageColumn[];
  onOpen: (row: CoverageRow, col: CoverageColumn) => void;
  activeModule?: string | null;
  activeColumn?: string | null;
}) {
  return (
    <div className="cov">
      <div className="cov-scroll" tabIndex={0} role="region" aria-label={t('Coverage map, scrolls sideways when there are many hosts')}>
        <table className="cov-table">
          <caption className="sr-only">{t('Which data source works on which host')}</caption>
          <thead>
            <tr>
              <th scope="col" className="cov-corner">{t('Data source')}</th>
              {columns.map((c) => (
                <th key={c.key} scope="col" className="cov-col" title={c.label}>
                  <span className="cov-col-label">{c.label}</span>
                  {c.kind === 'os' ? <span className="faint cov-col-sub">{tn(c.hosts, '{n} host', '{n} hosts')}</span> : null}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className={cx(activeModule === r.id && 'is-active')}>
                <th scope="row" className="cov-row" title={r.id}>{r.name}</th>
                {columns.map((c) => {
                  const cell = r.cells[c.key];
                  if (!cell) return <td key={c.key} className="cov-cell" />;
                  return (
                    <td key={c.key} className={cx('cov-cell', activeModule === r.id && activeColumn === c.key && 'is-active')}>
                      <button
                        type="button"
                        className="cov-btn"
                        aria-label={t('{module} on {host}: {state}. Open details', { module: r.name, host: c.label, state: cell.text && cell.state !== 'unknown' ? `${CELL_WORD[cell.state]}, ${cell.text}` : CELL_WORD[cell.state] })}
                        title={[CELL_WORD[cell.state], cell.text, cell.detail].filter(Boolean).join(' — ')}
                        onClick={() => onOpen(r, c)}
                      >
                        <Dot state={cell.state} />
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="cov-legend small" aria-label={t('Legend')}>
        {LEGEND.map((s) => (
          <li key={s}>
            <Dot state={s} /> {CELL_WORD[s]}
          </li>
        ))}
      </ul>
    </div>
  );
}
