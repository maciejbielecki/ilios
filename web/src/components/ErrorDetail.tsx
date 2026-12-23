import { useId, useState } from 'react';
import { humanizeError } from '../lib/errors';
import { CopyButton, cx } from './ui';
import { t } from '../i18n';

export function ErrorDetail({
  raw,
  tone = 'bad',
  compact,
  say,
}: {
  raw: string | null | undefined;
  tone?: 'bad' | 'warn' | 'muted';
  compact?: boolean;
  /** Puts the text into the language of the console. The causes ILIOS knows are looked up in the original. */
  say?: (raw: string) => string;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const h = humanizeError(raw);
  if (!h.summary) return null;
  const full = (say ? say(h.raw) : h.raw).trim();
  const summary = h.hint ? h.summary : humanizeError(full).summary;
  const differs = summary !== full;
  return (
    <div className={cx('error-detail', `tone-${tone}`, compact && 'compact')}>
      <span className="error-detail-summary">{summary}</span>
      {h.hint ? <span className="error-detail-hint">{h.hint}</span> : null}
      {differs ? (
        <button type="button" className="error-detail-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen((o) => !o)}>
          {open ? t('Hide details') : t('Details')}
        </button>
      ) : null}
      {differs && open ? (
        <div className="error-detail-raw" id={id}>
          <pre>{full}</pre>
          <CopyButton value={full} label={t('Copy details')} />
        </div>
      ) : null}
    </div>
  );
}
