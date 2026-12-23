import { useId, useState } from 'react';
import { humanizeError } from '../lib/errors';
import { CopyButton, cx } from './ui';
import { t } from '../i18n';

export function ErrorDetail({
  raw,
  tone = 'bad',
  compact,
}: {
  raw: string | null | undefined;
  tone?: 'bad' | 'warn' | 'muted';
  compact?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const h = humanizeError(raw);
  if (!h.summary) return null;
  const differs = h.summary !== h.raw.trim();
  return (
    <div className={cx('error-detail', `tone-${tone}`, compact && 'compact')}>
      <span className="error-detail-summary">{h.summary}</span>
      {h.hint ? <span className="error-detail-hint">{h.hint}</span> : null}
      {differs ? (
        <button type="button" className="error-detail-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen((o) => !o)}>
          {open ? t('Hide details') : t('Details')}
        </button>
      ) : null}
      {differs && open ? (
        <div className="error-detail-raw" id={id}>
          <pre>{h.raw.trim()}</pre>
          <CopyButton value={h.raw.trim()} label={t('Copy details')} />
        </div>
      ) : null}
    </div>
  );
}
