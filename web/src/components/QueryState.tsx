// Uniform loading / error / "not available on this server" / forbidden /
// empty handling for every query-backed panel.

import type { ReactNode } from 'react';
import type { UseQueryResult } from '@tanstack/react-query';
import { AlertTriangle, CloudOff, Hourglass, PlugZap, ShieldOff } from 'lucide-react';
import { ApiError } from '../api/client';
import { Button, Skeleton } from './ui';
import { t } from '../i18n';

/** What is away, in plain words. */
export function outageTitle(e: ApiError): string {
  return e.code === 'database_unavailable' ? t('ILIOS cannot reach its database') : t('The server is not answering');
}

export function ErrorPanel({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = error instanceof ApiError ? error : null;
  if (e?.isUnavailable) {
    return (
      <div className={`state-panel state-unavailable${compact ? ' compact' : ''}`} role="note">
        <PlugZap size={compact ? 16 : 24} aria-hidden />
        <h3>{t('Not available on this server')}</h3>
        <p className="state-text">
          {t('This server does not provide this function yet (HTTP {status}). It will appear here once the server supports it.', { status: e.status })}
        </p>
      </div>
    );
  }
  if (e?.isForbidden) {
    return (
      <div className={`state-panel state-forbidden${compact ? ' compact' : ''}`} role="alert">
        <ShieldOff size={compact ? 16 : 24} aria-hidden />
        <h3>{t('Not permitted')}</h3>
        <p className="state-text">{e.message}</p>
      </div>
    );
  }
  if (e?.isBusy) {
    return (
      <div className={`state-panel state-busy${compact ? ' compact' : ''}`} role="status">
        <Hourglass size={compact ? 16 : 24} aria-hidden />
        <h3>{t('Busy, not loaded yet')}</h3>
        <p className="state-text">{e.message}</p>
        {onRetry ? (
          <Button size="sm" onClick={onRetry}>
            {t('Try again')}
          </Button>
        ) : null}
      </div>
    );
  }
  if (e?.isOutage) {
    return (
      <div className={`state-panel state-error${compact ? ' compact' : ''}`} role="alert">
        <CloudOff size={compact ? 16 : 24} aria-hidden />
        <h3>{outageTitle(e)}</h3>
        <p className="state-text">
          {t('This part loads by itself as soon as it can.')}
          {e.status ? <span className="mono muted small"> ({e.status} {e.code})</span> : null}
        </p>
        {onRetry ? (
          <Button size="sm" onClick={onRetry}>
            {t('Retry')}
          </Button>
        ) : null}
      </div>
    );
  }
  return (
    <div className={`state-panel state-error${compact ? ' compact' : ''}`} role="alert">
      <AlertTriangle size={compact ? 16 : 24} aria-hidden />
      <h3>{e?.status === 404 ? t('Not found') : t('Request failed')}</h3>
      <p className="state-text">
        {error instanceof Error ? error.message : String(error)}
        {e ? <span className="mono muted"> ({e.status} {e.code})</span> : null}
      </p>
      {onRetry ? (
        <Button size="sm" onClick={onRetry}>
          {t('Retry')}
        </Button>
      ) : null}
    </div>
  );
}

/**
 * Render `children(data)` once the query has data; otherwise a skeleton or an
 * error panel. Keeps previous data visible during background refetches, so
 * refreshes cause no layout shift.
 */
export function QueryState<T>({
  query,
  children,
  skeletonRows = 5,
  isEmpty,
  empty,
  compact,
}: {
  query: Pick<UseQueryResult<T, unknown>, 'data' | 'error' | 'isPending' | 'isError' | 'refetch'>;
  children: (data: T) => ReactNode;
  skeletonRows?: number;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  compact?: boolean;
}) {
  if (query.data !== undefined) {
    if (isEmpty && empty !== undefined && isEmpty(query.data)) return <>{empty}</>;
    return <>{children(query.data)}</>;
  }
  if (query.isError) return <ErrorPanel error={query.error} onRetry={() => void query.refetch()} compact={compact} />;
  return <Skeleton rows={skeletonRows} />;
}
