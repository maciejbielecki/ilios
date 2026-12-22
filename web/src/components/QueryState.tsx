// Uniform loading / error / "not available on this server" / forbidden /
// empty handling for every query-backed panel.

import type { ReactNode } from 'react';
import type { UseQueryResult } from '@tanstack/react-query';
import { AlertTriangle, CloudOff, Hourglass, PlugZap, ShieldOff } from 'lucide-react';
import { ApiError } from '../api/client';
import { Button, Skeleton } from './ui';

export function ErrorPanel({ error, onRetry, compact }: { error: unknown; onRetry?: () => void; compact?: boolean }) {
  const e = error instanceof ApiError ? error : null;
  if (e?.isUnavailable) {
    return (
      <div className={`state-panel state-unavailable${compact ? ' compact' : ''}`} role="note">
        <PlugZap size={compact ? 16 : 24} aria-hidden />
        <h3>Not available on this server</h3>
        <p className="state-text">
          This server does not provide this function yet (HTTP {e.status}). It will appear here once the server
          supports it.
        </p>
      </div>
    );
  }
  if (e?.isForbidden) {
    return (
      <div className={`state-panel state-forbidden${compact ? ' compact' : ''}`} role="alert">
        <ShieldOff size={compact ? 16 : 24} aria-hidden />
        <h3>Not permitted</h3>
        <p className="state-text">{e.message}</p>
      </div>
    );
  }
  if (e?.isBusy) {
    return (
      <div className={`state-panel state-busy${compact ? ' compact' : ''}`} role="status">
        <Hourglass size={compact ? 16 : 24} aria-hidden />
        <h3>Busy, not loaded yet</h3>
        <p className="state-text">{e.message}</p>
        {onRetry ? (
          <Button size="sm" onClick={onRetry}>
            Try again
          </Button>
        ) : null}
      </div>
    );
  }
  if (e?.isNetwork) {
    return (
      <div className={`state-panel state-error${compact ? ' compact' : ''}`} role="alert">
        <CloudOff size={compact ? 16 : 24} aria-hidden />
        <h3>Server unreachable</h3>
        <p className="state-text">{e.message}</p>
        {onRetry ? (
          <Button size="sm" onClick={onRetry}>
            Retry
          </Button>
        ) : null}
      </div>
    );
  }
  return (
    <div className={`state-panel state-error${compact ? ' compact' : ''}`} role="alert">
      <AlertTriangle size={compact ? 16 : 24} aria-hidden />
      <h3>{e?.status === 404 ? 'Not found' : 'Request failed'}</h3>
      <p className="state-text">
        {error instanceof Error ? error.message : String(error)}
        {e ? <span className="mono muted"> ({e.status} {e.code})</span> : null}
      </p>
      {onRetry ? (
        <Button size="sm" onClick={onRetry}>
          Retry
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
