// On the dashboard only when ILIOS itself is in trouble: which part, and the way to the page that says what to do.

import { Link } from 'react-router';
import type { ApiError } from '../../api/client';
import { ToneGlyph } from '../../components/diagramShared';
import { componentName, levelOf, STATUS_PATH, troubled, type useSystemStatus } from './systemStatus';
import { t, tServer } from '../../i18n';

type StatusQuery = Pick<ReturnType<typeof useSystemStatus>, 'data' | 'error' | 'isError'>;

/** The server did not say how it is. A busy one, and one that does not know the question, is no reason to worry. */
function unanswered(e: ApiError | null): boolean {
  return !!e && !e.isUnavailable && !e.isBusy && !e.isForbidden && !e.isUnauthorized;
}

export function hasSystemProblem(q: StatusQuery): boolean {
  return (q.isError && unanswered(q.error)) || troubled(q.data).length > 0;
}

export function SystemStatusBanner({ query }: { query: StatusQuery }) {
  if (!hasSystemProblem(query)) return null;
  const silent = query.isError;
  const list = silent ? [] : troubled(query.data);
  const first = list[0];
  const bad = silent || first?.state === 'failed';
  return (
    <div className={`banner ${bad ? 'banner-error' : 'banner-warn'} status-banner`} role="alert">
      <ToneGlyph tone={bad ? 'bad' : 'warn'} size={14} />
      <div className="grow">
        {first ? (
          <>
            <strong>
              {t('ILIOS itself: {part}, {state}.', { part: componentName(first), state: levelOf(first.state).word.toLowerCase() })}
            </strong>{' '}
            <span>{tServer(first.detail)}</span>
            {list.length > 1 ? <span>{' '}{t('Other parts that need attention: {parts}.', { parts: list.slice(1).map(componentName).join(', ') })}</span> : null}
          </>
        ) : (
          <strong>{t('The server does not say whether ILIOS works. The figures below may be old.')}</strong>
        )}
      </div>
      <Link to={STATUS_PATH}>{t('What to do')}</Link>
    </div>
  );
}
