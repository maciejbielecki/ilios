import type { ReactNode } from 'react';
import { Link } from 'react-router';
import type { ApiError } from '../../api/client';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

/** Error of a status PATCH, with the conflicting incident linked for 409 `live_incident_exists`. */
export function PatchError({ error, reopening }: { error: ApiError; reopening?: boolean }) {
  const other = error.code === 'live_incident_exists' && typeof error.details?.incident_id === 'string' ? error.details.incident_id : null;
  const link = (c: ReactNode) => <Link to={`/incidents/${other}`}>{c}</Link>;
  return (
    <div className="inline-error" role="alert">
      <strong>{t('Not saved:')}</strong> {error.message}
      {other ? (
        <div className="small">
          {reopening ? (
            <T text="The detections of this incident are tracked by <a>another live incident</a>. Merge this incident into it instead of reopening." tags={{ a: link }} />
          ) : (
            <T text="The detections of this incident are tracked by <a>another live incident</a>. Merge this incident into it instead." tags={{ a: link }} />
          )}
        </div>
      ) : null}
    </div>
  );
}
