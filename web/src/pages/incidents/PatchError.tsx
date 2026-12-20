import { Link } from 'react-router';
import type { ApiError } from '../../api/client';

/** Error of a status PATCH, with the conflicting incident linked for 409 `live_incident_exists`. */
export function PatchError({ error, reopening }: { error: ApiError; reopening?: boolean }) {
  const other = error.code === 'live_incident_exists' && typeof error.details?.incident_id === 'string' ? error.details.incident_id : null;
  return (
    <div className="inline-error" role="alert">
      <strong>Not saved:</strong> {error.message}
      {other ? (
        <div className="small">
          The detections of this incident are tracked by <Link to={`/incidents/${other}`}>another live incident</Link>. Merge this incident into it
          {reopening ? ' instead of reopening.' : ' instead.'}
        </div>
      ) : null}
    </div>
  );
}
