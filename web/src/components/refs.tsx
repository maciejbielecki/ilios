// Links to related resources, showing the resolved name when the API sent it.

import { Link } from 'react-router';
import type { OsFamily } from '../api/types';
import { incidentRef, shortId } from '../lib/format';
import { OsBadge } from './badges';

export function SystemRef({ id, name }: { id: string | null | undefined; name?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  return (
    <Link to={`/systems/${id}`} title={id}>
      {name || <span className="mono">{shortId(id)}</span>}
    </Link>
  );
}

export function AgentRef({ id, name, os }: { id: string | null | undefined; name?: string | null; os?: OsFamily | null }) {
  if (!id) return <span className="muted">—</span>;
  return (
    <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
      {os ? <OsBadge os={os} /> : null}
      <Link to={`/agents/${id}`} title={id} className="truncate">
        {name || <span className="mono">{shortId(id)}</span>}
      </Link>
    </span>
  );
}

export function IncidentRef({ id, ref: r, number }: { id: string | null | undefined; ref?: string; number?: number }) {
  if (!id) return <span className="muted">—</span>;
  return (
    <Link to={`/incidents/${id}`} className="mono" title={id}>
      {incidentRef({ id, ref: r, number })}
    </Link>
  );
}
