// Links to related resources, showing the resolved name when the API sent it.

import { Link } from 'react-router';
import { sourcePath } from '../api/intake';
import type { OsFamily } from '../api/types';
import { incidentRef, shortId } from '../lib/format';
import { OsBadge } from './badges';

export function SystemRef({ id, name }: { id: string | null | undefined; name?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  return (
    // the tooltip names the entity; the raw id only appears when the visible text already is (a short) id
    <Link to={`/systems/${id}`} title={name || id}>
      {name || <span className="mono">{shortId(id)}</span>}
    </Link>
  );
}

export function AgentRef({ id, name, host, os, kind }: { id: string | null | undefined; name?: string | null; host?: string | null; os?: OsFamily | null; kind?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  const title = name ? (host && host !== name ? `${name} · ${host}` : name) : host || id;
  return (
    <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
      {os && kind !== 'device' ? <OsBadge os={os} /> : null}
      <Link to={sourcePath(id, kind)} title={title} className="truncate">
        {name || <span className="mono">{shortId(id)}</span>}
      </Link>
    </span>
  );
}

/** `title` is the incident's title when the caller has it; it goes into the tooltip next to the ref. */
export function IncidentRef({ id, ref: r, number, title }: { id: string | null | undefined; ref?: string; number?: number; title?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  const text = incidentRef({ id, ref: r, number });
  // Never the UUID, except when the visible text is itself the short id (no ref/number known).
  const tip = title ? `${text} · ${title}` : r || typeof number === 'number' ? undefined : id;
  return (
    <Link to={`/incidents/${id}`} className="mono" title={tip}>
      {text}
    </Link>
  );
}
