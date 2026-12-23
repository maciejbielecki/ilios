// Links to a system or an agent whose text and accessible name are the resource's name, never a bare UUID.

import { Link } from 'react-router';
import { OsBadge } from '../../components/badges';
import { sourcePath } from '../../api/intake';
import type { OsFamily } from '../../api/types';
import { shortId } from '../../lib/format';
import { t } from '../../i18n';

const UUID = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/i;

/** First candidate that is a real name: not empty and not an id. */
export function readableName(...candidates: (string | null | undefined)[]): string | null {
  for (const c of candidates) {
    const txt = c?.trim();
    if (txt && !UUID.test(txt)) return txt;
  }
  return null;
}

/** Tooltip: the readable name (plus `detail`); the id only when the visible text is itself the short id. */
function Named({ to, id, name, noun, className, detail }: { to: string; id: string; name: string | null; noun: string; className?: string; detail?: string | null }) {
  return (
    <Link to={to} title={name ? (detail && detail !== name ? `${name} · ${detail}` : name) : id} className={className} aria-label={name ?? `${noun} ${shortId(id)}`}>
      {name ?? <span className="mono">{shortId(id)}</span>}
    </Link>
  );
}

export function SystemLink({ id, name }: { id: string | null | undefined; name?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  return <Named to={`/systems/${id}`} id={id} name={readableName(name)} noun={t('System')} />;
}

/** `host` is the fallback name when the API sent no agent name. */
export function AgentLink({ id, name, host, os, kind }: { id: string | null | undefined; name?: string | null; host?: string | null; os?: OsFamily | null; kind?: string | null }) {
  if (!id) return <span className="muted">—</span>;
  return (
    <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
      {os && kind !== 'device' ? <OsBadge os={os} /> : null}
      <Named to={sourcePath(id, kind)} id={id} name={readableName(name, host)} noun={kind === 'device' ? t('Device') : t('Agent')} className="truncate" detail={readableName(host)} />
    </span>
  );
}
