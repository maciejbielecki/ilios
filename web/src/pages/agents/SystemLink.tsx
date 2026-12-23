import { Link } from 'react-router';
import { useSystems } from '../../components/filters';
import { shortId } from '../../lib/format';
import { t } from '../../i18n';

/**
 * Link to a system, named by the system's name: the one the API sent with the record, else the one from the
 * systems list, else "System" plus the short id: never a bare UUID as the link's accessible name. The full id
 * appears in the tooltip only when the visible text is itself the short id.
 */
export function SystemLink({ id, name }: { id: string | null | undefined; name?: string | null }) {
  const { systems } = useSystems();
  if (!id) return <span className="muted">—</span>;
  const label = name || systems.find((s) => s.id === id)?.name;
  return (
    <Link to={`/systems/${id}`} title={label || id} aria-label={label ? undefined : t('System {id}', { id: shortId(id) })}>
      {label || <span className="mono">{shortId(id)}</span>}
    </Link>
  );
}
