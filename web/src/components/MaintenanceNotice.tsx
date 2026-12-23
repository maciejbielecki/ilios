import { Link } from 'react-router';
import { CalendarClock } from 'lucide-react';
import { asItems } from '../api/client';
import { useApiQuery } from '../api/hooks';
import type { MaintenanceWindow } from '../api/operations';
import type { ListResponse } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { formatShortDateTime } from '../lib/format';
import { scopeWords } from '../pages/integrations/maintenanceModel';
import { t } from '../i18n';

/** Why no message came: a maintenance window is in progress. Nothing at other times, and nothing without `rules:read`. */
export function MaintenanceNotice() {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<MaintenanceWindow>>(can('rules:read') ? '/maintenance-windows' : null, { active: true, limit: 200 }, { refetchInterval: 60_000 });
  const active = asItems(q.data).filter((w) => w.state === 'active');
  const first = active[0];
  if (!first) return null;
  return (
    <div className="banner banner-info status-banner" role="status">
      <CalendarClock size={14} aria-hidden />
      <div className="grow">
        {active.length === 1
          ? t("Maintenance '{name}' is in progress until {end}. Messages about incidents and silent computers wait. This concerns: {scope}.", { name: first.name, end: formatShortDateTime(first.next?.ends_at), scope: scopeWords(first) })
          : t('Several maintenance windows are in progress ({n}). Messages about the incidents and silent computers they cover wait.', { n: active.length })}
      </div>
      {can('integrations:read') ? <Link to="/notifications?tab=maintenance">{t('Show maintenance')}</Link> : null}
    </div>
  );
}
