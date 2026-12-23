import { useAuth } from '../../auth/AuthContext';
import { LinkTabs } from '../../components/ui';
import { t } from '../../i18n';

/** Incidents and the actions that wait for a decision are one place in the menu, with two tabs. */
export function IncidentTabs() {
  const { can } = useAuth();
  if (!can('incidents:read') || !can('remediation:read')) return null;
  return (
    <LinkTabs
      ariaLabel={t('Incidents and approvals')}
      tabs={[
        { to: '/incidents', label: t('Incidents'), end: true },
        { to: '/approvals', label: t('Approvals'), end: true },
      ]}
    />
  );
}
