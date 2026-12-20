import { Settings } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { PageHeader, Tabs } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { AgentUpdatesTab } from './AgentUpdatesTab';
import { GeneralSettings } from './GeneralSettings';
import { RemediationTab } from './RemediationTab';
import { UsersTab } from './UsersTab';

export default function SettingsPage() {
  const { can } = useAuth();
  const tabs = [
    { value: 'general', label: 'General', content: <GeneralSettings />, hidden: !can('settings:read') },
    { value: 'users', label: 'Users', content: <UsersTab />, hidden: !can('users:manage') },
    { value: 'remediation', label: 'Remediation', content: <RemediationTab />, hidden: !can('remediation:read') },
    { value: 'updates', label: 'Agent updates', content: <AgentUpdatesTab />, hidden: !can('agents:read') },
  ];
  const first = tabs.find((t) => !t.hidden)?.value ?? 'general';
  const [s, setS] = useUrlState({ tab: '' });
  const current = tabs.some((t) => t.value === s.tab && !t.hidden) ? s.tab : first;
  return (
    <>
      <PageHeader title="Settings" icon={<Settings size={20} />} subtitle="Server settings, users, the approval rule and remediation policies, and agent builds." />
      <Tabs value={current} onValueChange={(v) => setS({ tab: v })} tabs={tabs} />
    </>
  );
}
