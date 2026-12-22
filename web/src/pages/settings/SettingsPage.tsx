import { useState } from 'react';
import { Settings } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Page, PageHeader, Panel, Tabs } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { AgentUpdatesTab } from './AgentUpdatesTab';
import { GeneralSettings, type SectionId } from './GeneralSettings';
import { RemediationTab } from './RemediationTab';
import { useKnownTab } from '../agents/useKnownTab';
import { SystemStatusTab } from '../status/SystemStatusTab';
import { sectionAside, tabAside, type AsideText } from './settingsText';
import { UsersTab } from './UsersTab';
import '../../styles/settings.css';

const GUIDE = 'page-settings';

/** The explanation beside the page: what this controls, what happens when it changes, the safe default. */
export function SettingsAside({ text }: { text: AsideText }) {
  return (
    <Panel title={`About: ${text.title}`}>
      <dl className="settings-aside">
        <dt>What it controls</dt>
        <dd>{text.what}</dd>
        <dt>If you change it</dt>
        <dd>{text.change}</dd>
        <dt>Safe default</dt>
        <dd>{text.safe}</dd>
      </dl>
    </Panel>
  );
}

export default function SettingsPage() {
  const { can } = useAuth();
  const [section, setSection] = useState<SectionId>('agents');
  const tabs = [
    { value: 'general', label: 'General', content: <GeneralSettings onSection={setSection} />, hidden: !can('settings:read') },
    { value: 'users', label: 'Users', content: <UsersTab />, hidden: !can('users:manage') },
    { value: 'remediation', label: 'Remediation', content: <RemediationTab />, hidden: !can('remediation:read') },
    { value: 'updates', label: 'Agent updates', content: <AgentUpdatesTab />, hidden: !can('agents:read') },
    { value: 'status', label: 'System status', content: <SystemStatusTab />, hidden: !can('dashboard:read') },
  ];
  const first = tabs.find((t) => !t.hidden)?.value ?? 'general';
  const [s, setS] = useUrlState({ tab: '' });
  const current = useKnownTab(s.tab, tabs.filter((t) => !t.hidden).map((t) => t.value).concat(first), (v) => setS({ tab: v }));
  const aside = current === 'general' ? sectionAside(section) : tabAside(current);
  return (
    <Page width="reading" aside={aside ? <SettingsAside text={aside} /> : undefined} asideLabel="About this setting">
      <PageHeader
        title="Settings"
        icon={<Settings size={20} />}
        subtitle="Server settings, users, the approval rule and remediation policies, agent builds, and whether ILIOS itself works."
        actions={<PageGuideTrigger id={GUIDE} />}
      />
      <PageGuide id={GUIDE} title="How settings work">
        <p>
          Each section starts with a sentence saying what it is set to now. The panel beside the settings explains the section you are looking at: what it
          controls, what happens when you change it, and the safe default. Changes in a section are saved together with its own Save button.
        </p>
      </PageGuide>
      <Tabs value={current} onValueChange={(v) => setS({ tab: v })} tabs={tabs} />
    </Page>
  );
}
