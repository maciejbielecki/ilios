import { useState } from 'react';
import { Settings } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Page, PageHeader, Panel, Tabs } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { AgentUpdatesTab } from './AgentUpdatesTab';
import { GeneralSettings, type SectionId } from './GeneralSettings';
import { LoginProviderTab } from './LoginProviderTab';
import { RemediationTab } from './RemediationTab';
import { useKnownTab } from '../agents/useKnownTab';
import { SystemStatusTab } from '../status/SystemStatusTab';
import { sectionAside, tabAside, type AsideText } from './settingsText';
import { UsersTab } from './UsersTab';
import '../../styles/settings.css';
import { t } from '../../i18n';

const GUIDE = 'page-settings';

/** The explanation beside the page: what this controls, what happens when it changes, the safe default. */
export function SettingsAside({ text }: { text: AsideText }) {
  return (
    <Panel title={t('About: {title}', { title: text.title })}>
      <dl className="settings-aside">
        <dt>{t('What it controls')}</dt>
        <dd>{text.what}</dd>
        <dt>{t('If you change it')}</dt>
        <dd>{text.change}</dd>
        <dt>{t('Safe default')}</dt>
        <dd>{text.safe}</dd>
      </dl>
    </Panel>
  );
}

export default function SettingsPage() {
  const { can } = useAuth();
  const [section, setSection] = useState<SectionId>('agents');
  const tabs = [
    { value: 'general', label: t('General'), content: <GeneralSettings onSection={setSection} />, hidden: !can('settings:read') },
    { value: 'users', label: t('Users'), content: <UsersTab />, hidden: !can('users:manage') },
    { value: 'login', label: t('Login provider'), content: <LoginProviderTab />, hidden: !can('users:manage') },
    { value: 'remediation', label: t('Remediation'), content: <RemediationTab />, hidden: !can('remediation:read') },
    { value: 'updates', label: t('Agent updates'), content: <AgentUpdatesTab />, hidden: !can('agents:read') },
    { value: 'status', label: t('System status'), content: <SystemStatusTab />, hidden: !can('dashboard:read') },
  ];
  const first = tabs.find((entry) => !entry.hidden)?.value ?? 'general';
  const [s, setS] = useUrlState({ tab: '' });
  const current = useKnownTab(s.tab, tabs.filter((entry) => !entry.hidden).map((entry) => entry.value).concat(first), (v) => setS({ tab: v }));
  const aside = current === 'general' ? sectionAside(section) : tabAside(current);
  return (
    <Page width="reading" aside={aside ? <SettingsAside text={aside} /> : undefined} asideLabel={t('About this setting')}>
      <PageHeader
        title={t('Settings')}
        icon={<Settings size={20} />}
        subtitle={t('Server settings, users, the approval rule and remediation policies, agent builds, and whether ILIOS itself works.')}
        actions={<PageGuideTrigger id={GUIDE} />}
      />
      <PageGuide id={GUIDE} title={t('How settings work')}>
        <p>
          {t('Each section starts with a sentence saying what it is set to now. The panel beside the settings explains the section you are looking at: what it controls, what happens when you change it, and the safe default. Changes in a section are saved together with its own Save button.')}
        </p>
      </PageGuide>
      <Tabs value={current} onValueChange={(v) => setS({ tab: v })} tabs={tabs} />
    </Page>
  );
}
