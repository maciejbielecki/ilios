import { Puzzle } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { useKnownTab } from '../agents/useKnownTab';
import { SummarySlotProvider } from './SummarySlot';
import { PageHeader, Tabs } from '../../components/ui';
import { useUrlState } from '../../lib/urlState';
import { AgentModulesTab } from './AgentModulesTab';
import { PolicyTab } from './PolicyTab';
import { ProfilesTab } from './ProfilesTab';
import { ServerModulesTab } from './ServerModulesTab';
import { SignersTab } from './SignersTab';
import '../../styles/agents.css';
import { t } from '../../i18n';

export default function ModulesPage() {
  const { can } = useAuth();
  const canWrite = can('modules:write');
  const [u, setU] = useUrlState({ tab: 'agent' });
  const tab = useKnownTab(u.tab, ['agent', 'profiles', 'policy', 'server', 'signers'], (v) => setU({ tab: v }));
  // `?tab=server` and `?tab=signers` stay the addresses of the two tabs inside Advanced
  const advanced = tab === 'server' || tab === 'signers';
  return (
    <SummarySlotProvider>
      {(slot) => (
    <div className="stack modules-page">
      <PageHeader
        title={t('Modules')}
        icon={<Puzzle size={20} />}
        subtitle={t('What each host collects and how well it works. Settings apply to all agents, one system or one agent.')}
        actions={<PageGuideTrigger id="page-modules" />}
      />
      {slot}
      <PageGuide id="page-modules" title={t('How modules fit in')}>
        <p>
          {t('A module is a data source on a host: it watches one thing (processes, a log, files…) and turns it into events. Detection rules read those events, so a rule can only fire where the module that feeds it is on and working. The map shows, per host, which data sources do.')}
        </p>
        <FlowDiagram
          label={t('From host to detection')}
          layout="pipeline"
          nodes={[
            { id: 'host', label: t('Host'), sublabel: t('a Windows or Linux computer'), to: '/agents' },
            { id: 'agent', label: t('Agent'), sublabel: t('the service ILIOS installs there') },
            { id: 'mod', label: t('Modules'), sublabel: t('data sources you switch on or off') },
            { id: 'ev', label: t('Events'), sublabel: t('what happened'), to: '/logs' },
            { id: 'rules', label: t('Rules'), sublabel: t('decide what is suspicious'), to: '/rules' },
          ]}
        />
      </PageGuide>
      <Tabs
        value={advanced ? 'advanced' : tab}
        onValueChange={(v) => setU({ tab: v === 'advanced' ? 'server' : v })}
        tabs={[
          { value: 'agent', label: t('Agent modules'), content: <AgentModulesTab canWrite={canWrite} /> },
          { value: 'profiles', label: t('Collection profiles'), content: <ProfilesTab canWrite={canWrite} /> },
          { value: 'policy', label: t('Privacy & agent policy'), content: <PolicyTab canWrite={canWrite} /> },
          {
            value: 'advanced',
            label: t('Advanced'),
            content: (
              <div className="stack">
                <p className="muted settings-prose" style={{ margin: 0 }}>
                  {t('The parts of the server itself, plugins you add to it, and whose plugins it accepts. Most installations never need to change anything here.')}
                </p>
                <Tabs
                  value={tab}
                  onValueChange={(v) => setU({ tab: v })}
                  tabs={[
                    { value: 'server', label: t('Server modules & plugins'), content: <ServerModulesTab canWrite={canWrite} /> },
                    { value: 'signers', label: t('Trusted signers'), content: <SignersTab canManage={can('pki:manage')} /> },
                  ]}
                />
              </div>
            ),
          },
        ]}
      />
    </div>
      )}
    </SummarySlotProvider>
  );
}
