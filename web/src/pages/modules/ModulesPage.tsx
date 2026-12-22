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
import { ServerModulesTab } from './ServerModulesTab';
import { SignersTab } from './SignersTab';
import '../../styles/agents.css';

export default function ModulesPage() {
  const { can } = useAuth();
  const canWrite = can('modules:write');
  const [u, setU] = useUrlState({ tab: 'agent' });
  const tab = useKnownTab(u.tab, ['agent', 'policy', 'server', 'signers'], (v) => setU({ tab: v }));
  // `?tab=server` and `?tab=signers` stay the addresses of the two tabs inside Advanced
  const advanced = tab === 'server' || tab === 'signers';
  return (
    <SummarySlotProvider>
      {(slot) => (
    <div className="stack modules-page">
      <PageHeader
        title="Modules"
        icon={<Puzzle size={20} />}
        subtitle="What each host collects and how well it works. Settings apply to all agents, one system or one agent."
        actions={<PageGuideTrigger id="page-modules" />}
      />
      {slot}
      <PageGuide id="page-modules" title="How modules fit in">
        <p>
          A module is a data source on a host: it watches one thing (processes, a log, files…) and turns it into events. Detection rules read those events,
          so a rule can only fire where the module that feeds it is on and working. The map shows, per host, which data sources do.
        </p>
        <FlowDiagram
          label="From host to detection"
          layout="pipeline"
          nodes={[
            { id: 'host', label: 'Host', sublabel: 'a Windows or Linux computer', to: '/agents' },
            { id: 'agent', label: 'Agent', sublabel: 'the service ILIOS installs there' },
            { id: 'mod', label: 'Modules', sublabel: 'data sources you switch on or off' },
            { id: 'ev', label: 'Events', sublabel: 'what happened', to: '/logs' },
            { id: 'rules', label: 'Rules', sublabel: 'decide what is suspicious', to: '/rules' },
          ]}
        />
      </PageGuide>
      <Tabs
        value={advanced ? 'advanced' : tab}
        onValueChange={(v) => setU({ tab: v === 'advanced' ? 'server' : v })}
        tabs={[
          { value: 'agent', label: 'Agent modules', content: <AgentModulesTab canWrite={canWrite} /> },
          { value: 'policy', label: 'Privacy & agent policy', content: <PolicyTab canWrite={canWrite} /> },
          {
            value: 'advanced',
            label: 'Advanced',
            content: (
              <div className="stack">
                <p className="muted settings-prose" style={{ margin: 0 }}>
                  The parts of the server itself, plugins you add to it, and whose plugins it accepts. Most installations never need to change anything here.
                </p>
                <Tabs
                  value={tab}
                  onValueChange={(v) => setU({ tab: v })}
                  tabs={[
                    { value: 'server', label: 'Server modules & plugins', content: <ServerModulesTab canWrite={canWrite} /> },
                    { value: 'signers', label: 'Trusted signers', content: <SignersTab canManage={can('pki:manage')} /> },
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
