// "How this rule fits": the editor's YAML as a short picture (what it reads, when it matches, what it creates,
// who is told). It follows the text with a deferred value, so typing never waits for it, and makes no request of
// its own per keystroke: the module catalog, the agents and the notification policies are read once.

import { useDeferredValue, useMemo } from 'react';
import { Bell, Database, Siren, Target } from 'lucide-react';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, ListResponse, ModuleCatalogEntry, NotificationChannel, NotificationPolicy } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { FlowDiagram, type FlowNode } from '../../components/FlowDiagram';
import { Panel } from '../../components/ui';
import { fitStages, type FitStage } from './ruleFit';
import { t } from '../../i18n';

const ICON = { reads: Database, matches: Target, creates: Siren, then: Bell } as const;

/** Long sentences go under the label; short ones are the node's big value. */
function toNode(s: FitStage): FlowNode {
  const short = s.id === 'reads' || s.id === 'creates';
  return {
    id: s.id,
    label: s.label,
    icon: ICON[s.id],
    tone: s.tone,
    to: s.to,
    ...(short ? { value: s.value, sublabel: s.sublabel } : { sublabel: [s.value, s.sublabel].filter(Boolean).join(' · ') }),
  };
}

export function RuleFitPanel({ yaml, agents, title }: { yaml: string; agents: readonly Agent[]; title?: string }) {
  const { can } = useAuth();
  const catQ = useApiQuery<ListResponse<ModuleCatalogEntry>>(can('modules:read') ? '/module-catalog' : null, undefined, { staleTime: 60_000 });
  const polQ = useApiQuery<ListResponse<NotificationPolicy>>(can('integrations:read') ? '/notifications/policies' : null, undefined, { staleTime: 60_000 });
  const chQ = useApiQuery<ListResponse<NotificationChannel>>(can('integrations:read') ? '/notifications/channels' : null, undefined, { staleTime: 60_000 });
  const channels = chQ.data ? asItems(chQ.data) : undefined;
  const deferred = useDeferredValue(yaml);
  const catalog = catQ.data ? asItems(catQ.data) : undefined;
  const policies = polQ.data ? asItems(polQ.data) : undefined;
  const { stages, problem } = useMemo(() => fitStages(deferred, { catalog, agents, policies, channels, title }), [deferred, catalog, agents, policies, channels, title]);
  return (
    <Panel title={t('How this rule fits')}>
      <div className="stack-sm">
        {problem ? (
          <p className="rule-fit-problem" role="status">{problem}</p>
        ) : (
          <FlowDiagram label={t('How this rule fits: data source, condition, detection and notification')} layout="pipeline" nodes={stages.map(toNode)} />
        )}
        <p className="small muted rule-fit-note">
          {[
            t('Read from the YAML as you type.'),
            ...(catalog ? [] : [t('The state of the data source is shown when your role may read modules.')]),
            t('The server checks the rule itself when you validate or save.'),
          ].join(' ')}
        </p>
      </div>
    </Panel>
  );
}
