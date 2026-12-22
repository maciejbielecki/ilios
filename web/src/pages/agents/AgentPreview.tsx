// The docked preview of an agent in the list (from a 2200 px page): state in a sentence, what it collects, last report.

import { Link } from 'react-router';
import { useApiQuery } from '../../api/hooks';
import type { Agent } from '../../api/types';
import { OftenOffBadge, OnlineBadge, Time } from '../../components/badges';
import { FlowDiagram } from '../../components/FlowDiagram';
import { QueryState } from '../../components/QueryState';
import { agentSentence, collectsGraph } from './collects';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export function AgentPreview({ id }: { id: string }) {
  const q = useApiQuery<Agent>(`/agents/${id}`);
  return (
    <QueryState query={q} compact skeletonRows={4}>
      {(a) => {
        const modules = a.modules ?? [];
        const healthMap = a.health?.modules ?? {};
        const sm = agentSentence(a, modules, healthMap);
        const g = collectsGraph(modules, healthMap, { stale: a.status === 'active' && !a.online });
        return (
          <div className="stack">
            <p style={{ margin: 0, maxWidth: 'var(--measure, 68ch)' }}>{sm.text}</p>
            <div className="row small">
              <OnlineBadge online={a.online} status={a.status} />
              {a.often_off ? <OftenOffBadge /> : null}
              <span>
                <T text="last seen {time}" values={{ time: <Time value={a.last_seen_at} /> }} />
              </span>
              <span>
                <T text="last event {time}" values={{ time: <Time value={a.last_event_at} /> }} />
              </span>
            </div>
            {g.nodes.length ? (
              <FlowDiagram label={t('What this agent collects')} layout="columns" columns={[t('Module'), t('Produces')]} nodes={g.nodes} edges={g.edges} maxHeight="none" />
            ) : (
              <p className="muted small">{t('The agent has not reported modules that produce events yet.')}</p>
            )}
            <Link className="btn btn-primary" to={`/agents/${a.id}`}>
              {t('Open the agent page')}
            </Link>
          </div>
        );
      }}
    </QueryState>
  );
}
