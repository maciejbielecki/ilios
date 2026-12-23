import { useQueries } from '@tanstack/react-query';
import { Link } from 'react-router';
import { api, asItems, totalOf } from '../../api/client';
import { apiKey, useApiQuery } from '../../api/hooks';
import type { StagedAgentUpdate } from '../../api/operations';
import type { Agent, ListResponse } from '../../api/types';
import { QueryState } from '../../components/QueryState';
import { Disclosure, Panel } from '../../components/ui';
import { isOpen } from './rolloutText';
import { updateProgress, updateTrouble } from './updateProgress';
import { t, tc } from '../../i18n';

const AGENTS_MAX = 500;
/** The reason sits only in the detail of each agent, so not more than this many are asked. */
const DETAILS_MAX = 30;

function Names({ agents }: { agents: Agent[] }) {
  return (
    <ul className="update-names">
      {agents.map((a) => (
        <li key={a.id}>
          <Link to={`/agents/${a.id}`}>{a.name || a.hostname}</Link> <span className="mono small muted">{a.agent_version}</span>
        </li>
      ))}
    </ul>
  );
}

/** How far the published builds have got: updated, on the way, or waiting for a person. */
export function UpdateProgressPanel({ builds }: { builds: StagedAgentUpdate[] }) {
  const q = useApiQuery<ListResponse<Agent>>(builds.length > 0 ? '/agents' : null, { limit: AGENTS_MAX });
  const p = updateProgress(asItems(q.data), builds);
  const asked = p.waiting.slice(0, DETAILS_MAX);
  const details = useQueries({
    queries: asked.map((a) => ({ queryKey: apiKey(`/agents/${a.id}`), queryFn: () => api.get<Agent>(`/agents/${a.id}`), staleTime: 30_000 })),
  });
  const trouble = (kind: 'manual' | 'failed') => asked.filter((_, i) => updateTrouble(details[i]?.data?.health?.last_error) === kind);
  const manual = trouble('manual');
  const failed = trouble('failed');
  const waiting = p.waiting.filter((a) => !manual.includes(a) && !failed.includes(a));
  if (builds.length === 0) return null;
  const groups = [
    { key: 'updated', label: tc('agent', 'Updated'), hint: t('They have the newest build published for their system.'), agents: p.updated },
    { key: 'waiting', label: t('Waiting'), hint: builds.some((b) => isOpen(b.rollout)) ? t('They are connected. With a rollout in stages they get the build when their stage begins.') : t('They are connected and will pick up the build or report why they cannot.'), agents: waiting },
    { key: 'manual', label: t('Install by hand'), hint: t('Automatic installation is not allowed on these computers. Install the package there, or allow it as described below.'), agents: manual },
    { key: 'failed', label: t('Failed'), hint: t('The agent refused the build or could not install it. The reason is on the page of the computer.'), agents: failed },
    { key: 'offline', label: t('Not connected'), hint: t('They update after they connect again.'), agents: p.offline },
  ];
  return (
    <Panel title={t('Progress')}>
      <QueryState query={q}>
        {(d) => (
          <div className="stack-sm">
            <dl className="update-counts">
              {groups.map((g) => (
                <div key={g.key} data-testid={`updates-${g.key}`}>
                  <dt>{g.label}</dt>
                  <dd>{g.agents.length}</dd>
                </div>
              ))}
            </dl>
            {p.waiting.length > DETAILS_MAX ? (
              <p className="muted small" style={{ margin: 0 }}>
                {t('Only the first {max} waiting computers were asked for a reason, so more of them may need an installation by hand.', { max: DETAILS_MAX })}
              </p>
            ) : null}
            {totalOf(d) > AGENTS_MAX ? (
              <p className="muted small" style={{ margin: 0 }}>
                {t('Only the first {max} computers are counted here.', { max: AGENTS_MAX })}
              </p>
            ) : null}
            {groups
              .filter((g) => g.key !== 'updated' && g.agents.length > 0)
              .map((g) => (
                <Disclosure key={g.key} title={g.label} count={g.agents.length} defaultOpen={g.key === 'manual' || g.key === 'failed'}>
                  <p className="small muted" style={{ marginTop: 0 }}>{g.hint}</p>
                  <Names agents={g.agents} />
                </Disclosure>
              ))}
          </div>
        )}
      </QueryState>
    </Panel>
  );
}
