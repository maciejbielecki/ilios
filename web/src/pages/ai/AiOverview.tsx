// The top of the AI page: a sentence, the picture of which task goes to which model (and whether the data stays
// inside the network), and the "How this works" guide.

import { useMemo, type ReactNode } from 'react';
import { Link } from 'react-router';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { AiPolicy, AiStatusResponse, ListResponse, LlmModel, LlmProvider, LlmRoute } from '../../api/types';
import { FlowDiagram } from '../../components/FlowDiagram';
import { PageGuide } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { Button, Panel } from '../../components/ui';
import { AI_FLOW_COLUMNS, aiSummary, buildAiFlow } from './aiFlow';

export const AI_GUIDE = 'page-ai';

export function AiGuide() {
  return (
    <PageGuide id={AI_GUIDE} title="How AI analysis works">
      <p>
        When an incident is raised, ILIOS can ask a language model to explain it and suggest what to check. The model only explains and suggests: it has no
        tools, and it never changes an incident&rsquo;s status, assignment or closing. If it proposes a remediation, that proposal waits for a person to
        approve it like any other.
      </p>
      <p>
        What is sent: the incident&rsquo;s evidence (up to the number of events set in the policy). Fields the data policy does not allow, such as command
        lines, user names or IP addresses, are replaced by stand-ins before sending, and secrets are always removed. A model on your own network gets a more
        permissive policy than an external one.
      </p>
      <FlowDiagram
        label="From an incident to an analysis"
        layout="pipeline"
        nodes={[
          { id: 'incident', label: 'An incident is raised', sublabel: 'by detection rules, not by AI' },
          { id: 'policy', label: 'The data policy filters', sublabel: 'what may leave the server' },
          { id: 'model', label: 'The model you chose answers', sublabel: 'a summary and suggestions' },
          { id: 'person', label: 'A person decides', sublabel: 'AI never acts by itself' },
        ]}
      />
    </PageGuide>
  );
}

/** `lead`: the sentence and the guide (above the tabs); `picture`: the routing diagram (first thing under the tabs). */
export function AiOverview({ guide, part = 'lead' }: { guide?: ReactNode; part?: 'lead' | 'picture' }) {
  const policyQ = useApiQuery<AiPolicy>('/ai/policy');
  const statusQ = useApiQuery<AiStatusResponse>('/ai/status');
  const routesQ = useApiQuery<ListResponse<LlmRoute>>('/ai/routes');
  const modelsQ = useApiQuery<ListResponse<LlmModel>>('/ai/models');
  const provQ = useApiQuery<ListResponse<LlmProvider>>('/ai/providers');
  const routes = useMemo(() => asItems(routesQ.data), [routesQ.data]);
  const models = useMemo(() => asItems(modelsQ.data), [modelsQ.data]);
  const providers = useMemo(() => asItems(provQ.data), [provQ.data]);
  const policy = policyQ.data;
  const status = statusQ.data;
  const graph = useMemo(() => buildAiFlow({ routes, models, providers, status, policy }), [routes, models, providers, status, policy]);
  if (!policy || !routesQ.data || !modelsQ.data || !provQ.data) return part === 'picture' ? null : (
      <div className="stack ai-top">
        {null}
        {guide}
      </div>
    );
  const summary = aiSummary({ routes, models, providers, status, policy });
  if (part === 'picture') return <AiPicture graph={graph} />;
  return (
    <div className="stack ai-top">
      <Summary
        tone={summary.tone}
        actions={
          summary.action?.kind === 'providers' ? (
            <Link className="btn btn-sm" to="/ai/providers">
              {summary.action.label}
            </Link>
          ) : summary.action ? (
            <Button size="sm" onClick={() => document.getElementById('ai-analyses-title')?.scrollIntoView?.({ behavior: 'smooth' })}>
              {summary.action.label}
            </Button>
          ) : undefined
        }
      >
        {summary.text}
      </Summary>
      {guide}
    </div>
  );
}

function AiPicture({ graph }: { graph: ReturnType<typeof buildAiFlow> }) {
  return (
    <Panel title="Which task uses which model">
        <FlowDiagram label="AI tasks and the models that answer them" layout="columns" columns={AI_FLOW_COLUMNS} nodes={graph.nodes} edges={graph.edges} maxHeight={560} />
        <p className="small muted" style={{ margin: '8px 0 0' }}>
          Dashed lines are fallbacks, tried if the first model fails. A task with no line does not run. Change this under Task routing below.
        </p>
    </Panel>
  );
}
