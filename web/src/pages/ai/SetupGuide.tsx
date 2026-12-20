import { Link } from 'react-router';
import { Check } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { AiPolicy, AiStatusResponse, ListResponse, LlmModel, LlmRoute } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Button, InlineError, Panel, cx } from '../../components/ui';
import { policyBody } from './policyBody';
import { setupSteps } from './routing';

/**
 * Numbered checklist shown at the top of the analysis settings while AI
 * analysis cannot work yet. Derived from data the page loads anyway.
 */
export function SetupGuide({ canWrite }: { canWrite: boolean }) {
  const toast = useToast();
  const statusQ = useApiQuery<AiStatusResponse>('/ai/status');
  const modelsQ = useApiQuery<ListResponse<LlmModel>>('/ai/models');
  const routesQ = useApiQuery<ListResponse<LlmRoute>>('/ai/routes');
  const policyQ = useApiQuery<AiPolicy>('/ai/policy');
  const enable = useApiMutation((p: AiPolicy) => api.put<AiPolicy>('/ai/policy', policyBody({ ...p, enabled: true }, false)), {
    invalidate: ['/ai/policy', '/ai/status'],
    onSuccess: () => toast.success('AI analysis turned on'),
  });

  const status = statusQ.data;
  const policy = policyQ.data;
  // wait for everything: a guide that flashes in while data loads would be noise
  if (!status || !policy || !modelsQ.data || !routesQ.data) return null;

  const steps = setupSteps({
    providers: status.providers?.total ?? 0,
    models: asItems(modelsQ.data),
    routes: asItems(routesQ.data),
    enabled: !!policy.enabled,
  });
  if (steps.every((s) => s.done)) return null;
  const current = steps.findIndex((s) => !s.done);

  function action(id: string) {
    switch (id) {
      case 'provider':
        return canWrite ? (
          <Link className="btn btn-primary btn-sm" to="/ai/providers">
            Add a provider
          </Link>
        ) : null;
      case 'model':
        return (
          <Link className="btn btn-secondary btn-sm" to="/ai/providers">
            Open providers &amp; models
          </Link>
        );
      case 'routing':
        return (
          <Button size="sm" onClick={() => document.getElementById('ai-routes')?.scrollIntoView?.({ behavior: 'smooth' })}>
            Go to task routing
          </Button>
        );
      default:
        return canWrite && policy ? (
          <Button size="sm" variant="primary" loading={enable.isPending} onClick={() => enable.mutate(policy)}>
            Turn on AI analysis
          </Button>
        ) : null;
    }
  }

  return (
    <Panel title="Set up AI analysis" id="ai-setup">
      <ol className="ai-guide-steps">
        {steps.map((s, i) => (
          <li key={s.id} className={cx('ai-guide-step', s.done && 'done', i === current && 'current')} aria-current={i === current ? 'step' : undefined}>
            <span className="ai-guide-num" aria-hidden>
              {s.done ? <Check size={14} /> : i + 1}
            </span>
            <div className="ai-guide-text">
              <strong>{s.title}</strong>
              <span className="sr-only">{s.done ? ' (done)' : ' (not done yet)'}</span>
              {!s.done ? <span className="small muted">{s.hint}</span> : null}
            </div>
            {!s.done ? <div className="ai-guide-action">{action(s.id)}</div> : null}
          </li>
        ))}
      </ol>
      <InlineError error={enable.error} />
    </Panel>
  );
}
