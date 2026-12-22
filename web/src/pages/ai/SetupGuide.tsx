import { Link } from 'react-router';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { AiPolicy, AiStatusResponse, ListResponse, LlmModel, LlmRoute } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Lifecycle, type LifecycleStep } from '../../components/Lifecycle';
import { Button, InlineError, Panel } from '../../components/ui';
import { SETUP_LABEL } from './aiFlow';
import { policyBody } from './policyBody';
import { setupSteps } from './routing';
import { t } from '../../i18n';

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
    onSuccess: () => toast.success(t('AI analysis turned on')),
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
            {t('Add a provider')}
          </Link>
        ) : null;
      case 'model':
        return (
          <Link className="btn btn-secondary btn-sm" to="/ai/providers">
            {t('Open providers & models')}
          </Link>
        );
      case 'routing':
        return (
          <Button size="sm" onClick={() => document.getElementById('ai-routes')?.scrollIntoView?.({ behavior: 'smooth' })}>
            {t('Go to task routing')}
          </Button>
        );
      default:
        return canWrite && policy ? (
          <Button size="sm" variant="primary" loading={enable.isPending} onClick={() => enable.mutate(policy)}>
            {t('Turn on AI analysis')}
          </Button>
        ) : null;
    }
  }

  const lcSteps: LifecycleStep[] = steps.map((s, i) => ({
    id: s.id,
    label: SETUP_LABEL[s.id],
    state: s.done ? 'done' : i === current ? 'current' : 'upcoming',
    caption: s.done ? undefined : s.title,
    next:
      i === current ? (
        <span className="ai-guide-next">
          <span className="small muted">{s.hint}</span>
          {action(s.id)}
        </span>
      ) : undefined,
  }));

  return (
    <Panel title={t('Set up AI analysis')} id="ai-setup">
      <Lifecycle label={t('Steps to set up AI analysis')} steps={lcSteps} />
      <InlineError error={enable.error} />
    </Panel>
  );
}
