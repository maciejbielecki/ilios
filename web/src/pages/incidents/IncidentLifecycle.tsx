// The stepper at the top of an incident: Detected → Analysed → Decision → Response → Resolved, with the
// step that needs you marked and one sentence saying what to do. The model is `buildLifecycle` (pure); this
// file only fetches what it needs (the timeline and the remediation actions are queries the page makes
// anyway, shared through the query keys) and puts buttons in the "next" slot.
//
// The header's own buttons (Resolve…, Mark for review…, Merge…) stay where they are. The buttons in the next slot
// open the same dialogs under different names ("Record a decision…", "Not sure: mark for review…") so that a screen
// reader hears two clearly different controls instead of two with the same name.

import { useMemo, type ReactNode } from 'react';
import { Link } from 'react-router';
import { asItems } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { AiAnalysis, Incident, ListResponse, RemediationAction } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Lifecycle } from '../../components/Lifecycle';
import { Button } from '../../components/ui';
import { buildLifecycle, type LifecycleModel } from './lifecycleModel';
import { useIncidentTimeline } from './IncidentTimeline';
import { t } from '../../i18n';

export type LifecycleTarget = 'ai' | 'remediation';

export interface IncidentLifecycleProps {
  incident: Incident;
  /** Open the Resolve… dialog / the Mark for review… dialog. Missing → the buttons are not offered. */
  onDecide?: () => void;
  onEscalate?: () => void;
  /** Scroll to a panel of the page (the page may have to switch its tab first). Missing → no such button. */
  onGoTo?: (target: LifecycleTarget) => void;
  /** On the Approvals page the link to Approvals would point at the page itself. */
  hideApprovalsLink?: boolean;
  className?: string;
}

/** The model of an incident's lifecycle from the queries the page already makes. */
export function useLifecycleModel(incident: Incident): LifecycleModel {
  const { can } = useAuth();
  const timeline = useIncidentTimeline(incident.id);
  // same query (and key) as the Remediation panel; without the permission the counters of the incident are used
  const actions = useApiQuery<ListResponse<RemediationAction>>(can('remediation:read') ? `/incidents/${incident.id}/remediations` : null, { limit: 200 }, { placeholderData: undefined });
  // same query (and key) as the AI panel: the stepper quotes the analysis the panel shows, not a verification
  const analyses = useApiQuery<ListResponse<AiAnalysis>>(`/incidents/${incident.id}/analyses`, undefined, { placeholderData: undefined });
  const list = analyses.data ? asItems(analyses.data).slice().sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)) : [];
  const primary = list.find((a) => a.task !== 'verification' && a.status === 'ok') ?? list[0] ?? null;
  const timelineItems = timeline.data ? asItems(timeline.data) : null;
  const actionItems = actions.data ? asItems(actions.data) : null;
  return useMemo(
    () => buildLifecycle({ incident, timeline: timelineItems, actions: actionItems, analysis: primary ? { verdict: primary.verdict, confidence: primary.confidence } : undefined }),
    // `now` is read on each rebuild: the captions are refreshed whenever the data is
    [incident, timelineItems, actionItems, primary],
  );
}

export function IncidentLifecycle({ incident, onDecide, onEscalate, onGoTo, hideApprovalsLink, className }: IncidentLifecycleProps) {
  const model = useLifecycleModel(incident);
  const { can } = useAuth();
  const writable = can('incidents:write');
  const f = model.focus;

  let next: ReactNode = null;
  if (f) {
    next = (
      <div className="stack-sm lc-next-body">
        <p className="lc-next-text">{f.text}</p>
        <div className="row lc-next-actions">
          {f.decide && writable && onDecide ? (
            <Button size="sm" variant="primary" onClick={onDecide}>
              {t('Record a decision…')}
            </Button>
          ) : null}
          {f.decide && writable && onEscalate ? (
            <Button size="sm" onClick={onEscalate}>
              {t('Not sure: mark for review…')}
            </Button>
          ) : null}
          {f.kind === 'approvals' && !hideApprovalsLink ? (
            <Link className="btn btn-sm btn-primary" to="/approvals">
              {t('Open approvals')}
            </Link>
          ) : null}
          {f.kind === 'actions-failed' && onGoTo ? (
            <Button size="sm" onClick={() => onGoTo('remediation')}>
              {t('Show the actions')}
            </Button>
          ) : null}
          {f.kind === 'ai-failed' && onGoTo ? (
            <Button size="sm" onClick={() => onGoTo('ai')}>
              {t('Go to AI analysis')}
            </Button>
          ) : null}
          {f.kind === 'decide' && onGoTo && can('ai:analyze') && incident.ai_status === 'none' ? (
            <Button size="sm" variant="ghost" onClick={() => onGoTo('ai')}>
              {t('Ask the AI first')}
            </Button>
          ) : null}
        </div>
        {model.alsoNeeds.map((a) => (
          <p key={a.kind} className="lc-also small">
            {a.text}{' '}
            {a.kind === 'approvals' ? (
              hideApprovalsLink ? null : <Link to="/approvals">{t('Open approvals')}</Link>
            ) : onGoTo ? (
              <button type="button" className="link-button" onClick={() => onGoTo('remediation')}>
                {t('Show the actions')}
              </button>
            ) : null}
          </p>
        ))}
      </div>
    );
  }

  return (
    <>
      <Lifecycle
        className={className}
        label={t('Incident progress')}
        steps={model.steps.map((s) => ({ ...s, next: f && f.step === s.id ? next : undefined }))}
      />
      {model.closedNote && !f ? <p className="lc-closed small muted">{model.closedNote}</p> : null}
    </>
  );
}
