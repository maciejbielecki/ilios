import { useState } from 'react';
import { Link } from 'react-router';
import { Check, ShieldCheck, X } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, AiStatusResponse, ListResponse, NotificationChannel, NotificationPolicy } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Button } from '../../components/ui';
import { t } from '../../i18n';

export interface SetupStep {
  id: 'host' | 'notify' | 'mfa' | 'ai';
  title: string;
  why: string;
  to: string;
  done: boolean;
  optional?: boolean;
}

/** `null` = unknown (no permission or the query failed): the step is left out. */
export interface SetupFacts {
  agentCount: number | null;
  channels: NotificationChannel[] | null;
  policies: NotificationPolicy[] | null;
  mfaEnabled: boolean;
  ai: AiStatusResponse | null;
}

/** True when an enabled policy sends to an enabled channel. */
export function notificationsConfigured(channels: NotificationChannel[], policies: NotificationPolicy[]): boolean {
  const on = new Set(channels.filter((c) => c.enabled).map((c) => c.id));
  return policies.some((p) => p.enabled && p.channel_ids.some((id) => on.has(id)));
}

export function aiUsable(s: AiStatusResponse): boolean {
  return s.enabled && s.service_running && s.routes_configured > 0;
}

export function buildSteps(f: SetupFacts, can: { enroll: boolean }): SetupStep[] {
  const steps: SetupStep[] = [];
  if (can.enroll && f.agentCount !== null) {
    steps.push({ id: 'host', title: t('Add your first computer'), why: t('ILIOS sees nothing until an agent reports from a computer you want to watch.'), to: '/agents/enroll', done: f.agentCount > 0 });
  }
  if (f.channels && f.policies) {
    steps.push({ id: 'notify', title: t('Get notified'), why: t('Send new incidents to e-mail, chat or a webhook so you do not have to watch this screen.'), to: '/notifications', done: notificationsConfigured(f.channels, f.policies) });
  }
  steps.push({ id: 'mfa', title: t('Protect your account with MFA'), why: t('A second factor keeps your account safe even if the password leaks.'), to: '/profile', done: f.mfaEnabled });
  if (f.ai) {
    steps.push({ id: 'ai', title: t('Turn on AI analysis'), why: t('An LLM explains incidents and suggests next steps.'), to: '/ai', done: aiUsable(f.ai), optional: true });
  }
  return steps;
}

/** Visible while any required step is open. */
export function setupComplete(steps: SetupStep[]): boolean {
  return steps.filter((s) => !s.optional).every((s) => s.done);
}

const dismissKey = (userId: string) => 'ilios.getStarted.dismissed.' + userId;

function readDismissed(userId: string): boolean {
  try {
    return window.localStorage.getItem(dismissKey(userId)) === '1';
  } catch {
    return false;
  }
}

/**
 * The first-run checklist. With `only`, just those steps and a compact one-line form: the Overview's pipeline
 * already carries "Add computer", "Set up notifications" and "Turn on AI analysis" on its own stages, so it asks
 * for `only={['mfa']}` (MFA is about the account, not a stage). Dismissal is shared and remembered per user.
 */
export function GetStarted({ only }: { only?: readonly SetupStep['id'][] } = {}) {
  const want = (id: SetupStep['id']) => !only || only.includes(id);
  const { can, user, me } = useAuth();
  const userId = user?.id ?? '';
  const [dismissed, setDismissed] = useState(() => readDismissed(userId));

  const agents = useApiQuery<ListResponse<Agent>>(want('host') && can('agents:read') && can('agents:enroll') && !dismissed ? '/agents' : null, { limit: 1 }, { staleTime: 60_000 });
  const channels = useApiQuery<ListResponse<NotificationChannel>>(want('notify') && can('integrations:read') && !dismissed ? '/notifications/channels' : null, { limit: 500 }, { staleTime: 60_000 });
  const policies = useApiQuery<ListResponse<NotificationPolicy>>(want('notify') && can('integrations:read') && !dismissed ? '/notifications/policies' : null, { limit: 500 }, { staleTime: 60_000 });
  const ai = useApiQuery<AiStatusResponse>(want('ai') && can('ai:read') && !dismissed ? '/ai/status' : null, undefined, { staleTime: 60_000 });

  if (dismissed || !userId) return null;
  if ([agents, channels, policies].some((q) => q.isLoading)) return null;

  const steps = buildSteps(
    {
      agentCount: agents.data ? totalOf(agents.data) : null,
      channels: channels.data && policies.data ? asItems(channels.data) : null,
      policies: channels.data && policies.data ? asItems(policies.data) : null,
      mfaEnabled: !!(me?.mfa_enabled ?? user?.mfa_enabled),
      ai: ai.data ?? null,
    },
    { enroll: can('agents:enroll') },
  ).filter((st) => want(st.id));
  if (steps.length === 0 || setupComplete(steps)) return null;

  const dismiss = () => {
    try {
      window.localStorage.setItem(dismissKey(userId), '1');
    } catch {
      /* storage unavailable: dismiss for this visit only */
    }
    setDismissed(true);
  };

  if (only) {
    return (
      <section className="ov-nudge" aria-label={t('Account security')}>
        <ShieldCheck size={16} aria-hidden />
        <ul className="ov-nudge-list">
          {steps
            .filter((st) => !st.done)
            .map((st) => (
              <li key={st.id}>
                <Link to={st.to} className="get-started-title">
                  {st.title}
                </Link>{' '}
                <span className="muted small">{st.why}</span>
              </li>
            ))}
        </ul>
        <Button variant="ghost" size="sm" icon={<X size={14} aria-hidden />} onClick={dismiss} aria-label={t('Dismiss this reminder')}>
          {t('Dismiss')}
        </Button>
      </section>
    );
  }

  return (
    <section className="panel get-started" aria-labelledby="get-started-title">
      <div className="panel-head">
        <h2 className="panel-title" id="get-started-title">
          {t('Get started')}
        </h2>
        <Button variant="ghost" icon={<X size={14} aria-hidden />} onClick={dismiss} aria-label={t('Dismiss the Get started checklist')}>
          {t('Dismiss')}
        </Button>
      </div>
      <ol className="get-started-list">
        {steps.map((s, n) => (
          <li key={s.id} className={s.done ? 'get-started-step is-done' : 'get-started-step'}>
            <span className="get-started-mark" aria-hidden>
              {s.done ? <Check size={13} /> : n + 1}
            </span>
            <span className="get-started-body">
              <Link to={s.to} className="get-started-title">
                {s.title}
              </Link>
              {s.optional ? <span className="faint small">{' '}{t('(optional)')}</span> : null}
              {s.done ? <span className="sr-only">{' '}{t('— done')}</span> : null}
              <span className="get-started-why muted small">{s.why}</span>
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}
