import { useState } from 'react';
import { Link } from 'react-router';
import { Check, X } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { Agent, AiStatusResponse, ListResponse, NotificationChannel, NotificationPolicy } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Button } from '../../components/ui';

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
    steps.push({ id: 'host', title: 'Add your first host', why: 'ILIOS sees nothing until an agent reports from a computer you want to watch.', to: '/agents/enroll', done: f.agentCount > 0 });
  }
  if (f.channels && f.policies) {
    steps.push({ id: 'notify', title: 'Get notified', why: 'Send new incidents to e-mail, chat or a webhook so you do not have to watch this screen.', to: '/notifications', done: notificationsConfigured(f.channels, f.policies) });
  }
  steps.push({ id: 'mfa', title: 'Protect your account with MFA', why: 'A second factor keeps your account safe even if the password leaks.', to: '/profile', done: f.mfaEnabled });
  if (f.ai) {
    steps.push({ id: 'ai', title: 'Turn on AI analysis', why: 'An LLM explains incidents and suggests next steps.', to: '/ai', done: aiUsable(f.ai), optional: true });
  }
  return steps;
}

/** Visible while any required step is open. */
export function setupComplete(steps: SetupStep[]): boolean {
  return steps.filter((s) => !s.optional).every((s) => s.done);
}

const dismissKey = (userId: string) => `ilios.getStarted.dismissed.${userId}`;

function readDismissed(userId: string): boolean {
  try {
    return window.localStorage.getItem(dismissKey(userId)) === '1';
  } catch {
    return false;
  }
}

export function GetStarted() {
  const { can, user, me } = useAuth();
  const userId = user?.id ?? '';
  const [dismissed, setDismissed] = useState(() => readDismissed(userId));

  const agents = useApiQuery<ListResponse<Agent>>(can('agents:read') && can('agents:enroll') && !dismissed ? '/agents' : null, { limit: 1 }, { staleTime: 60_000 });
  const channels = useApiQuery<ListResponse<NotificationChannel>>(can('integrations:read') && !dismissed ? '/notifications/channels' : null, { limit: 500 }, { staleTime: 60_000 });
  const policies = useApiQuery<ListResponse<NotificationPolicy>>(can('integrations:read') && !dismissed ? '/notifications/policies' : null, { limit: 500 }, { staleTime: 60_000 });
  const ai = useApiQuery<AiStatusResponse>(can('ai:read') && !dismissed ? '/ai/status' : null, undefined, { staleTime: 60_000 });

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
  );
  if (steps.length === 0 || setupComplete(steps)) return null;

  const dismiss = () => {
    try {
      window.localStorage.setItem(dismissKey(userId), '1');
    } catch {
      /* storage unavailable: dismiss for this visit only */
    }
    setDismissed(true);
  };

  return (
    <section className="panel get-started" aria-labelledby="get-started-title">
      <div className="panel-head">
        <h2 className="panel-title" id="get-started-title">
          Get started
        </h2>
        <Button variant="ghost" icon={<X size={14} aria-hidden />} onClick={dismiss} aria-label="Dismiss the Get started checklist">
          Dismiss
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
              {s.optional ? <span className="faint small"> (optional)</span> : null}
              {s.done ? <span className="sr-only"> — done</span> : null}
              <span className="get-started-why muted small">{s.why}</span>
            </span>
          </li>
        ))}
      </ol>
    </section>
  );
}
