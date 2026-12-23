// "Often switched off": computers such as laptops, whose going offline is no news. The server then sends no
// notification about it (`PATCH /agents/{id}` `often_off`).

import { api, errorMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import type { Agent } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Button, Switch } from '../../components/ui';
import { t } from '../../i18n';

function useOftenOff(agent: Agent) {
  const toast = useToast();
  return useApiMutation((often_off: boolean) => api.patch<Agent>(`/agents/${agent.id}`, { often_off }), {
    invalidate: ['/agents', '/dashboard'],
    onSuccess: (_r, on) =>
      on
        ? toast.success(t('Marked as often switched off'), t('No notification is sent when this computer goes offline.'))
        : toast.success(t('No longer marked as often switched off'), t('A notification is sent again when this computer goes offline.')),
    onError: (e) => toast.error(t('Could not save'), errorMessage(e)),
  });
}

export function OftenOffSwitch({ agent }: { agent: Agent }) {
  const save = useOftenOff(agent);
  return (
    <Switch
      checked={agent.often_off === true}
      disabled={save.isPending}
      onChange={(v) => save.mutate(v)}
      label={t('Often switched off (for example a laptop)')}
      hint={t('When on, no notification is sent when this computer goes offline or comes back. Events are still collected and checked whenever it is on.')}
    />
  );
}

/** Beside "this computer is silent": the moment when somebody knows that it is only a laptop at home. */
export function OftenOffOffer({ agent }: { agent: Agent }) {
  const save = useOftenOff(agent);
  if (agent.status !== 'active' || agent.online || agent.often_off) return null;
  return (
    <div className="row small often-off-offer">
      <span>{t('Is this computer often switched off, for example a laptop? Then nobody needs a notification each time.')}</span>
      <Button size="sm" loading={save.isPending} onClick={() => save.mutate(true)}>
        {t('Mark as often switched off')}
      </Button>
    </div>
  );
}
