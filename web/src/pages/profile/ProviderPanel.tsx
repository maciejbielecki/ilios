import { useState } from 'react';
import { LogIn } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation } from '../../api/hooks';
import { useAuthMethods } from '../../api/login';
import { useAuth } from '../../auth/AuthContext';
import { startSso } from '../../auth/sso';
import { BoolBadge } from '../../components/badges';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton, Panel } from '../../components/ui';
import { t } from '../../i18n';

/** Link between this account and the login provider; absent while there is neither. */
export function ProviderPanel() {
  const auth = useAuth();
  const toast = useToast();
  const [leaving, setLeaving] = useState(false);
  const methods = useAuthMethods();
  const provider = methods.data?.sso ?? null;
  const link = auth.me?.sso;
  const unlink = useApiMutation(() => api.del('/auth/oidc/link'), {
    onSuccess: async () => {
      toast.success(t('The link is removed'));
      await auth.refresh();
    },
    onError: (e) => toast.error(t('Could not remove the link'), errorMessage(e)),
  });
  if (!link || (!link.linked && !provider)) return null;
  const name = provider?.name ?? t('Login provider');
  const noPassword = auth.me?.has_password === false;

  async function start() {
    setLeaving(true);
    try {
      await startSso('link', '/profile');
    } catch (e) {
      toast.error(t('Could not open the login provider'), errorMessage(e));
      setLeaving(false);
    }
  }

  return (
    <Panel title={name} actions={<BoolBadge value={link.linked} yes={t('Linked')} no={t('Not linked')} />}>
      {link.linked ? (
        <div className="stack-sm">
          <p style={{ margin: 0 }}>
            {link.account ? t('You can sign in with the account {account}.', { account: link.account }) : t('You can sign in with your account there.')}
            {provider ? null : <> {t('This way in is switched off on the server at the moment.')}</>}
          </p>
          {noPassword ? <p className="muted" style={{ margin: 0 }}>{t('Set a password above before you remove the link. Otherwise you could not sign in any more.')}</p> : null}
          <div>
            <ConfirmButton
              disabled={noPassword}
              title={t('Remove the link')}
              message={t('Afterwards you sign in with your ILIOS user name and password only. Your account at {name} is not changed.', { name })}
              confirmLabel={t('Remove the link')}
              onConfirm={() => unlink.mutateAsync(undefined)}
            >
              {t('Remove the link')}
            </ConfirmButton>
          </div>
        </div>
      ) : (
        <div className="stack-sm">
          <p className="muted" style={{ margin: 0 }}>
            {t('Link your account to sign in through {name}. You sign in there once now, and then come back to this page.', { name })}
          </p>
          <div>
            <Button variant="primary" icon={<LogIn size={14} aria-hidden />} loading={leaving} onClick={() => void start()}>
              {t('Link with {name}', { name })}
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}
