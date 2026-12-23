import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { PasskeyList, SsoLink } from '../../api/login';
import { Time } from '../../components/badges';
import { QueryState } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton } from '../../components/ui';
import { t } from '../../i18n';
import { T } from '../../i18n/T';
import { PasskeyRows } from './PasskeysPanel';
import type { WaysLeft } from './waysLeft';

function Passkeys() {
  const q = useApiQuery<PasskeyList>('/auth/passkeys');
  return (
    <>
      <p style={{ margin: 0 }}>{t('Your new password is set. These passkeys still let their owner in without it. Remove every one that you do not know.')}</p>
      <QueryState query={q}>{(d) => (d.items.length ? <PasskeyRows items={d.items} /> : <p className="muted">{t('There are no passkeys any more.')}</p>)}</QueryState>
    </>
  );
}

function ProviderLink({ link }: { link: SsoLink }) {
  const toast = useToast();
  // the caller loads the account again when the window is closed: before that it would vanish with the passkeys in it
  const unlink = useApiMutation(() => api.del('/auth/oidc/link'), {
    onSuccess: () => toast.success(t('The link is removed')),
    onError: (e) => toast.error(t('Could not remove the link'), errorMessage(e)),
  });
  if (unlink.isSuccess) return <p style={{ margin: 0 }} role="status">{t('The login provider no longer opens your account.')}</p>;
  return (
    <>
      <p style={{ margin: 0 }}>
        <T
          text="Your account is linked with the account {account} at the login provider since {time}. Whoever signs in there gets in without the new password."
          values={{ account: <strong>{link.account}</strong>, time: <Time value={link.linked_at} absolute /> }}
        />{' '}
        {t('Remove the link if you did not make it yourself. You can also do that later on your profile page.')}
      </p>
      <div>
        <ConfirmButton title={t('Remove the link')} message={t('Afterwards the login provider does not open your ILIOS account any more. Your account there is not changed.')} confirmLabel={t('Remove the link')} onConfirm={() => unlink.mutateAsync(undefined)}>
          {t('Remove the link')}
        </ConfirmButton>
      </div>
    </>
  );
}

/** After a password change: passkeys and the link with the login provider stay valid, also when somebody else added them. */
export function OtherWaysIn({ ways, onDone }: { ways: WaysLeft; onDone: () => void }) {
  return (
    <div className="stack-sm">
      {ways.passkeys ? <Passkeys /> : null}
      {ways.sso ? <ProviderLink link={ways.sso} /> : null}
      <div className="form-actions">
        <Button variant="primary" onClick={onDone}>
          {ways.sso ? t('Continue') : t('I know all of them')}
        </Button>
      </div>
    </div>
  );
}
