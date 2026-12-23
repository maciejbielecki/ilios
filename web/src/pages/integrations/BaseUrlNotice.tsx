import { Link } from 'react-router';
import { TriangleAlert } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { WEB_ADDRESS_SETTING } from '../../api/login';
import type { SettingsResponse } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { useToast } from '../../components/Toasts';
import { Button } from '../../components/ui';
import { t } from '../../i18n';

export const BASE_URL_KEY = 'notifications.public_base_url';

/** An address other people can open too: not this computer's own name for itself. */
export function shareableOrigin(origin: string): string | null {
  try {
    const u = new URL(origin);
    const local = u.hostname === 'localhost' || u.hostname.endsWith('.localhost') || u.hostname === '[::1]' || /^127\./.test(u.hostname);
    return /^https?:$/.test(u.protocol) && !local ? u.origin : null;
  } catch {
    return null;
  }
}

/** Without its own address the server sends messages that cannot link to the incident. */
export function BaseUrlNotice({ origin = window.location.origin }: { origin?: string }) {
  const { can } = useAuth();
  const toast = useToast();
  const q = useApiQuery<SettingsResponse>(can('settings:read') ? '/settings' : null, undefined, { staleTime: 60_000 });
  const save = useApiMutation((value: string) => api.put(`/settings/${encodeURIComponent(BASE_URL_KEY)}`, { value }), {
    invalidate: ['/settings'],
    onSuccess: () => toast.success(t('Address saved'), t('New messages link to the incident.')),
    onError: (e) => toast.error(t('Could not save the address'), errorMessage(e)),
  });
  const entry = q.data?.[BASE_URL_KEY];
  if (!entry || entry.value !== '') return null;
  const offer = can('settings:write') ? shareableOrigin(origin) : null;
  return (
    <div className="banner banner-warn base-url-notice" role="note">
      <TriangleAlert size={16} aria-hidden />
      <div className="grow">
        <strong>{t('Messages are sent without links.')}</strong>
        <div>
          {t('The server does not know the web address of this console, so nobody can open an incident from a message.')}{' '}
          {offer
            ? t('If other people reach the console at the address you are using now, save it.')
            : can('settings:write')
              ? t('Enter the address other people use in the settings. The one you are using now works only on this computer.')
              : t('Somebody who may change the settings can enter the address there.')}
        </div>
      </div>
      {offer ? (
        <Button loading={save.isPending} onClick={() => save.mutate(offer)}>
          {t('Use {address}', { address: offer })}
        </Button>
      ) : null}
      <Link to={WEB_ADDRESS_SETTING}>{t('Open settings')}</Link>
    </div>
  );
}
