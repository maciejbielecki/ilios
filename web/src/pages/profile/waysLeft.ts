// After a password change: what still opens the account without the new password.

import type { SsoLink } from '../../api/login';
import { t } from '../../i18n';

export interface WaysLeft {
  passkeys: boolean;
  sso: SsoLink | null;
}

/** From the answer of `POST /auth/password`; null when nothing but the password opens the account. */
export function waysLeft(r: { passkeys?: number; sso?: SsoLink | null } | null | undefined): WaysLeft | null {
  const sso = r?.sso && !r.sso.removed ? r.sso : null;
  return r?.passkeys || sso ? { passkeys: !!r?.passkeys, sso } : null;
}

export const waysTitle = (w: WaysLeft): string => (w.sso ? t('Check the other ways into your account') : t('Check your passkeys'));
