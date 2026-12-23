// The trip to the login provider (OpenID Connect) and back. The server builds the address, keeps the secrets and sends
// the browser back to a page of this console with `?sso=<result>` or `?sso_error=<code>`.

import { api } from '../api/client';
import { t } from '../i18n';

export type SsoTrip = 'login' | 'link' | 'confirm';

const RETURN_KEY = 'ilios.sso_return';

/** Only pages of this console: no other site, and nothing that a browser would read as one. */
export function safePath(path: string | null | undefined): string | null {
  // browsers drop tabs and line breaks from an address, so "/<tab>/evil" would become "//evil"
  // eslint-disable-next-line no-control-regex
  if (!path || !path.startsWith('/') || path.startsWith('//') || /[\\\x00-\x1f]/.test(path)) return null;
  return path;
}

/** What the server accepts as `return_to`; undefined = let the server choose. */
export function returnTo(path: string): string | undefined {
  const ok = safePath(path) !== null && path.length <= 512 && !path.startsWith('/api') && /^[!-~]+$/.test(path) && !/["#<>]/.test(path);
  return ok ? path : undefined;
}

/** Leaves the console; a separate object so that tests can watch it. */
export const browser = {
  go(url: string) {
    window.location.assign(url);
  },
};

/** The page to open after the sign-in, for the case that the second factor comes in between: the server forgets it then. */
export function rememberReturn(path: string) {
  try {
    if (safePath(path) && path !== '/') sessionStorage.setItem(RETURN_KEY, path);
    else sessionStorage.removeItem(RETURN_KEY);
  } catch {
    /* storage unavailable: the sign-in then ends on the first page */
  }
}

export function rememberedReturn(): string | null {
  try {
    return safePath(sessionStorage.getItem(RETURN_KEY));
  } catch {
    return null;
  }
}

/** Goes to the login provider. Resolves when the browser is on its way. */
export async function startSso(trip: SsoTrip, back?: string): Promise<void> {
  const { redirect_url } = await api.post<{ redirect_url: string }>(
    `/auth/oidc/${trip}/start`,
    { return_to: back === undefined ? undefined : returnTo(back) },
    trip === 'login' ? { skipAuthRedirect: true } : undefined,
  );
  if (!/^https?:\/\//i.test(redirect_url)) throw new Error(t('The server gave no usable address of the login provider.'));
  browser.go(redirect_url);
}

/** `search` without what the provider's return added to it. */
export function withoutSso(search: string): string {
  const sp = new URLSearchParams(search);
  sp.delete('sso');
  sp.delete('sso_error');
  const s = sp.toString();
  return s ? `?${s}` : '';
}

/** Why the trip to the provider failed (`sso_error`), and what to do. */
export function ssoErrorText(code: string): string {
  switch (code) {
    case 'sso_denied':
      return t('You cancelled, or the login provider refused the sign-in.');
    case 'sso_expired':
      return t('The sign-in took too long or was started in another browser. Try again.');
    case 'sso_failed':
      return t('ILIOS could not accept the answer of the login provider. Try again. If it happens again, an administrator finds the reason in the audit log.');
    case 'sso_unavailable':
      return t('The login provider does not answer. Try again later or use your password.');
    case 'sso_off':
      return t('Sign-in through a login provider is not set up on this server.');
    case 'sso_not_allowed':
      return t('There is no ILIOS account for you. Ask an administrator. If you have an account with a password, sign in with it and link it on your profile page.');
    case 'account_disabled':
      return t('This account is disabled. Ask an administrator.');
    case 'sso_already_linked':
      return t('Your ILIOS account, or the account at the login provider, is already linked.');
    case 'sso_wrong_account':
      return t('You signed in at the login provider as somebody else than the person linked with this account.');
    case 'sso_not_fresh':
      return t('The login provider did not ask for your password again, so this does not confirm that it is you. Confirm with your ILIOS password or a passkey.');
    case 'rate_limited':
      return t('Too many attempts. Wait a minute and try again.');
    default:
      return t('The sign-in through the login provider failed ({code}).', { code });
  }
}
