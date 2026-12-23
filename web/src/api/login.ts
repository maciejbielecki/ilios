// Types and requests of signing in: methods, passkeys, second factors and the login provider.

import { api } from './client';
import { useApiQuery } from './hooks';
import type { Role, SecondFactor, Timestamp, Uuid } from './types';

/** `GET /auth/methods`: what the sign-in page may offer. */
export interface AuthMethods {
  password: boolean;
  /** somebody has a passkey */
  passkey: boolean;
  sso: { name: string } | null;
  /** after a sign-in at the provider that needs a second factor */
  pending_second_factors: SecondFactor[];
}

export interface Passkey {
  id: Uuid;
  name: string;
  created_at: Timestamp;
  last_used_at: Timestamp | null;
  /** the host name it was made for */
  address: string;
  /** false when ILIOS is reached under another name now */
  usable: boolean;
}

export interface PasskeyList {
  items: Passkey[];
  /** why no passkey can be added, in words */
  unavailable: string | null;
}

/** What became of the link with the login provider after a password or the second factors changed; null or missing: there is none. */
export interface SsoLink {
  account: string;
  linked_at: Timestamp;
  /** false: it still opens the account */
  removed: boolean;
}

/** The setting with the web address of the console: passkeys and the login provider need it. */
export const WEB_ADDRESS_SETTING = '/settings?tab=general&setting=notifications.public_base_url';

export type AutoCreate = 'off' | 'mapped' | 'all';

export interface RoleRule {
  group: string;
  role: Role;
}

/** `GET /auth/oidc/provider`; the settings are missing while nothing is configured. */
export interface LoginProvider {
  configured: boolean;
  enabled?: boolean;
  name?: string;
  issuer?: string;
  client_id?: string;
  has_client_secret?: boolean;
  ca_pem?: string | null;
  scopes?: string;
  groups_claim?: string;
  role_mapping?: RoleRule[];
  auto_create?: AutoCreate;
  trusted_mfa?: string[];
  password_for_linked?: boolean;
  linked_users: number;
  redirect_uri: string | null;
  redirect_uri_problem: string | null;
}

/** Answer to a second factor or a confirmation. */
export type FactorAnswer = { code: string } | { passkey: unknown };

export function useAuthMethods({ enabled = true } = {}) {
  return useApiQuery<AuthMethods>('/auth/methods', undefined, { staleTime: 60_000, enabled });
}

export const passkeyOptions = {
  signIn: () => api.post<{ publicKey: unknown }>('/auth/passkeys/login/options', {}, { skipAuthRedirect: true }),
  secondFactor: () => api.post<{ publicKey: unknown }>('/auth/mfa/passkey/options', {}, { skipAuthRedirect: true }),
  confirm: () => api.post<{ publicKey: unknown }>('/auth/confirm/passkey/options', {}, { skipAuthRedirect: true, skipReauth: true }),
  register: () => api.post<{ publicKey: unknown }>('/auth/passkeys/register/options', {}),
};
