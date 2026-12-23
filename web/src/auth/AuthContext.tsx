// Session state: `GET /auth/me` is the source of truth. Login is
// `POST /auth/login` → optional `POST /auth/mfa/verify`. The CSRF token from
// any of these responses is handed to the fetch wrapper.

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from '../api/client';
import type { FactorAnswer } from '../api/login';
import type { LoginResponse, MeResponse, Permission, User } from '../api/types';

export const ME_KEY = ['auth', 'me'] as const;
export const SETUP_KEY = ['auth', 'setup-status'] as const;

/** The server could not say who is signed in: it, or its database, is away. The session itself may still be valid. */
export interface Outage {
  error: ApiError;
  /** When the next attempt starts (ms since 1970). */
  nextTry: number;
  trying: boolean;
}

export interface AuthState {
  /** null = not authenticated; undefined = still loading */
  me: MeResponse | null | undefined;
  user: User | null;
  permissions: ReadonlySet<Permission>;
  meError: ApiError | null;
  /** Set until the first answer about the session; the console waits and asks again by itself. */
  outage: Outage | null;
  /** Ask now instead of waiting for the next attempt. */
  retryNow(): void;
  /** True after an explicit sign-out, until the next successful login. */
  signedOut: boolean;
  needsSetup: boolean | undefined;
  setupError: ApiError | null;
  can(p: Permission): boolean;
  canAny(ps: readonly Permission[]): boolean;
  login(username: string, password: string): Promise<LoginResponse>;
  /** Signs in with a passkey alone (the answer of the browser). */
  loginPasskey(credential: unknown): Promise<void>;
  /** The second factor after a password or a sign-in at the provider. */
  verifyMfa(answer: FactorAnswer): Promise<void>;
  logout(): Promise<void>;
  refresh(): Promise<unknown>;
}

const LAST_USER_KEY = 'ilios.last_user_id';

/** Id of the user whose session was last seen in this tab (survives the session expiring). */
export function lastSignedInUserId(): string | null {
  try {
    return sessionStorage.getItem(LAST_USER_KEY);
  } catch {
    return null;
  }
}

function rememberUser(id: string) {
  try {
    sessionStorage.setItem(LAST_USER_KEY, id);
  } catch {
    /* storage unavailable: the redirect target then falls back to / */
  }
}

const Ctx = createContext<AuthState | null>(null);

async function fetchMe(): Promise<MeResponse | null> {
  try {
    const me = await api.get<MeResponse>('/auth/me', undefined, { skipAuthRedirect: true });
    setCsrfToken(me.csrf_token);
    return me;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      setCsrfToken(null);
      return null;
    }
    throw e;
  }
}

/** Any answer but "you are not signed in" to a question everybody may ask means that the server has a problem. */
function serverDown(e: ApiError | null): boolean {
  return !!e && (e.status === 0 || e.status >= 500 || e.isBusy);
}

/** Ask again by itself while there is no answer yet. */
const untilAnswered = (q: { state: { data: unknown; status: string; error: ApiError | null } }): number | false =>
  q.state.data === undefined && q.state.status === 'error' && serverDown(q.state.error) ? q.state.error!.retryDelay : false;

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  // Set synchronously by logout(): the cached /auth/me reaches `useAuth()` only on a later tick,
  // and a navigation to /login in between must not see the old session.
  const [signedOut, setSignedOut] = useState(false);

  const setup = useQuery<{ needs_setup: boolean }, ApiError>({
    queryKey: SETUP_KEY,
    queryFn: () => api.get('/setup/status', undefined, { skipAuthRedirect: true }),
    staleTime: Infinity,
    retry: 1,
    refetchInterval: untilAnswered,
  });

  const meQ = useQuery<MeResponse | null, ApiError>({
    queryKey: ME_KEY,
    queryFn: fetchMe,
    staleTime: 60_000,
    refetchInterval: untilAnswered,
    retry: (n, e) => !(e instanceof ApiError && e.status < 500 && e.status !== 0) && n < 1,
    // when /setup/status itself is unreachable (network / 5xx) there is no point probing /auth/me;
    // a 4xx there (endpoint missing) still lets an existing session through
    enabled: setup.data ? !setup.data.needs_setup : setup.isError && !serverDown(setup.error),
  });

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setCsrfToken(null);
      qc.setQueryData(ME_KEY, null);
    });
    return () => setUnauthorizedHandler(null);
  }, [qc]);

  const signedIn = useCallback(async () => {
    setSignedOut(false);
    qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' });
    await qc.invalidateQueries({ queryKey: ME_KEY });
  }, [qc]);

  const login = useCallback(
    async (username: string, password: string) => {
      const r = await api.post<LoginResponse>('/auth/login', { username, password }, { skipAuthRedirect: true });
      if (r.csrf_token) setCsrfToken(r.csrf_token);
      if (!r.mfa_required) await signedIn();
      return r;
    },
    [signedIn],
  );

  const loginPasskey = useCallback(
    async (credential: unknown) => {
      const r = await api.post<LoginResponse>('/auth/passkeys/login', { credential }, { skipAuthRedirect: true });
      if (r?.csrf_token) setCsrfToken(r.csrf_token);
      await signedIn();
    },
    [signedIn],
  );

  const verifyMfa = useCallback(
    async (answer: FactorAnswer) => {
      const r = await api.post<{ csrf_token: string }>('/auth/mfa/verify', answer, { skipAuthRedirect: true });
      if (r?.csrf_token) setCsrfToken(r.csrf_token);
      await signedIn();
    },
    [signedIn],
  );

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout', undefined, { skipAuthRedirect: true });
    } finally {
      setCsrfToken(null);
      setSignedOut(true);
      // Order matters. `qc.clear()` would detach the observer of ME_KEY from its query, so the
      // `null` written afterwards would never reach `useAuth()` and the shell stayed signed in
      // (the login page then bounced back to `/`). Flip the session first, then drop the data.
      await qc.cancelQueries();
      qc.setQueryData(ME_KEY, null);
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' });
    }
  }, [qc]);

  const seenUserId = meQ.data?.user.id;
  useEffect(() => {
    if (seenUserId && !signedOut) rememberUser(seenUserId);
  }, [seenUserId, signedOut]);

  // before the first answer only; a later failure leaves the session that is known
  const waiting = signedOut ? null : setup.data === undefined && serverDown(setup.error) ? setup : meQ.data === undefined && serverDown(meQ.error) ? meQ : null;
  const outageError = waiting?.error ?? null;
  const failedAt = waiting?.errorUpdatedAt ?? 0;
  const trying = waiting?.isFetching ?? false;
  const refetch = waiting?.refetch;
  const outage = useMemo<Outage | null>(() => (outageError ? { error: outageError, nextTry: failedAt + outageError.retryDelay, trying } : null), [outageError, failedAt, trying]);
  const retryNow = useCallback(() => void refetch?.(), [refetch]);

  const value = useMemo<AuthState>(() => {
    let me: MeResponse | null | undefined;
    if (signedOut) me = null;
    else if (setup.isPending) me = undefined;
    else if (setup.data?.needs_setup) me = null;
    else if (outage || meQ.isPending) me = undefined;
    else me = meQ.data ?? null;
    const perms = new Set<Permission>(me?.permissions ?? []);
    return {
      me,
      user: me?.user ?? null,
      permissions: perms,
      meError: meQ.error ?? null,
      outage,
      retryNow,
      signedOut,
      needsSetup: setup.data?.needs_setup,
      setupError: setup.error ?? null,
      can: (p) => perms.has(p),
      canAny: (ps) => ps.some((p) => perms.has(p)),
      login,
      loginPasskey,
      verifyMfa,
      logout,
      refresh: () => qc.invalidateQueries({ queryKey: ME_KEY }),
    };
  }, [signedOut, outage, retryNow, setup.isPending, setup.data, setup.error, meQ.data, meQ.error, meQ.isPending, login, loginPasskey, verifyMfa, logout, qc]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const c = useContext(Ctx);
  if (!c) throw new Error('useAuth outside AuthProvider');
  return c;
}

/** Convenience: does the current user hold permission `p`? */
export function useCan(p: Permission): boolean {
  return useAuth().can(p);
}
