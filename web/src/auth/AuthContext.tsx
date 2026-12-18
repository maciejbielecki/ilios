// Session state: `GET /auth/me` is the source of truth. Login is
// `POST /auth/login` → optional `POST /auth/mfa/verify`. The CSRF token from
// any of these responses is handed to the fetch wrapper.

import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from '../api/client';
import type { LoginResponse, MeResponse, Permission, User } from '../api/types';

export const ME_KEY = ['auth', 'me'] as const;
export const SETUP_KEY = ['auth', 'setup-status'] as const;

export interface AuthState {
  /** null = not authenticated; undefined = still loading */
  me: MeResponse | null | undefined;
  user: User | null;
  permissions: ReadonlySet<Permission>;
  meError: ApiError | null;
  needsSetup: boolean | undefined;
  setupError: ApiError | null;
  can(p: Permission): boolean;
  canAny(ps: readonly Permission[]): boolean;
  login(username: string, password: string): Promise<LoginResponse>;
  verifyMfa(code: string): Promise<void>;
  logout(): Promise<void>;
  refresh(): Promise<unknown>;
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

function serverDown(e: ApiError | null): boolean {
  return !!e && (e.status === 0 || e.status >= 500);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();

  const setup = useQuery<{ needs_setup: boolean }, ApiError>({
    queryKey: SETUP_KEY,
    queryFn: () => api.get('/setup/status', undefined, { skipAuthRedirect: true }),
    staleTime: Infinity,
    retry: 1,
  });

  const meQ = useQuery<MeResponse | null, ApiError>({
    queryKey: ME_KEY,
    queryFn: fetchMe,
    staleTime: 60_000,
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

  const login = useCallback(
    async (username: string, password: string) => {
      const r = await api.post<LoginResponse>('/auth/login', { username, password }, { skipAuthRedirect: true });
      if (r.csrf_token) setCsrfToken(r.csrf_token);
      if (!r.mfa_required) {
        qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' });
        await qc.invalidateQueries({ queryKey: ME_KEY });
      }
      return r;
    },
    [qc],
  );

  const verifyMfa = useCallback(
    async (code: string) => {
      const r = await api.post<{ csrf_token: string }>('/auth/mfa/verify', { code }, { skipAuthRedirect: true });
      if (r?.csrf_token) setCsrfToken(r.csrf_token);
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' });
      await qc.invalidateQueries({ queryKey: ME_KEY });
    },
    [qc],
  );

  const logout = useCallback(async () => {
    try {
      await api.post('/auth/logout', undefined, { skipAuthRedirect: true });
    } finally {
      setCsrfToken(null);
      qc.clear();
      qc.setQueryData(ME_KEY, null);
    }
  }, [qc]);

  const value = useMemo<AuthState>(() => {
    let me: MeResponse | null | undefined;
    if (setup.isPending) me = undefined;
    else if (setup.data?.needs_setup) me = null;
    else if (setup.isError && serverDown(setup.error)) me = null;
    else if (meQ.isPending) me = undefined;
    else if (meQ.isError) me = null;
    else me = meQ.data ?? null;
    const perms = new Set<Permission>(me?.permissions ?? []);
    return {
      me,
      user: me?.user ?? null,
      permissions: perms,
      meError: meQ.error ?? null,
      needsSetup: setup.data?.needs_setup,
      setupError: setup.error ?? null,
      can: (p) => perms.has(p),
      canAny: (ps) => ps.some((p) => perms.has(p)),
      login,
      verifyMfa,
      logout,
      refresh: () => qc.invalidateQueries({ queryKey: ME_KEY }),
    };
  }, [setup.isPending, setup.isError, setup.data, setup.error, meQ.data, meQ.error, meQ.isPending, meQ.isError, login, verifyMfa, logout, qc]);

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
