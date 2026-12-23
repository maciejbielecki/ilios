import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, ApiError, setCsrfToken } from '../api/client';
import { pathMatches, refreshPaths } from '../api/hooks';
import type { Incident, WsFrame } from '../api/types';
import { ME_KEY, useAuth } from '../auth/AuthContext';
import { useToast } from '../components/Toasts';
import { incidentRef } from '../lib/format';
import { severityLabel } from '../lib/severity';
import { createCoalescingInvalidator, invalidationsForFrame, requiresFullResync } from './invalidation';
import { WsClient, type WsStatus } from './ws';
import { t } from '../i18n';

type Listener = (f: WsFrame) => void;

interface RealtimeApi {
  status: WsStatus;
  subscribe(l: Listener): () => void;
}

/** Exported for tests, which stand in for the socket. */
export const RealtimeContext = createContext<RealtimeApi>({ status: 'idle', subscribe: () => () => undefined });

export function RealtimeProvider({ children }: { children: ReactNode }) {
  const { user, can } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();
  const [status, setStatus] = useState<WsStatus>('idle');
  const listeners = useRef(new Set<Listener>());
  const canReadIncidents = can('incidents:read');
  const toastRef = useRef(toast);
  toastRef.current = toast;

  const userId = user?.id ?? null;

  useEffect(() => {
    if (!userId) {
      setStatus('idle');
      return;
    }
    const inv = createCoalescingInvalidator((prefixes) => void refreshPaths(qc, (p) => prefixes.some((x) => pathMatches(p, x))), 2000);
    const client = new WsClient({
      onStatus: setStatus,
      onAuthFailure: (status) => {
        const signOut = () => {
          // same as a 401 on a data request (AuthProvider's unauthorized handler)
          setCsrfToken(null);
          qc.setQueryData(ME_KEY, null);
        };
        if (status === 401) {
          signOut();
          return;
        }
        // 403: only a dead session means signed out; a permission problem leaves the user in place
        api.get('/auth/me', undefined, { skipAuthRedirect: true }).catch((e: unknown) => {
          if (e instanceof ApiError && e.status === 401) signOut();
        });
      },
      onReconnected: () => void refreshPaths(qc, (p) => p !== 'auth'),
      onFrame: (f) => {
        if (requiresFullResync(f)) void refreshPaths(qc, (p) => p !== 'auth');
        else inv.push(invalidationsForFrame(f));
        listeners.current.forEach((l) => l(f));
        if (f.type === 'incident_created' && canReadIncidents && typeof f.data?.incident_id === 'string') {
          const id = f.data.incident_id;
          api
            .get<Incident>(`/incidents/${id}`)
            .then((inc) =>
              toastRef.current.push(
                {
                  tone: 'incident',
                  title: t('New incident {ref} · {severity}', { ref: incidentRef(inc), severity: severityLabel(inc.severity) }),
                  body: inc.title,
                  href: `/incidents/${id}`,
                },
                10000,
              ),
            )
            .catch(() =>
              toastRef.current.push({ tone: 'incident', title: t('New incident opened'), href: `/incidents/${id}` }, 10000),
            );
        }
      },
    });
    client.start();
    return () => {
      client.stop();
      inv.dispose();
    };
  }, [userId, qc, canReadIncidents]);

  const subscribe = useCallback((l: Listener) => {
    listeners.current.add(l);
    return () => {
      listeners.current.delete(l);
    };
  }, []);
  const value = useMemo<RealtimeApi>(() => ({ status, subscribe }), [status, subscribe]);
  return <RealtimeContext.Provider value={value}>{children}</RealtimeContext.Provider>;
}

export function useRealtime(): RealtimeApi {
  return useContext(RealtimeContext);
}

/** Subscribe to frames while mounted. The handler may change between renders. */
export function useRealtimeFrames(handler: Listener, enabled = true): void {
  const { subscribe } = useRealtime();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => {
    if (!enabled) return;
    return subscribe((f) => ref.current(f));
  }, [subscribe, enabled]);
}
