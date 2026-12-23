// TanStack Query helpers. Every server-state query uses the key
// `[path, params]`, where `path` is the REST path without `/api/v1` and
// without query string. Invalidation (after mutations and from WebSocket
// frames) works on path prefixes, see `invalidatePaths`.

import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
  type UseMutationOptions,
  type UseQueryOptions,
} from '@tanstack/react-query';
import { api, ApiError, type QueryParams } from './client';

export type ApiQueryKey = readonly [string, QueryParams];

export function apiKey(path: string, params?: QueryParams): ApiQueryKey {
  return [path, params ?? {}] as const;
}

type ExtraQueryOptions<T> = Omit<UseQueryOptions<T, ApiError, T, ApiQueryKey>, 'queryKey' | 'queryFn'>;

/** While the server or its database is away a query asks again by itself; otherwise at the interval it wants. */
type Interval<T> = UseQueryOptions<T, ApiError, T, ApiQueryKey>['refetchInterval'];
export function retryInOutage<T>(wanted: Interval<T>): Interval<T> {
  return (q) => {
    const e = q.state.error;
    if (q.state.status === 'error' && e instanceof ApiError && e.isOutage) return e.retryDelay;
    return typeof wanted === 'function' ? wanted(q) : wanted;
  };
}

/** GET `path` with `params`. Pass `null` as path to disable the query. */
export function useApiQuery<T>(path: string | null, params?: QueryParams, options?: ExtraQueryOptions<T>) {
  return useQuery<T, ApiError, T, ApiQueryKey>({
    queryKey: apiKey(path ?? '', params),
    queryFn: ({ signal }) => api.get<T>(path as string, params, { signal }),
    ...options,
    enabled: path !== null && (options?.enabled ?? true),
    refetchInterval: retryInOutage(options?.refetchInterval),
  });
}

/** True when `keyPath` equals `prefix` or lies below it (segment aware). */
export function pathMatches(keyPath: string, prefix: string): boolean {
  if (prefix === '' || prefix === '/') return true;
  const p = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  return keyPath === p || keyPath.startsWith(`${p}/`);
}

/** Invalidate every query whose path lies under one of `prefixes`. */
export function invalidatePaths(qc: QueryClient, prefixes: readonly string[]): Promise<void> {
  if (prefixes.length === 0) return Promise.resolve();
  return qc.invalidateQueries({
    predicate: (q) => {
      const k = q.queryKey[0];
      return typeof k === 'string' && prefixes.some((p) => pathMatches(k, p));
    },
  });
}

/** Queries that get one more refetch once the request they are waiting for has answered. */
const followUps = new WeakMap<QueryClient, Set<string>>();

/**
 * Like `invalidatePaths`, but a request that is under way is left alone: aborting it frees only the browser, the
 * server finishes the SQL anyway and gets a second one on top. Its answer may predate the change, so such a query
 * is asked once more after it has settled; further calls in the meantime add nothing.
 */
export async function refreshPaths(qc: QueryClient, match: (path: string) => boolean): Promise<void> {
  const mine = (q: { queryKey: readonly unknown[] }) => typeof q.queryKey[0] === 'string' && match(q.queryKey[0]);
  const waiting = followUps.get(qc) ?? new Set<string>();
  followUps.set(qc, waiting);
  const again = qc
    .getQueryCache()
    .findAll({ predicate: (q) => mine(q) && q.state.fetchStatus === 'fetching' && !waiting.has(q.queryHash) })
    .map((q) => q.queryHash);
  again.forEach((h) => waiting.add(h));
  const busy = new Set(again);
  await qc.invalidateQueries({ predicate: mine }, { cancelRefetch: false });
  if (busy.size === 0) return;
  again.forEach((h) => waiting.delete(h));
  await qc.invalidateQueries({ predicate: (q) => busy.has(q.queryHash) }, { cancelRefetch: false });
}

interface ApiMutationOptions<TVars, TRes> extends Omit<UseMutationOptions<TRes, ApiError, TVars>, 'mutationFn'> {
  /** Path prefixes to invalidate after success. */
  invalidate?: string[] | ((vars: TVars, res: TRes) => string[]);
}

/** A mutation with automatic invalidation of the given path prefixes. */
export function useApiMutation<TVars = void, TRes = unknown>(
  fn: (vars: TVars) => Promise<TRes>,
  options: ApiMutationOptions<TVars, TRes> = {},
) {
  const qc = useQueryClient();
  const { invalidate, onSuccess, ...rest } = options;
  return useMutation<TRes, ApiError, TVars>({
    mutationFn: fn,
    ...rest,
    onSuccess: async (res, vars, ctx, mctx) => {
      const prefixes = typeof invalidate === 'function' ? invalidate(vars, res) : invalidate;
      if (prefixes?.length) await invalidatePaths(qc, prefixes);
      await onSuccess?.(res, vars, ctx, mctx);
    },
  });
}
