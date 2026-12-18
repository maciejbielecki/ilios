import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { EnrollmentToken, ListResponse } from '../../api/types';
import { Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { SystemRef } from '../../components/refs';
import { useToast } from '../../components/Toasts';
import { Badge, ConfirmButton } from '../../components/ui';

function tokenState(t: EnrollmentToken): { label: string; tone: 'good' | 'muted' | 'bad' | 'warn' } {
  if (t.revoked_at) return { label: 'Revoked', tone: 'bad' };
  if (Date.parse(t.expires_at) < Date.now()) return { label: 'Expired', tone: 'muted' };
  if (t.uses >= t.max_uses) return { label: 'Used up', tone: 'muted' };
  return { label: 'Active', tone: 'good' };
}

/** Enrollment tokens (`GET /enrollment-tokens`); the secret is never listed. */
export function EnrollmentTokens() {
  const toast = useToast();
  const q = useApiQuery<ListResponse<EnrollmentToken>>('/enrollment-tokens', { limit: 500 });
  const revoke = useApiMutation((id: string) => api.del(`/enrollment-tokens/${id}`), {
    invalidate: ['/enrollment-tokens'],
    onSuccess: () => toast.success('Enrollment token revoked'),
    onError: (e) => toast.error('Revoke failed', errorMessage(e)),
  });
  return (
    <QueryState query={q}>
      {(d) => (
        <DataTable<EnrollmentToken>
          rows={asItems(d)}
          rowKey={(t) => t.id}
          empty="No enrollment tokens."
          defaultSort={{ key: 'created', dir: 'desc' }}
          columns={[
            { id: 'name', header: 'Name', sortValue: (t) => t.name, cell: (t) => t.name || <span className="muted">(unnamed)</span> },
            { id: 'prefix', header: 'Prefix', cell: (t) => <span className="mono">{t.token_prefix}…</span> },
            { id: 'system', header: 'System', cell: (t) => <SystemRef id={t.system_id} name={t.system_name} /> },
            { id: 'uses', header: 'Uses', align: 'right', cell: (t) => <span className="mono">{t.uses} / {t.max_uses}</span> },
            { id: 'state', header: 'State', cell: (t) => { const s = tokenState(t); return <Badge tone={s.tone}>{s.label}</Badge>; } },
            { id: 'expires', header: 'Expires', sortValue: (t) => t.expires_at, cell: (t) => <Time value={t.expires_at} /> },
            { id: 'created', header: 'Created', sortValue: (t) => t.created_at, hideBelow: 'md', cell: (t) => <Time value={t.created_at} /> },
            {
              id: 'actions',
              header: <span className="sr-only">Actions</span>,
              width: 90,
              cell: (t) =>
                t.revoked_at ? null : (
                  <ConfirmButton
                    size="sm"
                    variant="ghost"
                    title="Revoke enrollment token?"
                    message="Agents can no longer enroll with this token. Already enrolled agents are not affected."
                    confirmLabel="Revoke"
                    onConfirm={() => revoke.mutateAsync(t.id)}
                  >
                    Revoke
                  </ConfirmButton>
                ),
            },
          ]}
        />
      )}
    </QueryState>
  );
}
