import { useState } from 'react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { EnrollmentToken, ListResponse } from '../../api/types';
import { Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { SystemLink } from './SystemLink';
import { useToast } from '../../components/Toasts';
import { Badge, Checkbox, ConfirmButton } from '../../components/ui';
import { isUsableToken, tokenState } from './tokens';
import '../../styles/agents.css';

/**
 * Install commands (`GET /enrollment-tokens`); the secret is never listed.
 * Only commands that can still be used are shown unless the user asks for the rest.
 */
export function EnrollmentTokens() {
  const toast = useToast();
  const [showAll, setShowAll] = useState(false);
  const q = useApiQuery<ListResponse<EnrollmentToken>>('/enrollment-tokens', { limit: 500 });
  const revoke = useApiMutation((id: string) => api.del(`/enrollment-tokens/${id}`), {
    invalidate: ['/enrollment-tokens'],
    onSuccess: () => toast.success('Install command revoked'),
    onError: (e) => toast.error('Revoke failed', errorMessage(e)),
  });
  return (
    <QueryState query={q}>
      {(d) => {
        const all = asItems(d);
        const usable = all.filter((t) => isUsableToken(t));
        const hidden = all.length - usable.length;
        const rows = showAll ? all : usable;
        return (
          <>
            {hidden > 0 ? (
              <div className="token-list-toggle">
                <Checkbox label={`Show expired and used (${hidden})`} checked={showAll} onChange={setShowAll} />
              </div>
            ) : null}
            <DataTable<EnrollmentToken>
              rows={rows}
              rowKey={(t) => t.id}
              empty={all.length === 0 ? 'No install commands yet. Use “Add host” to create one.' : 'No active install commands.'}
              defaultSort={{ key: 'created', dir: 'desc' }}
              columns={[
                { id: 'name', header: 'Label', sortValue: (t) => t.name, cell: (t) => t.name || <span className="muted">(no label)</span> },
                { id: 'prefix', header: 'Prefix', hideBelow: 'md', cell: (t) => <span className="mono">{t.token_prefix}…</span> },
                { id: 'system', header: 'System', cell: (t) => <SystemLink id={t.system_id} name={t.system_name} /> },
                { id: 'uses', header: 'Uses', align: 'right', cell: (t) => <span className="mono">{t.uses} / {t.max_uses}</span> },
                { id: 'state', header: 'State', cell: (t) => { const s = tokenState(t); return <Badge tone={s.tone}>{s.label}</Badge>; } },
                { id: 'expires', header: 'Expires', sortValue: (t) => t.expires_at, cell: (t) => <Time value={t.expires_at} /> },
                { id: 'created', header: 'Created', sortValue: (t) => t.created_at, hideBelow: 'md', cell: (t) => <Time value={t.created_at} /> },
                {
                  id: 'actions',
                  header: <span className="sr-only">Actions</span>,
                  width: 90,
                  cell: (t) =>
                    isUsableToken(t) ? (
                      <ConfirmButton
                        size="sm"
                        variant="ghost"
                        title={`Revoke install command "${t.name || `${t.token_prefix}…`}"?`}
                        message="Hosts that are already connected stay connected. The command can no longer be used to add a host."
                        confirmLabel="Revoke"
                        onConfirm={() => revoke.mutateAsync(t.id)}
                      >
                        Revoke
                      </ConfirmButton>
                    ) : null,
                },
              ]}
            />
          </>
        );
      }}
    </QueryState>
  );
}
