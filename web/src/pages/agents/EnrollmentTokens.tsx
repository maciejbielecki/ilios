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
import { t } from '../../i18n';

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
    onSuccess: () => toast.success(t('Install code revoked')),
    onError: (e) => toast.error(t('Revoke failed'), errorMessage(e)),
  });
  return (
    <QueryState query={q}>
      {(d) => {
        const all = asItems(d);
        const usable = all.filter((token) => isUsableToken(token));
        const hidden = all.length - usable.length;
        const rows = showAll ? all : usable;
        return (
          <>
            {hidden > 0 ? (
              <div className="token-list-toggle">
                <Checkbox label={t('Show expired and used ({count})', { count: hidden })} checked={showAll} onChange={setShowAll} />
              </div>
            ) : null}
            <DataTable<EnrollmentToken>
              rows={rows}
              rowKey={(token) => token.id}
              empty={all.length === 0 ? t('No install codes yet. Use “Add computer” to create one.') : t('No active install codes.')}
              defaultSort={{ key: 'created', dir: 'desc' }}
              columns={[
                { id: 'name', header: t('Label'), sortValue: (token) => token.name, cell: (token) => token.name || <span className="muted">{t('(no label)')}</span> },
                { id: 'prefix', header: t('Prefix'), hideBelow: 'md', cell: (token) => <span className="mono">{token.token_prefix}…</span> },
                { id: 'system', header: t('System'), cell: (token) => <SystemLink id={token.system_id} name={token.system_name} /> },
                { id: 'uses', header: t('Uses'), align: 'right', cell: (token) => <span className="mono">{token.uses} / {token.max_uses}</span> },
                { id: 'state', header: t('State'), cell: (token) => { const s = tokenState(token); return <Badge tone={s.tone}>{s.label}</Badge>; } },
                { id: 'expires', header: t('Expires'), sortValue: (token) => token.expires_at, cell: (token) => <Time value={token.expires_at} /> },
                { id: 'created', header: t('Created'), sortValue: (token) => token.created_at, hideBelow: 'md', cell: (token) => <Time value={token.created_at} /> },
                {
                  id: 'actions',
                  header: <span className="sr-only">{t('Actions')}</span>,
                  width: 90,
                  cell: (token) =>
                    isUsableToken(token) ? (
                      <ConfirmButton
                        size="sm"
                        variant="ghost"
                        title={t('Revoke install code "{name}"?', { name: token.name || `${token.token_prefix}…` })}
                        message={t('Computers that are already connected stay connected. The code can no longer be used to add a computer.')}
                        confirmLabel={t('Revoke')}
                        onConfirm={() => revoke.mutateAsync(token.id)}
                      >
                        {t('Revoke')}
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
