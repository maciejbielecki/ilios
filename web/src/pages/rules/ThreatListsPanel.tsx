// Detection rules, tab Threat lists: public lists the server downloads by itself, their state and what to do when one
// fails or suddenly shrinks.

import { useState } from 'react';
import { Link } from 'react-router';
import { ListChecks, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ThreatList } from '../../api/intake';
import { useAuth } from '../../auth/AuthContext';
import { SeverityBadge, Time } from '../../components/badges';
import { DataTable } from '../../components/DataTable';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { useToast } from '../../components/Toasts';
import { Badge, Button, ConfirmButton, Drawer, EmptyState, KeyValue, Panel, Switch } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';
import { t, tn, tServer } from '../../i18n';
import { LIST_KIND, ThreatListForm } from './ThreatListForm';

export type ListState = 'off' | 'waiting' | 'held' | 'expired' | 'failed' | 'ok';

export function listState(l: Pick<ThreatList, 'enabled' | 'last_result' | 'active' | 'entries'>): ListState {
  if (!l.enabled) return 'off';
  if (l.last_result === 'never') return 'waiting';
  if (l.last_result === 'held') return 'held';
  if (l.last_result === 'failed') return l.active ? 'failed' : 'expired';
  return 'ok';
}

function StateBadge({ list }: { list: ThreatList }) {
  switch (listState(list)) {
    case 'off':
      return <Badge tone="muted">{t('Off')}</Badge>;
    case 'waiting':
      return <Badge tone="neutral">{t('First download')}</Badge>;
    case 'held':
      return <Badge tone="warn">{t('Needs your decision')}</Badge>;
    case 'expired':
      return <Badge tone="bad">{t('Not in use')}</Badge>;
    case 'failed':
      return <Badge tone="warn">{t('Last download failed')}</Badge>;
    default:
      return <Badge tone="good">{t('Up to date')}</Badge>;
  }
}

export function listsSummary(items: readonly ThreatList[]): { tone: 'ok' | 'warn' | 'bad' | 'neutral'; text: string } {
  const states = items.map(listState);
  const count = (s: ListState) => states.filter((x) => x === s).length;
  const entries = items.filter((l) => l.active).reduce((n, l) => n + l.entries, 0);
  const parts = [tn(entries, 'ILIOS compares events with {n} entry of threat lists.', 'ILIOS compares events with {n} entries of threat lists.')];
  if (count('held')) parts.push(tn(count('held'), '{n} list became much shorter and waits for your decision.', '{n} lists became much shorter and wait for your decision.'));
  if (count('expired')) parts.push(tn(count('expired'), '{n} list could not be downloaded and is not in use.', '{n} lists could not be downloaded and are not in use.'));
  if (count('failed')) parts.push(tn(count('failed'), 'The last download of {n} list failed; its stored entries stay in use.', 'The last download of {n} lists failed; their stored entries stay in use.'));
  return { tone: count('expired') ? 'bad' : count('held') || count('failed') ? 'warn' : count('ok') ? 'ok' : 'neutral', text: parts.join(' ') };
}

function ListDrawer({ list, canWrite, onClose, onEdit }: { list: ThreatList; canWrite: boolean; onClose: () => void; onEdit: () => void }) {
  const toast = useToast();
  const invalidate = ['/threat-lists', '/threat-indicators', '/pipeline'];
  const run = useApiMutation((accept: boolean) => api.post(`/threat-lists/${list.id}/run`, accept ? { accept_shrink: true } : {}), {
    invalidate,
    onSuccess: () => toast.success(t('Download started'), t('The result appears here in a moment.')),
    onError: (e) => toast.error(t('Could not start the download'), errorMessage(e)),
  });
  const toggle = useApiMutation((enabled: boolean) => api.patch(`/threat-lists/${list.id}`, { enabled }), {
    invalidate,
    onError: (e) => toast.error(t('Update failed'), errorMessage(e)),
  });
  const remove = useApiMutation(() => api.del(`/threat-lists/${list.id}`), {
    invalidate,
    onSuccess: () => {
      toast.success(t('List removed'));
      onClose();
    },
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const state = listState(list);
  const c = list.last_counts ?? {};
  return (
    <Drawer open onOpenChange={(o) => (o ? undefined : onClose())} title={list.name}>
      <div className="stack">
        {state === 'held' ? (
          <Summary
            tone="warn"
            actions={
              canWrite ? (
                <ConfirmButton
                  size="sm"
                  variant="primary"
                  confirmVariant="primary"
                  title={t('Accept the shorter list?')}
                  message={t('ILIOS downloads the list again and takes it as it is. Entries that are no longer in it are removed.')}
                  confirmLabel={t('Accept')}
                  onConfirm={() => run.mutateAsync(true)}
                >
                  {t('Accept the shorter list')}
                </ConfirmButton>
              ) : null
            }
          >
            {tServer(list.last_error ?? '')}{' '}
            {t('A list that loses more than half of its entries at once is usually broken at the publisher. Open its address and look: if the short list is right, accept it. Otherwise wait, ILIOS asks again by itself.')}
          </Summary>
        ) : null}
        {state === 'failed' || state === 'expired' ? (
          <Summary tone={state === 'expired' ? 'bad' : 'warn'}>
            {t('The last download failed: {why}', { why: tServer(list.last_error ?? '') })}{' '}
            {state === 'expired' ? t('Its entries are not in use until a download works again.') : t('The stored entries stay in use, and ILIOS tries again by itself.')}
          </Summary>
        ) : null}
        {canWrite ? <Switch checked={list.enabled} disabled={toggle.isPending} onChange={(v) => toggle.mutate(v)} label={t('Use this list')} /> : null}
        <KeyValue
          items={[
            [t('State'), <StateBadge list={list} />],
            [t('What the list contains'), LIST_KIND[list.kind]],
            [t('Entries'), formatNumber(list.entries)],
            [t('Last change'), list.last_changed_at ? <><Time value={list.last_changed_at} /> · {t('{added} new, {removed} removed', { added: formatNumber(c.added ?? 0), removed: formatNumber(c.removed ?? 0) })}</> : null],
            [t('Left out'), c.invalid || c.excluded ? formatNumber((c.invalid ?? 0) + (c.excluded ?? 0)) : null],
            [t('Last successful download'), list.last_success_at ? <Time value={list.last_success_at} /> : null],
            [t('Last attempt'), list.last_attempt_at ? <Time value={list.last_attempt_at} /> : null],
            [t('Next download'), list.next_run_at ? <Time value={list.next_run_at} /> : null],
            [t('Entries count until'), list.valid_until ? <Time value={list.valid_until} absolute /> : null],
            [t('Severity of a match'), <SeverityBadge value={list.severity} />],
            [t('Address of the list'), list.url ? <span className="mono small break">{list.url}</span> : null],
            [t('Description'), list.description || null],
          ]}
        />
        <p className="small muted">{t('A single entry cannot be deleted, because the next download would bring it back. Switch it off among the threat indicators: it then stays off.')}</p>
        <div className="row">
          <Link className="btn" to={`/rules?tab=indicators&list_source=${encodeURIComponent(list.source)}`}>
            {t('Show its entries')}
          </Link>
          {canWrite ? (
            <>
              <Button icon={<RefreshCw size={14} />} disabled={!list.enabled} loading={run.isPending} onClick={() => run.mutate(false)}>{t('Download now')}</Button>
              <Button icon={<Pencil size={14} />} onClick={onEdit}>{t('Edit')}</Button>
              <ConfirmButton
                icon={<Trash2 size={14} />}
                title={t('Remove {name}?', { name: list.name })}
                message={t('The list and all its entries are removed. Detections and incidents that exist already stay.')}
                confirmLabel={t('Remove')}
                onConfirm={() => remove.mutateAsync()}
              >
                {t('Remove')}
              </ConfirmButton>
            </>
          ) : null}
        </div>
      </div>
    </Drawer>
  );
}

export function ThreatListsPanel() {
  const { can } = useAuth();
  const canWrite = can('rules:write');
  // a download takes seconds: look again soon while one is due
  const q = useApiQuery<{ items: ThreatList[] }>('/threat-lists', undefined, { refetchInterval: 10_000 });
  // `list`: the id of the open one, or `new`
  const [f, setF] = useUrlState({ list: '' });
  const [editing, setEditing] = useState(false);
  const close = () => {
    setEditing(false);
    setF({ list: '' });
  };
  const add = (
    <Button size="sm" variant="primary" icon={<Plus size={13} />} onClick={() => setF({ list: 'new' })}>
      {t('Add a list')}
    </Button>
  );
  return (
    <QueryState query={q}>
      {(d) => {
        const open = d.items.find((l) => l.id === f.list);
        const sm = listsSummary(d.items);
        return (
          <div className="stack">
            {d.items.length ? <Summary tone={sm.tone}>{sm.text}</Summary> : null}
            <Panel title={t('Threat lists')} flush actions={canWrite && d.items.length ? add : null}>
              {d.items.length === 0 ? (
                <EmptyState icon={<ListChecks size={24} aria-hidden />} title={t('No threat list yet')}>
                  <p>{t('Some organisations publish lists of addresses, domains and files that criminals use. ILIOS can download such a list every day and tell you when one of your computers has to do with an entry.')}</p>
                  {canWrite ? add : <p>{t('Somebody with the role operator or administrator can add one.')}</p>}
                </EmptyState>
              ) : (
                <DataTable<ThreatList>
                  rows={d.items}
                  rowKey={(l) => l.id}
                  onRowClick={(l) => setF({ list: l.id })}
                  caption={t('Threat lists')}
                  defaultSort={{ key: 'name', dir: 'asc' }}
                  columns={[
                    {
                      id: 'name',
                      header: t('Name'),
                      grow: true,
                      sortValue: (l) => l.name.toLowerCase(),
                      cell: (l) => (
                        <div style={{ minWidth: 0 }}>
                          <strong className="truncate">{l.name}</strong>
                          <span className="faint small truncate">{LIST_KIND[l.kind]}</span>
                        </div>
                      ),
                    },
                    { id: 'state', header: t('State'), width: 180, sortValue: (l) => listState(l), cell: (l) => <StateBadge list={l} /> },
                    { id: 'entries', header: t('Entries'), align: 'right', width: 110, hideBelow: 'sm', sortValue: (l) => l.entries, cell: (l) => formatNumber(l.entries) },
                    { id: 'last', header: t('Last successful download'), width: 190, hideBelow: 'md', sortValue: (l) => l.last_success_at ?? '', cell: (l) => <Time value={l.last_success_at} /> },
                    { id: 'next', header: t('Next download'), width: 150, hideBelow: 'lg', sortValue: (l) => l.next_run_at ?? '', cell: (l) => <Time value={l.next_run_at} /> },
                  ]}
                />
              )}
            </Panel>
            {d.items.length ? <p className="small muted settings-prose">{t('Lists contain mistakes. Watch the detections of a new list for some days before you act on them.')}</p> : null}
            {open && !editing ? <ListDrawer list={open} canWrite={canWrite} onClose={close} onEdit={() => setEditing(true)} /> : null}
            {canWrite && open && editing ? <ThreatListForm list={open} onClose={() => setEditing(false)} /> : null}
            {canWrite && f.list === 'new' ? <ThreatListForm list={null} onClose={close} /> : null}
          </div>
        );
      }}
    </QueryState>
  );
}
