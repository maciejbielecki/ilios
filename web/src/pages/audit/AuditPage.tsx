import { useState } from 'react';
import { BookCheck, Link2, ShieldCheck } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { AuditEntry, AuditVerifyResult, ListResponse } from '../../api/types';
import { Time } from '../../components/badges';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { JsonView } from '../../components/JsonView';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { Badge, Button, Drawer, Input, KeyValue, PageHeader, Panel, SearchInput, Select, Toolbar } from '../../components/ui';
import { formatCount, isoToLocalInput, localInputToIso } from '../../lib/format';
import { useUrlState } from '../../lib/urlState';

const LIMIT = 100;

function OutcomeBadge({ outcome }: { outcome: string }) {
  const tone = outcome === 'success' ? 'good' : outcome === 'denied' ? 'warn' : 'bad';
  return <Badge tone={tone}>{outcome}</Badge>;
}

export default function AuditPage() {
  const [f, setF] = useUrlState({ actor: '', action: '', target_type: '', target_id: '', outcome: '', from: '', to: '', offset: '0' });
  const offset = Number(f.offset) || 0;
  const q = useApiQuery<ListResponse<AuditEntry>>('/audit', {
    actor: f.actor,
    action: f.action,
    target_type: f.target_type,
    target_id: f.target_id,
    outcome: f.outcome,
    from: f.from,
    to: f.to,
    limit: LIMIT,
    offset,
  });
  const [verifyOn, setVerifyOn] = useState(false);
  const verify = useApiQuery<AuditVerifyResult>(verifyOn ? '/audit/verify' : null, undefined, { staleTime: 0, placeholderData: undefined });
  const [selected, setSelected] = useState<AuditEntry | null>(null);

  const set = (patch: Partial<typeof f>) => setF({ ...patch, offset: '0' });

  const columns: Column<AuditEntry>[] = [
    { id: 'id', header: '#', width: 70, cell: (e) => <span className="mono faint">{e.id}</span> },
    { id: 'ts', header: 'Time', width: 110, cell: (e) => <Time value={e.ts} /> },
    {
      id: 'actor',
      header: 'Actor',
      cell: (e) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          <Badge tone="muted">{e.actor_type}</Badge>
          <span className="truncate">{e.actor_name || e.actor_id || '—'}</span>
        </span>
      ),
    },
    { id: 'action', header: 'Action', cell: (e) => <span className="mono">{e.action}</span> },
    {
      id: 'target',
      header: 'Target',
      hideBelow: 'sm',
      className: 'cell-grow',
      cell: (e) => (e.target_type ? <span className="mono small truncate">{e.target_type}{e.target_id ? `:${e.target_id}` : ''}</span> : <span className="muted">—</span>),
    },
    { id: 'outcome', header: 'Outcome', width: 90, cell: (e) => <OutcomeBadge outcome={e.outcome} /> },
    { id: 'ip', header: 'IP', width: 130, hideBelow: 'lg', cell: (e) => <span className="mono small">{e.ip || '—'}</span> },
  ];

  return (
    <>
      <PageHeader
        title="Audit Logs"
        icon={<BookCheck size={20} />}
        subtitle="Append-only, hash-chained record of authentication events and every state-changing action."
        actions={
          <Button icon={<Link2 size={14} />} loading={verify.isFetching} onClick={() => (verifyOn ? void verify.refetch() : setVerifyOn(true))}>
            Verify chain
          </Button>
        }
      />
      {verifyOn ? (
        verify.data ? (
          verify.data.ok ? (
            <div className="banner banner-good" role="status">
              <ShieldCheck size={14} /> Hash chain intact — {formatCount(verify.data.entries, 'entry', 'entries')} verified.
            </div>
          ) : (
            <div className="banner banner-error" role="alert">
              <strong>Hash chain broken.</strong> {formatCount(verify.data.entries, 'entry', 'entries')} checked; first inconsistent entry:{' '}
              <span className="mono">#{verify.data.first_broken_id ?? 'unknown'}</span>. The audit trail may have been altered.
            </div>
          )
        ) : verify.isError ? (
          <ErrorPanel error={verify.error} compact onRetry={() => void verify.refetch()} />
        ) : (
          <div className="banner banner-info">Verifying hash chain…</div>
        )
      ) : null}
      <Panel flush>
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <SearchInput value={f.actor} onChange={(v) => set({ actor: v })} placeholder="Actor (name or id)" />
            <SearchInput value={f.action} onChange={(v) => set({ action: v })} placeholder="Action, e.g. auth.login" />
            <SearchInput value={f.target_type} onChange={(v) => set({ target_type: v })} placeholder="Target type" />
            <SearchInput value={f.target_id} onChange={(v) => set({ target_id: v })} placeholder="Target id" />
            <Select
              aria-label="Outcome"
              value={f.outcome}
              onChange={(e) => set({ outcome: e.target.value })}
              placeholder="Any outcome"
              options={['success', 'failure', 'denied']}
            />
            <Input type="datetime-local" aria-label="From" value={isoToLocalInput(f.from)} onChange={(e) => set({ from: localInputToIso(e.target.value) ?? '' })} />
            <Input type="datetime-local" aria-label="To" value={isoToLocalInput(f.to)} onChange={(e) => set({ to: localInputToIso(e.target.value) ?? '' })} />
          </Toolbar>
        </div>
        <QueryState query={q}>
          {(d) => (
            <>
              <DataTable
                columns={columns}
                rows={asItems(d)}
                rowKey={(e) => String(e.id)}
                onRowClick={setSelected}
                activeKey={selected ? String(selected.id) : null}
                empty="No audit entries match these filters."
                caption="Audit log"
              />
              <Pager total={totalOf(d)} limit={LIMIT} offset={offset} onOffset={(o) => setF({ offset: String(o) })} />
            </>
          )}
        </QueryState>
      </Panel>
      <Drawer open={!!selected} onOpenChange={(o) => !o && setSelected(null)} title={selected ? `Audit entry #${selected.id}` : 'Audit entry'}>
        {selected ? (
          <div className="stack">
            <KeyValue
              items={[
                ['Time', <Time value={selected.ts} absolute key="t" />],
                ['Actor', `${selected.actor_type}: ${selected.actor_name || '—'}`],
                ['Actor id', selected.actor_id ? <span className="mono">{selected.actor_id}</span> : null],
                ['Action', <span className="mono" key="a">{selected.action}</span>],
                ['Target', selected.target_type ? <span className="mono">{selected.target_type}{selected.target_id ? `:${selected.target_id}` : ''}</span> : null],
                ['Outcome', <OutcomeBadge outcome={selected.outcome} key="o" />],
                ['IP', selected.ip ? <span className="mono">{selected.ip}</span> : null],
                ['Hash', selected.hash ? <span className="mono small break">{selected.hash}</span> : null],
                ['Previous hash', selected.prev_hash ? <span className="mono small break">{selected.prev_hash}</span> : null],
              ]}
            />
            <div>
              <div className="section-title">Details</div>
              <JsonView value={selected.details ?? {}} />
            </div>
          </div>
        ) : null}
      </Drawer>
    </>
  );
}
