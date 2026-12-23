import { useMemo, useRef, useState } from 'react';
import { BookCheck, Link2, PenLine, ShieldCheck, Table2, UserCheck } from 'lucide-react';
import { asItems, totalOf } from '../../api/client';
import { useApiQuery } from '../../api/hooks';
import type { AuditEntry, AuditVerifyResult, ListResponse } from '../../api/types';
import { Time } from '../../components/badges';
import { DataTable, Pager, type Column } from '../../components/DataTable';
import { FlowDiagram } from '../../components/FlowDiagram';
import { JsonView } from '../../components/JsonView';
import { PageGuide, PageGuideTrigger } from '../../components/PageGuide';
import { Summary } from '../../components/Summary';
import { ErrorPanel, QueryState } from '../../components/QueryState';
import { SplitView } from '../../components/SplitView';
import { Badge, Button, Disclosure, Input, KeyValue, PageHeader, Panel, SearchInput, Select, Toolbar } from '../../components/ui';
import { isoToLocalInput, localInputToIso } from '../../lib/format';
import { useElementWidth } from '../../lib/useElementWidth';
import { useUrlState } from '../../lib/urlState';
import { auditHeadline, auditSentence, auditStats, formatSeconds } from './auditText';
import { t, tid, tn } from '../../i18n';
import { T, TN } from '../../i18n/T';

/** The period that the sentence of `auditHeadline` names. */
const SUMMARY_DAYS = 7;
const SUMMARY_LIMIT = 500;

const LIMIT = 100;
/** The detail docks beside the list from this page width (> 1650 means: from a 1920px viewport on) and is always there from 2200. */
const DOCK_WIDTH = 1650;
/** Columns follow the width of the list itself (a docked pane takes a third of the page), not the viewport. */
const SHOW_IP = 1100; // below this the sentence needs the room: it wraps, the column set must still fit
const SHOW_WHO = 1100;
const SHOW_TARGET = 1500; // Target + Action id: 128 + 90 + 130 + 170 + 240 + 240 = 998 fixed, so the sentence keeps 500 px at this width
const SHOW_NUMBER = 1800;
const NARROW = 480;
const PERMANENT_WIDTH = 2200;

const outcomeWord = (outcome: string) => tid(`outcome.${outcome}`, outcome);
const actorKind = (type: string) => tid(`word.${type}`, type);

function OutcomeBadge({ outcome }: { outcome: string }) {
  const tone = outcome === 'success' ? 'good' : outcome === 'denied' ? 'warn' : 'bad';
  return <Badge tone={tone}>{outcomeWord(outcome)}</Badge>;
}

function AuditDetail({ entry }: { entry: AuditEntry }) {
  const target = entry.target_type ? `${entry.target_type}${entry.target_id ? `:${entry.target_id}` : ''}` : null;
  return (
    <div className="stack">
      <p className="ev-sentence">{auditSentence(entry)}</p>
      <KeyValue
        items={[
          [t('When'), formatSeconds(entry.ts)],
          [t('Who'), `${actorKind(entry.actor_type)}: ${entry.actor_name || '—'}`],
          [t('Outcome'), <OutcomeBadge outcome={entry.outcome} key="o" />],
        ]}
      />
      <Disclosure title={t('More details')}>
        <div className="stack">
          <KeyValue
            items={[
              [t('Action id'), <span className="mono" key="a">{entry.action}</span>],
              [t('Actor id'), entry.actor_id ? <span className="mono">{entry.actor_id}</span> : null],
              [t('Target'), target ? <span className="mono">{target}</span> : null],
              ['IP', entry.ip ? <span className="mono">{entry.ip}</span> : null],
              [t('Entry'), <span className="mono" key="i">#{entry.id}</span>],
            ]}
          />
          <Disclosure title={t('Hash chain')}>
            <KeyValue
              items={[
                [t('Hash'), entry.hash ? <span className="mono small break">{entry.hash}</span> : null],
                [t('Previous hash'), entry.prev_hash ? <span className="mono small break">{entry.prev_hash}</span> : null],
              ]}
            />
          </Disclosure>
          <Disclosure title={t('Raw details')}>
            <JsonView value={entry.details ?? {}} />
          </Disclosure>
        </div>
      </Disclosure>
    </div>
  );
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
  // the sentence at the top: the last 7 days, whatever the filters below say
  const since = useMemo(() => new Date(Date.now() - SUMMARY_DAYS * 86_400_000).toISOString(), []);
  const recent = useApiQuery<ListResponse<AuditEntry>>('/audit', { from: since, limit: SUMMARY_LIMIT, offset: 0 }, { retry: false });
  const recentItems = recent.data ? asItems(recent.data) : null;
  const headline = recentItems ? auditHeadline(auditStats(recentItems), totalOf(recent.data!) > recentItems.length) : null;
  const [verifyOn, setVerifyOn] = useState(false);
  const verify = useApiQuery<AuditVerifyResult>(verifyOn ? '/audit/verify' : null, undefined, { staleTime: 0, placeholderData: undefined });
  const [selected, setSelected] = useState<AuditEntry | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const listWidth = useElementWidth(listRef) ?? 0;
  const narrow = listWidth < NARROW;

  const set = (patch: Partial<typeof f>) => setF({ ...patch, offset: '0' });

  const withTarget = listWidth >= SHOW_TARGET;
  const columns: Column<AuditEntry>[] = [
    { id: 'ts', header: t('When'), width: narrow ? 112 : 128, nowrap: true, cell: (e) => <Time value={e.ts} /> },
    {
      id: 'what',
      header: t('What happened'),
      className: 'cell-grow',
      maxWidth: 900,
      cell: (e) => (
        <span className="audit-sentence" title={`${auditSentence(e)}\n${e.action}`}>
          {auditSentence(e)}
          {narrow && e.outcome !== 'success' ? <span className="faint"> ({outcomeWord(e.outcome)})</span> : null}
          {withTarget ? null : <span className="mono small faint"> {e.action}</span>}
        </span>
      ),
    },
  ];
  if (!narrow) columns.push({ id: 'outcome', header: t('Outcome'), width: 90, cell: (e) => <OutcomeBadge outcome={e.outcome} /> });
  if (listWidth >= SHOW_IP) columns.push({ id: 'ip', header: 'IP', width: 130, nowrap: true, cell: (e) => <span className="mono small">{e.ip || '—'}</span> });
  if (listWidth >= SHOW_WHO) {
    columns.push({
      id: 'actor',
      header: t('Who'),
      width: 170,
      cell: (e) => (
        <span className="row" style={{ flexWrap: 'nowrap', gap: 6 }}>
          <Badge tone="muted">{actorKind(e.actor_type)}</Badge>
          <span className="truncate">{e.actor_name || e.actor_id || '—'}</span>
        </span>
      ),
    });
  }
  if (withTarget) {
    columns.push(
      {
        id: 'target',
        header: t('Target'),
        width: 240,
        maxWidth: 240,
        cell: (e) => {
          const txt = e.target_type ? `${e.target_type}${e.target_id ? `:${e.target_id}` : ''}` : '';
          return txt ? <span className="mono small truncate" title={txt}>{txt}</span> : <span className="muted">—</span>;
        },
      },
      { id: 'action', header: t('Action id'), width: 240, maxWidth: 240, cell: (e) => <span className="mono small truncate" title={e.action}>{e.action}</span> },
    );
  }
  if (listWidth >= SHOW_NUMBER) columns.push({ id: 'id', header: '#', width: 70, cell: (e) => <span className="mono faint">{e.id}</span> });

  return (
    <>
      <PageHeader
        title={t('Audit Logs')}
        icon={<BookCheck size={20} />}
        subtitle={t('Append-only, hash-chained record of authentication events and every state-changing action.')}
        actions={
          <>
          <PageGuideTrigger id="page-audit" />
          <Button icon={<Link2 size={14} />} loading={verify.isFetching} onClick={() => (verifyOn ? void verify.refetch() : setVerifyOn(true))}>
            {t('Verify chain')}
          </Button>
          </>
        }
      />
      {headline ? (
        <Summary tone={recentItems && auditStats(recentItems).failedSignIns > 0 ? 'warn' : 'neutral'}>
          {headline.before}
          <strong>{headline.lead}</strong>
          {headline.rest}
        </Summary>
      ) : null}
      <PageGuide
        id="page-audit"
        title={t('What the audit log is')}
        steps={[
          { title: t('Every change is recorded'), text: t('Who did what, to which object, from which address, and whether it worked or was refused.') },
          { title: t('Nobody can quietly edit it'), text: t('Each entry carries a fingerprint of the one before it. “Verify chain” checks the whole record and names the first entry that was altered.') },
        ]}
      >
        <p>{t('Use it to answer “who changed this, and when?”. Events from your machines are not here: they are on the Events pages.')}</p>
        <FlowDiagram
          label={t('How an entry is made')}
          layout="pipeline"
          nodes={[
            { id: 'who', label: t('A person or the system'), icon: UserCheck },
            { id: 'act', label: t('Changes something'), sublabel: t('or signs in'), icon: PenLine },
            { id: 'log', label: t('Entry is appended'), sublabel: t('chained to the previous one'), icon: Table2 },
            { id: 'verify', label: t('Verify chain'), sublabel: t('finds any later edit'), icon: ShieldCheck },
          ]}
        />
      </PageGuide>
      {verifyOn ? (
        verify.data ? (
          verify.data.ok ? (
            <div className="banner banner-good" role="status">
              <ShieldCheck size={14} />{' '}{tn(verify.data.entries, 'Hash chain intact — {n} entry verified.', 'Hash chain intact — {n} entries verified.')}
            </div>
          ) : verify.data.first_broken_id == null ? (
            <div className="banner banner-error" role="alert">
              {verify.data.tail === 'truncated' ? (
                <>
                  <T text="<b>The newest entries are missing.</b> They were deleted from the database, or an older backup was restored. After a restore, run <code>ilios-server admin accept-audit-tail</code> on the server." tags={{ b: (c) => <strong>{c}</strong>, code: (c) => <span className="mono">{c}</span> }} />
                </>
              ) : (
                <>
                  <T text="<b>The server’s mark of the newest entry is damaged.</b> It is the file audit-chain.tail in the data directory. Find out who changed it before you trust the audit log again." tags={{ b: (c) => <strong>{c}</strong> }} />
                </>
              )}
            </div>
          ) : (
            <div className="banner banner-error" role="alert">
              <TN
                n={verify.data.entries}
                one="<b>Hash chain broken.</b> {n} entry checked; first inconsistent entry: {id}. The audit trail may have been altered."
                other="<b>Hash chain broken.</b> {n} entries checked; first inconsistent entry: {id}. The audit trail may have been altered."
                values={{ id: <span className="mono">#{verify.data.first_broken_id}</span> }}
                tags={{ b: (c) => <strong>{c}</strong> }}
              />
            </div>
          )
        ) : verify.isError ? (
          <ErrorPanel error={verify.error} compact onRetry={() => void verify.refetch()} />
        ) : (
          <div className="banner banner-info">{t('Verifying hash chain…')}</div>
        )
      ) : null}
      <div>
      <SplitView
        open={selected !== null}
        keepPaneFrom={PERMANENT_WIDTH}
        placeholder={<p className="muted" style={{ textAlign: 'center', padding: 24 }}>{t('Select an entry to see it here.')}</p>}
        onClose={() => setSelected(null)}
        minWidth={DOCK_WIDTH}
        title={selected ? auditSentence(selected) : t('Audit entry')}
        detail={selected ? <AuditDetail entry={selected} /> : null}
      >
      <div ref={listRef}>
      <Panel flush>
        <div style={{ padding: '10px 14px 0' }}>
          <Toolbar>
            <SearchInput value={f.actor} onChange={(v) => set({ actor: v })} placeholder={t('Actor (name or id)')} />
            <SearchInput value={f.action} onChange={(v) => set({ action: v })} placeholder={t('Action, e.g. auth.login')} />
            <SearchInput value={f.target_type} onChange={(v) => set({ target_type: v })} placeholder={t('Target type')} />
            <SearchInput value={f.target_id} onChange={(v) => set({ target_id: v })} placeholder={t('Target id')} />
            <Select
              aria-label={t('Outcome')}
              value={f.outcome}
              onChange={(e) => set({ outcome: e.target.value })}
              placeholder={t('Any outcome')}
              options={['success', 'failure', 'denied'].map((o) => ({ value: o, label: outcomeWord(o) }))}
            />
            <Input type="datetime-local" aria-label={t('From')} value={isoToLocalInput(f.from)} onChange={(e) => set({ from: localInputToIso(e.target.value) ?? '' })} />
            <Input type="datetime-local" aria-label={t('To')} value={isoToLocalInput(f.to)} onChange={(e) => set({ to: localInputToIso(e.target.value) ?? '' })} />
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
                empty={t('No audit entries match these filters.')}
                caption={t('Audit log')}
              />
              <Pager total={totalOf(d)} limit={LIMIT} offset={offset} onOffset={(o) => setF({ offset: String(o) })} />
            </>
          )}
        </QueryState>
      </Panel>
      </div>
      </SplitView>
      </div>
    </>
  );
}
