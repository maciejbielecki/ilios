// Shared table of remediation rows used by the Approvals page: the queue of
// proposals waiting for a decision, the open manual tasks and the list of
// recently decided actions. Owns the decide / record-outcome dialogs and the
// row-detail dialog.

import '../../styles/incident.css';
import { useState, type ReactNode } from 'react';
import { Time } from '../../components/badges';
import { DataTable, type Column } from '../../components/DataTable';
import { IncidentRef } from '../../components/refs';
import { AgentLink } from '../incidents/EntityRef';
import { JsonView } from '../../components/JsonView';
import { Modal } from '../../components/ui';
import { actionPhrase, actionSentence } from './approvalModel';
import type { RemediationAction } from '../../api/types';
import { proposerLabel } from '../../lib/format';
import { orderSentences } from '../../lib/hostOrders';
import { actionLabel, riskLabel } from '../incidents/labels';
import {
  DecideModal,
  RecordOutcomeModal,
  RemediationDetail,
  RemediationStatus,
} from '../incidents/RemediationPanel';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export type QueueModal = { action: RemediationAction; kind: 'approve' | 'reject' | 'outcome' };

export type QueueVariant = 'proposed' | 'task' | 'decided';

const TIME_HEADER: Record<QueueVariant, string> = { proposed: t('Proposed'), task: t('Approved'), decided: t('Decided') };

function timeOf(variant: QueueVariant, a: RemediationAction): string | null {
  if (variant === 'proposed') return a.created_at;
  return a.decided_at ?? a.updated_at;
}

export function RemediationQueue({
  rows,
  variant,
  empty,
  actions,
  onSelect,
  selectedId,
  wide,
}: {
  rows: readonly RemediationAction[];
  variant: QueueVariant;
  empty: ReactNode;
  /** Row controls; `open` starts a decision or outcome dialog. */
  actions?: (a: RemediationAction, open: (m: QueueModal) => void) => ReactNode;
  /** Docked page: a click on a row selects it for the side pane instead of opening the details dialog. */
  onSelect?: (a: RemediationAction) => void;
  selectedId?: string | null;
  /** Room for the target, proposer and risk as columns of their own (the sentence already says them). */
  wide?: boolean;
}) {
  const [modal, setModal] = useState<QueueModal | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);
  const detail = rows.find((r) => r.id === detailId) ?? null;

  const columns: Column<RemediationAction>[] = [
    { id: 'ts', header: TIME_HEADER[variant], width: 110, nowrap: true, cell: (a) => <Time value={timeOf(variant, a)} /> },
    {
      id: 'action',
      header: t('Action'),
      className: 'cell-grow',
      // a capped column takes the width of its longest sentence: only where that leaves the buttons in view
      maxWidth: variant !== 'decided' && wide ? 700 : undefined,
      cell: (a) =>
        variant === 'decided' ? (
          <div style={{ minWidth: 0 }}>
            {a.executor === 'agent' ? <div style={{ overflowWrap: 'anywhere' }}>{actionPhrase(a)}</div> : <div className="truncate">{actionLabel(a)}</div>}
            <span className="mono small faint">{a.action_type}</span>
            {a.order ? <div className="small muted" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>{orderSentences(a.order).join(' ')}</div> : null}
          </div>
        ) : (
          // the sentence first; the raw parameters stay one click away
          <div className="stack-sm" style={{ minWidth: 0 }} onClick={(e) => (e.target as HTMLElement).closest('details') && e.stopPropagation()}>
            <span className="approval-sentence">{actionSentence(a)}</span>
            <details className="approval-params">
              <summary className="small muted">
                <T text="Parameters {action}" values={{ action: <span className="mono">{a.action_type}</span> }} />
              </summary>
              <JsonView value={a.params} />
            </details>
          </div>
        ),
    },
    { id: 'incident', header: t('Incident'), width: 120, nowrap: true, cell: (a) => <IncidentRef id={a.incident_id} ref={a.incident_ref ?? undefined} /> },
    ...(variant === 'decided' || wide
      ? [
          { id: 'agent', header: t('Agent'), width: 160, hideBelow: 'md' as const, cell: (a: RemediationAction) => <AgentLink id={a.agent_id} name={a.agent_name} os={a.os_family} /> },
          {
            id: 'by',
            header: t('Proposed by'),
            width: 120,
            hideBelow: 'lg' as const,
            cell: (a: RemediationAction) => (
              <span className="small truncate" title={proposerLabel(a)}>
                {proposerLabel(a)}
              </span>
            ),
          },
        ]
      : []),
    ...(variant !== 'decided' && wide
      ? [{ id: 'risk', header: t('Risk'), width: 90, nowrap: true, cell: (a: RemediationAction) => <span className="small">{a.risk ? riskLabel(a.risk) : '—'}</span> }]
      : []),
  ];
  if (variant === 'proposed') {
    columns.push({ id: 'exp', header: t('Expires'), width: 110, nowrap: true, hideBelow: 'lg', cell: (a) => <Time value={a.expires_at} /> });
  }
  if (variant === 'decided') {
    columns.push({ id: 'status', header: t('Outcome'), width: 130, nowrap: true, cell: (a) => <RemediationStatus r={a} /> });
    columns.push({
      id: 'decider',
      header: t('Decided by'),
      width: 120,
      hideBelow: 'lg',
      cell: (a) => <span className="small truncate">{a.decided_by_name ?? '—'}</span>,
    });
  }
  if (actions) {
    columns.push({
      id: 'act',
      header: '',
      width: 250,
      nowrap: true,
      cell: (a) => <span onClick={(e) => e.stopPropagation()}>{actions(a, setModal)}</span>,
    });
  }

  return (
    <>
      <DataTable columns={columns} rows={rows} rowKey={(a) => a.id} onRowClick={(a) => (onSelect ? onSelect(a) : setDetailId(a.id))} activeKey={selectedId} empty={empty} pageSize={25} stackOnPhone />
      {modal?.kind === 'outcome' ? <RecordOutcomeModal action={modal.action} onClose={() => setModal(null)} /> : null}
      {modal && modal.kind !== 'outcome' ? <DecideModal action={modal.action} kind={modal.kind} onClose={() => setModal(null)} /> : null}
      <Modal open={detail !== null} onOpenChange={(o) => !o && setDetailId(null)} title={detail ? actionLabel(detail) : t('Remediation')} wide>
        {detail ? <RemediationDetail r={detail} /> : null}
      </Modal>
    </>
  );
}
