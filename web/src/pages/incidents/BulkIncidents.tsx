import { useRef, useState } from 'react';
import { api } from '../../api/client';
import type { IncidentListItem } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BulkDialog, SelectionBar, type Selection } from '../../components/Bulk';
import { Button, Field, Select, Textarea } from '../../components/ui';
import type { AssignableUser } from './IncidentsPage';
import { OUTCOMES, OUTCOME_STATUS, TERMINAL_STATUSES, type ResolveOutcome } from './labels';
import { t } from '../../i18n';

const INVALIDATE = ['/incidents', '/dashboard'];

/** The bar and dialogs for the ticked incidents: close them with one reason, or give them to one person. */
export function BulkIncidents({ rows, sel, users }: { rows: readonly IncidentListItem[]; sel: Selection; users: AssignableUser[] }) {
  const { user } = useAuth();
  const [dialog, setDialog] = useState<'close' | 'assign' | null>(null);
  const [outcome, setOutcome] = useState<ResolveOutcome | ''>('');
  const [note, setNote] = useState('');
  const [assignee, setAssignee] = useState('');
  // incidents whose decision is on record but whose status could not be changed: a repetition only changes the status
  const decided = useRef(new Map<string, string>());
  const chosen = rows.filter((r) => sel.has(r.id));
  const open = chosen.filter((r) => !TERMINAL_STATUSES.includes(r.status));
  const item = (r: IncidentListItem) => ({ id: r.id, label: `${r.ref} ${r.title}` });
  const finish = (done: boolean) => {
    setDialog(null);
    if (done) {
      setNote('');
      setOutcome('');
      sel.clear();
    }
  };
  return (
    <>
      <SelectionBar count={chosen.length} onClear={sel.clear}>
        <Button size="sm" disabled={open.length === 0} title={open.length === 0 ? t('The selected incidents are closed already.') : undefined} onClick={() => setDialog('close')}>
          {t('Close with a reason…')}
        </Button>
        <Button size="sm" onClick={() => setDialog('assign')}>
          {t('Assign…')}
        </Button>
      </SelectionBar>
      {dialog === 'close' ? (
        <BulkDialog
          title={t('Close incidents: {count}', { count: open.length })}
          items={open.map(item)}
          confirmLabel={t('Close incidents')}
          ready={outcome !== '' && note.trim() !== ''}
          invalidate={INVALIDATE}
          run={async (id) => {
            const o = outcome as ResolveOutcome;
            const what = `${o} ${note.trim()}`;
            if (decided.current.get(id) !== what) {
              await api.post(`/incidents/${id}/decisions`, { decision: o, note: note.trim() });
              decided.current.set(id, what);
            }
            await api.patch(`/incidents/${id}`, { status: OUTCOME_STATUS[o], resolution: note.trim() });
            decided.current.delete(id);
          }}
          onClose={finish}
        >
          {open.length < chosen.length ? <p className="small muted" style={{ margin: 0 }}>{t('Incidents that are closed already are left out.')}</p> : null}
          <Field label={t('Outcome')} htmlFor="bulk-outcome" required hint={OUTCOMES.find((o) => o.value === outcome)?.help ?? t('The same outcome and reason are written to every incident below.')}>
            <Select id="bulk-outcome" value={outcome} onChange={(e) => setOutcome(e.target.value as ResolveOutcome)} placeholder={t('Choose what they were')} options={OUTCOMES.map((o) => ({ value: o.value, label: o.label }))} />
          </Field>
          <Field label={t('Reason')} htmlFor="bulk-note" required>
            <Textarea id="bulk-note" value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </BulkDialog>
      ) : null}
      {dialog === 'assign' ? (
        <BulkDialog
          title={t('Assign incidents: {count}', { count: chosen.length })}
          items={chosen.map(item)}
          confirmLabel={t('Assign')}
          invalidate={INVALIDATE}
          run={(id) => api.patch(`/incidents/${id}`, { assignee_id: assignee || null })}
          onClose={finish}
        >
          <Field label={t('Assignee')} htmlFor="bulk-assignee" hint={t('ILIOS does not send a message about this. Tell the person yourself.')}>
            <Select
              id="bulk-assignee"
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)}
              placeholder={t('Nobody (unassigned)')}
              options={users.map((u) => ({ value: u.id, label: u.id === user?.id ? t('{name} (you)', { name: u.display_name || u.username }) : u.display_name || u.username }))}
            />
          </Field>
        </BulkDialog>
      ) : null}
    </>
  );
}
