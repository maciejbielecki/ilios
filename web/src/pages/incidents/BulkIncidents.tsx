import { useState } from 'react';
import { api } from '../../api/client';
import type { IncidentListItem } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { BulkDialog, SelectionBar, type Selection } from '../../components/Bulk';
import { Button, Field, Select, Textarea } from '../../components/ui';
import type { AssignableUser } from './IncidentsPage';
import { OUTCOMES, OUTCOME_STATUS, TERMINAL_STATUSES, type ResolveOutcome } from './labels';

const INVALIDATE = ['/incidents', '/dashboard'];

/** The bar and dialogs for the ticked incidents: close them with one reason, or give them to one person. */
export function BulkIncidents({ rows, sel, users }: { rows: readonly IncidentListItem[]; sel: Selection; users: AssignableUser[] }) {
  const { user } = useAuth();
  const [dialog, setDialog] = useState<'close' | 'assign' | null>(null);
  const [outcome, setOutcome] = useState<ResolveOutcome | ''>('');
  const [note, setNote] = useState('');
  const [assignee, setAssignee] = useState('');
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
        <Button size="sm" disabled={open.length === 0} title={open.length === 0 ? 'The selected incidents are closed already.' : undefined} onClick={() => setDialog('close')}>
          Close with a reason…
        </Button>
        <Button size="sm" onClick={() => setDialog('assign')}>
          Assign…
        </Button>
      </SelectionBar>
      {dialog === 'close' ? (
        <BulkDialog
          title={`Close incidents: ${open.length}`}
          items={open.map(item)}
          confirmLabel="Close incidents"
          ready={outcome !== '' && note.trim() !== ''}
          invalidate={INVALIDATE}
          run={async (id) => {
            const o = outcome as ResolveOutcome;
            await api.post(`/incidents/${id}/decisions`, { decision: o, note: note.trim() });
            await api.patch(`/incidents/${id}`, { status: OUTCOME_STATUS[o], resolution: note.trim() });
          }}
          onClose={finish}
        >
          {open.length < chosen.length ? <p className="small muted" style={{ margin: 0 }}>Incidents that are closed already are left out.</p> : null}
          <Field label="Outcome" htmlFor="bulk-outcome" required hint={OUTCOMES.find((o) => o.value === outcome)?.help ?? 'The same outcome and reason are written to every incident below.'}>
            <Select id="bulk-outcome" value={outcome} onChange={(e) => setOutcome(e.target.value as ResolveOutcome)} placeholder="Choose what they were" options={OUTCOMES.map((o) => ({ value: o.value, label: o.label }))} />
          </Field>
          <Field label="Reason" htmlFor="bulk-note" required>
            <Textarea id="bulk-note" value={note} maxLength={4000} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </BulkDialog>
      ) : null}
      {dialog === 'assign' ? (
        <BulkDialog
          title={`Assign incidents: ${chosen.length}`}
          items={chosen.map(item)}
          confirmLabel="Assign"
          invalidate={INVALIDATE}
          run={(id) => api.patch(`/incidents/${id}`, { assignee_id: assignee || null })}
          onClose={finish}
        >
          <Field label="Assignee" htmlFor="bulk-assignee" hint="ILIOS does not send a message about this. Tell the person yourself.">
            <Select
              id="bulk-assignee"
              value={assignee}
              onChange={(e) => setAssignee(e.target.value)}
              placeholder="Nobody (unassigned)"
              options={users.map((u) => ({ value: u.id, label: u.id === user?.id ? `${u.display_name || u.username} (you)` : u.display_name || u.username }))}
            />
          </Field>
        </BulkDialog>
      ) : null}
    </>
  );
}
