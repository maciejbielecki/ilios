// One flow for closing an incident: record the decision, then move the status accordingly.
// "Escalate" records a decision without changing the status.

import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, ApiError, asItems } from '../../api/client';
import { invalidatePaths, useApiMutation, useApiQuery } from '../../api/hooks';
import type { Incident, ListResponse, TimelineEntry } from '../../api/types';
import { useToast } from '../../components/Toasts';
import { Button, Field, Modal, Select, Textarea } from '../../components/ui';
import { humanize, incidentRef } from '../../lib/format';
import { OUTCOMES, OUTCOME_STATUS, outcomesForStatus, type ResolveOutcome } from './labels';
import { PatchError } from './PatchError';

export { OUTCOMES, OUTCOME_STATUS, type ResolveOutcome };

/** Toast title for the status an incident ends up in. */
const RESULT_TOAST: Partial<Record<Incident['status'], string>> = {
  resolved: 'Incident resolved',
  closed: 'Incident closed',
  false_positive: 'Incident marked as false positive',
};

const REFRESH = ['/incidents', '/dashboard'];

/** Outcome of the newest decision entry that is an outcome (`escalate` is not one), if any. */
export function latestOutcome(entries: TimelineEntry[]): ResolveOutcome | null {
  let best: { ts: number; id: number; v: ResolveOutcome } | null = null;
  for (const e of entries) {
    if (e.kind !== 'decision') continue;
    const v = typeof e.data?.decision === 'string' ? e.data.decision : /^Decision: (\S+)/.exec(e.summary)?.[1];
    const o = OUTCOMES.find((x) => x.value === v);
    if (!o) continue;
    const ts = Date.parse(e.ts);
    if (!best || ts > best.ts || (ts === best.ts && e.id > best.id)) best = { ts, id: e.id, v: o.value };
  }
  return best?.v ?? null;
}

/**
 * `status` is set when the dialog was opened from the Status select: the incident gets exactly that
 * status and only the outcomes that lead to it are offered. Without it (the "Resolve…" button) the
 * chosen outcome decides the status.
 */
export function ResolveModal({ inc, status, onClose }: { inc: Incident; status?: Incident['status']; onClose: () => void }) {
  const toast = useToast();
  const qc = useQueryClient();
  const offered = status ? outcomesForStatus(status) : OUTCOMES;
  // a reopened incident: start from the outcome of its latest decision when this flow allows it
  const history = useApiQuery<ListResponse<TimelineEntry>>(`/incidents/${inc.id}/timeline`, { kind: 'decision', limit: 200 }, { placeholderData: undefined });
  const previous = latestOutcome(asItems(history.data));
  const fitting = previous && offered.some((o) => o.value === previous) ? previous : null;
  // null until the operator picks one; then the pick wins over the preselection
  const [picked, setPicked] = useState<ResolveOutcome | '' | null>(null);
  const outcome: ResolveOutcome | '' = picked ?? fitting ?? (status ? (offered[0]?.value ?? '') : '');
  const setOutcome = setPicked;
  // a reopened incident keeps its earlier resolution text: start from it, the operator edits or replaces it
  const [note, setNote] = useState(inc.resolution ?? '');
  // set once the decision is on record but the status change failed
  const [partial, setPartial] = useState<string | null>(null);
  const target = status ?? (outcome ? OUTCOME_STATUS[outcome] : null);
  const justification = note.trim();

  const m = useApiMutation(
    async () => {
      if (!outcome || !target) return;
      if (partial === null) {
        await api.post(`/incidents/${inc.id}/decisions`, { decision: outcome, note: justification });
        void invalidatePaths(qc, REFRESH);
      }
      try {
        await api.patch(`/incidents/${inc.id}`, { status: target, resolution: justification });
      } catch (e) {
        setPartial(e instanceof Error ? e.message : String(e));
        throw e;
      }
      setPartial(null);
    },
    {
      invalidate: REFRESH,
      onSuccess: () => {
        toast.success(RESULT_TOAST[target ?? 'resolved'] ?? 'Incident resolved', `${incidentRef(inc)} is now ${humanize(target ?? '')}.`);
        onClose();
      },
    },
  );
  const failed = m.error instanceof ApiError ? m.error : null;

  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={status ? `Mark ${incidentRef(inc)} as ${humanize(status)}` : `Resolve ${incidentRef(inc)}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {partial !== null ? 'Close' : 'Cancel'}
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!outcome || !justification} onClick={() => m.mutate()}>
            {partial !== null ? 'Retry status change' : status ? `Mark as ${humanize(status)}` : 'Resolve'}
          </Button>
        </>
      }
    >
      <div className="stack">
        <Field label="Outcome" htmlFor="res-outcome" required>
          <Select
            id="res-outcome"
            value={outcome}
            disabled={partial !== null}
            onChange={(e) => setOutcome(e.target.value as ResolveOutcome)}
            placeholder={status ? undefined : 'Select…'}
            options={offered}
          />
        </Field>
        <Field
          label="Justification"
          htmlFor="res-note"
          required
          hint={
            inc.resolution
              ? "Filled in from the earlier resolution of this incident; edit it for this outcome. Recorded with the decision and kept as the incident's resolution."
              : "Recorded with the decision and kept as the incident's resolution."
          }
        >
          <Textarea id="res-note" rows={4} value={note} disabled={partial !== null} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <p className="resolve-effect" aria-live="polite">
          {target ? (
            <>
              The incident will be set to <strong>{humanize(target)}</strong>.
            </>
          ) : (
            'Choose an outcome to see which status the incident will get.'
          )}
        </p>
        {partial !== null ? (
          <div className="inline-error" role="alert">
            <strong>The decision was recorded, but the status was not changed:</strong> {partial}
          </div>
        ) : failed ? (
          <div className="inline-error" role="alert">
            <strong>Nothing was recorded:</strong> {failed.message}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

/** Records an `escalate` decision; the status stays as it is. */
export function EscalateModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const toast = useToast();
  const [note, setNote] = useState('');
  const m = useApiMutation(() => api.post(`/incidents/${inc.id}/decisions`, { decision: 'escalate', note: note.trim() }), {
    invalidate: ['/incidents'],
    onSuccess: () => {
      toast.success('Escalation recorded', 'The incident stays open; the decision is in the timeline.');
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Escalate ${incidentRef(inc)}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} disabled={!note.trim()} onClick={() => m.mutate()}>
            Escalate
          </Button>
        </>
      }
    >
      <div className="stack">
        <p className="muted small" style={{ margin: 0 }}>
          Records an escalation in the timeline. The status does not change.
        </p>
        <Field label="Justification" htmlFor="esc-note" required>
          <Textarea id="esc-note" rows={4} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        {m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

/** Confirmation to move a resolved / closed / false-positive incident back to Open. */
export function ReopenModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const toast = useToast();
  const m = useApiMutation(() => api.patch(`/incidents/${inc.id}`, { status: 'open' }), {
    invalidate: REFRESH,
    onSuccess: () => {
      toast.success('Incident reopened', `${incidentRef(inc)} is open again.`);
      onClose();
    },
  });
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Reopen ${incidentRef(inc)}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>
            Reopen
          </Button>
        </>
      }
    >
      <div className="stack">
        <p style={{ margin: 0 }}>
          The status goes from <strong>{humanize(inc.status)}</strong> back to <strong>Open</strong>. The earlier decisions and the resolution text stay in the history.
        </p>
        <p className="muted small" style={{ margin: 0 }}>
          If another live incident already tracks the same detections, the server refuses and you can merge the two instead.
        </p>
        {m.error ? <PatchError error={m.error} reopening /> : null}
      </div>
    </Modal>
  );
}
