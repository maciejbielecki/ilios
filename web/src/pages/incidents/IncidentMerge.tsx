// Merge an incident into another live one (opened from the header's "Merge…" action).

import { useState } from 'react';
import { useNavigate } from 'react-router';
import { GitMerge } from 'lucide-react';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Incident, IncidentListItem, ListResponse } from '../../api/types';
import { ErrorPanel } from '../../components/QueryState';
import { useToast } from '../../components/Toasts';
import { Button, ConfirmButton, Field, Modal, Select } from '../../components/ui';
import { incidentRef } from '../../lib/format';
import { normalizeSeverity, SEVERITY_LABEL } from '../../lib/severity';

export function MergeModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const toast = useToast();
  const navigate = useNavigate();
  const [target, setTarget] = useState('');
  const live = useApiQuery<ListResponse<IncidentListItem>>('/incidents', { status: 'live', limit: 200, sort: 'last_event_at', order: 'desc' }, { staleTime: 30_000 });
  const candidates = asItems(live.data).filter((i) => i.id !== inc.id);
  const m = useApiMutation(() => api.post<Incident>(`/incidents/${inc.id}/merge`, { into_id: target }), {
    invalidate: ['/incidents', '/dashboard'],
    onSuccess: (dst) => {
      toast.success('Incidents merged', `${incidentRef(inc)} was merged into ${incidentRef(dst)}.`);
      onClose();
      navigate(`/incidents/${dst.id}`);
    },
  });
  const targetInc = candidates.find((c) => c.id === target);
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Merge ${incidentRef(inc)}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <ConfirmButton
            title="Merge incidents"
            message={
              <>
                Merge <strong>{incidentRef(inc)}</strong> into <strong>{targetInc ? `${incidentRef(targetInc)} — ${targetInc.title}` : 'the selected incident'}</strong>? This
                cannot be undone.
              </>
            }
            confirmLabel="Merge"
            variant="primary"
            disabled={!target}
            loading={m.isPending}
            icon={<GitMerge size={14} />}
            onConfirm={() => m.mutateAsync()}
          >
            Merge…
          </ConfirmButton>
        </>
      }
    >
      <div className="stack-sm">
        <p className="muted small" style={{ margin: 0 }}>
          Merge this incident into another live incident. Its events, detections and history move to the target.
        </p>
        {live.isError ? (
          <ErrorPanel error={live.error} compact />
        ) : (
          <Field label="Target incident" htmlFor="merge-target">
            <Select
              id="merge-target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={live.isPending ? 'Loading…' : candidates.length ? 'Select…' : 'No other live incidents'}
              options={candidates.map((c) => ({ value: c.id, label: `${incidentRef(c)} · ${SEVERITY_LABEL[normalizeSeverity(c.severity)]} · ${c.title}` }))}
            />
          </Field>
        )}
        {m.error ? (
          <div className="inline-error" role="alert">
            {m.error.message}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
