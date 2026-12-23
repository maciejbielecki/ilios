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
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export function MergeModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const toast = useToast();
  const navigate = useNavigate();
  const [target, setTarget] = useState('');
  const live = useApiQuery<ListResponse<IncidentListItem>>('/incidents', { status: 'live', limit: 200, sort: 'last_event_at', order: 'desc' }, { staleTime: 30_000 });
  const candidates = asItems(live.data).filter((i) => i.id !== inc.id);
  const m = useApiMutation(() => api.post<Incident>(`/incidents/${inc.id}/merge`, { into_id: target }), {
    invalidate: ['/incidents', '/dashboard'],
    onSuccess: (dst) => {
      toast.success(t('Incidents merged'), t('{source} was merged into {target}.', { source: incidentRef(inc), target: incidentRef(dst) }));
      onClose();
      navigate(`/incidents/${dst.id}`);
    },
  });
  const targetInc = candidates.find((c) => c.id === target);
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={t('Merge {ref}', { ref: incidentRef(inc) })}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <ConfirmButton
            title={t('Merge incidents')}
            message={
              targetInc ? (
                <T text="Merge {source} into {target}? This cannot be undone." values={{ source: <strong>{incidentRef(inc)}</strong>, target: <strong>{`${incidentRef(targetInc)} — ${targetInc.title}`}</strong> }} />
              ) : (
                <T text="Merge {source} into <b>the selected incident</b>? This cannot be undone." values={{ source: <strong>{incidentRef(inc)}</strong> }} tags={{ b: (c) => <strong>{c}</strong> }} />
              )
            }
            confirmLabel={t('Merge')}
            variant="primary"
            disabled={!target}
            loading={m.isPending}
            icon={<GitMerge size={14} />}
            onConfirm={() => m.mutateAsync()}
          >
            {t('Merge…')}
          </ConfirmButton>
        </>
      }
    >
      <div className="stack-sm">
        <p className="muted small" style={{ margin: 0 }}>
          {t('Merge this incident into another live incident. Its events, detections and history move to the target.')}
        </p>
        {live.isError && !live.data ? (
          <ErrorPanel error={live.error} compact />
        ) : (
          <Field label={t('Target incident')} htmlFor="merge-target">
            <Select
              id="merge-target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={live.isPending ? t('Loading…') : candidates.length ? t('Select…') : t('No other live incidents')}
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
