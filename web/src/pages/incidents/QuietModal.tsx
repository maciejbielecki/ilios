// "Don't alert again": turns an incident into a suppression without typing field paths. The parts (program,
// computer, rule) come from the incident's own events and detections.

import { useId, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { api, asItems } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { Detection, Incident, IncidentEventRow, Page, Suppression } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { useToast } from '../../components/Toasts';
import { Button, Checkbox, Field, InlineError, Input, Modal, Select, Skeleton } from '../../components/ui';
import { incidentRef } from '../../lib/format';
import { narrowest, QUIET_PERIODS, quietBody, quietOptions, quietPreview, type QuietOptions, type QuietSelection } from './quietModel';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

const TITLE = t('Don’t alert me about this again');

export function QuietModal({ inc, onClose }: { inc: Incident; onClose: () => void }) {
  const { can } = useAuth();
  const allowed = can('rules:write');
  // the same queries (and keys) as the evidence tables of the page
  const events = useApiQuery<Page<IncidentEventRow>>(allowed ? `/incidents/${inc.id}/events` : null, { limit: 500 }, { placeholderData: undefined });
  const detections = useApiQuery<Page<Detection>>(allowed ? `/incidents/${inc.id}/detections` : null, { limit: 500 }, { placeholderData: undefined });

  if (!allowed) {
    return (
      <Modal open onOpenChange={(o) => !o && onClose()} title={TITLE} footer={<Button onClick={onClose}>{t('Close')}</Button>}>
        <p style={{ margin: 0 }}>
          {t('Your role cannot hide alerts. A user with the role Operator or Administrator can do it: give them the number of this incident, {ref}.', { ref: incidentRef(inc) })}
        </p>
      </Modal>
    );
  }
  if (!events.data || !detections.data) {
    const failed = (events.data ? null : events.error) ?? (detections.data ? null : detections.error);
    return (
      <Modal open onOpenChange={(o) => !o && onClose()} title={TITLE} footer={<Button onClick={onClose}>{t('Close')}</Button>}>
        {failed ? <InlineError error={failed} /> : <Skeleton rows={5} />}
      </Modal>
    );
  }
  return <QuietForm inc={inc} options={quietOptions(inc, asItems(detections.data), asItems(events.data))} onClose={onClose} />;
}

function Part({ label, value, values, chosen, onChosen, onValue }: { label: string; value: string; values: { value: string; label: string }[]; chosen: boolean; onChosen: (v: boolean) => void; onValue: (v: string) => void }) {
  const none = values.length === 0;
  let detail: ReactNode = <span className="muted small">{t('The incident does not name one.')}</span>;
  if (values.length === 1) detail = <span className="small break">{values[0]!.label}</span>;
  if (values.length > 1) detail = <Select aria-label={label} value={value} disabled={!chosen} onChange={(e) => onValue(e.target.value)} options={values} />;
  return (
    <div className="quiet-part">
      <Checkbox checked={chosen && !none} disabled={none} onChange={onChosen} label={label} />
      <div className="quiet-part-value">{detail}</div>
    </div>
  );
}

function QuietForm({ inc, options, onClose }: { inc: Incident; options: QuietOptions; onClose: () => void }) {
  const toast = useToast();
  const id = useId();
  const [sel, setSel] = useState<QuietSelection>(() => narrowest(options));
  // what a part goes back to when its box is ticked again
  const [last, setLast] = useState<QuietSelection>(() => narrowest(options));
  const [days, setDays] = useState('30');
  const [note, setNote] = useState('');
  const save = useApiMutation(() => api.post<Suppression>('/suppressions', quietBody(inc, sel, days, note)), {
    invalidate: ['/suppressions', '/pipeline'],
    onSuccess: () => {
      toast.success(t('You will not be alerted about this again'), t('You can change or remove this under Detection Rules, Suppressions.'));
      onClose();
    },
  });
  const set = <K extends keyof QuietSelection>(k: K, v: QuietSelection[K]) => {
    setSel((s) => ({ ...s, [k]: v }));
    if (v) setLast((s) => ({ ...s, [k]: v }));
  };
  const preview = quietPreview(sel);
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      title={TITLE}
      description={t('Choose what has to match. The more you tick, the less is hidden.')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Not now')}
          </Button>
          <Button variant="primary" loading={save.isPending} disabled={!preview} onClick={() => save.mutate()}>
            {t('Stop alerting')}
          </Button>
        </>
      }
    >
      <div className="stack">
        <div className="stack-sm">
          <Part
            label={t('This program')}
            chosen={!!sel.program}
            value={(sel.program ?? last.program)?.value ?? ''}
            values={options.programs.map((p) => ({ value: p.value, label: p.value }))}
            onChosen={(v) => set('program', v ? last.program : null)}
            onValue={(v) => set('program', options.programs.find((p) => p.value === v) ?? null)}
          />
          <Part
            label={t('This computer')}
            chosen={!!sel.computer}
            value={(sel.computer ?? last.computer)?.id ?? ''}
            values={options.computers.map((c) => ({ value: c.id, label: c.name }))}
            onChosen={(v) => set('computer', v ? last.computer : null)}
            onValue={(v) => set('computer', options.computers.find((c) => c.id === v) ?? null)}
          />
          <Part
            label={t('This rule')}
            chosen={!!sel.rule}
            value={(sel.rule ?? last.rule)?.id ?? ''}
            values={options.rules.map((r) => ({ value: r.id, label: r.name }))}
            onChosen={(v) => set('rule', v ? last.rule : null)}
            onValue={(v) => set('rule', options.rules.find((r) => r.id === v) ?? null)}
          />
        </div>
        <Field label={t('How long')} htmlFor={`${id}-days`}>
          <Select id={`${id}-days`} value={days} onChange={(e) => setDays(e.target.value)} options={QUIET_PERIODS} />
        </Field>
        <Field label={t('Why (optional)')} htmlFor={`${id}-note`} hint={t('For example: this is our backup program.')}>
          <Input id={`${id}-note`} value={note} maxLength={1500} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <div className="resolve-effect" aria-live="polite" data-testid="quiet-preview">
          {preview ? preview.text : t('Tick at least one box: without it nothing would be hidden.')}
        </div>
        {preview?.warning ? (
          <div className="banner banner-warn" role="alert">
            {preview.warning}
          </div>
        ) : null}
        <p className="muted small" style={{ margin: 0 }}>
          <T text="ILIOS still records what it finds, marked as suppressed. This incident itself does not change. You can undo this at any time under <a>Detection Rules, Suppressions</a>." tags={{ a: (c) => <Link to="/rules?tab=suppressions">{c}</Link> }} />
        </p>
        {save.error ? <InlineError error={save.error} /> : null}
      </div>
    </Modal>
  );
}
