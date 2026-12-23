// Notifications, tab "Maintenance": times of planned work during which messages wait.

import { useState } from 'react';
import { Link } from 'react-router';
import { CalendarClock, Pencil, Plus, Trash2 } from 'lucide-react';
import { api, asItems, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import type { ListResponse } from '../../api/types';
import { WEEKDAYS, type MaintenanceWindow } from '../../api/operations';
import { useAuth } from '../../auth/AuthContext';
import { ChoiceCards } from '../../components/ChoiceCards';
import { DataTable, type Column } from '../../components/DataTable';
import { AgentSelect, SystemSelect } from '../../components/filters';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { TimeZoneInput } from '../../components/TimeZoneInput';
import { useToast } from '../../components/Toasts';
import { Badge, Button, CheckboxGroup, ConfirmButton, EmptyState, Field, IconButton, InlineError, Input, Modal, Panel, Select, Switch } from '../../components/ui';
import { formatShortDateTime } from '../../lib/format';
import { ownTimeZone, weekdayName } from '../../lib/weekTime';
import { useUrlState } from '../../lib/urlState';
import { bodyOf, effectWords, formErrors, fromNow, heldWords, newForm, scheduleOf, scheduleWords, scopeWords, toForm, type MaintenanceForm } from './maintenanceModel';
import { t, tc } from '../../i18n';
import { T } from '../../i18n/T';

const PATH = '/maintenance-windows';
const HOURS = [1, 2, 4, 8] as const;

const STATE: Record<MaintenanceWindow['state'], { word: string; tone: 'warn' | 'info' | 'muted' }> = {
  active: { word: t('In progress'), tone: 'warn' },
  scheduled: { word: t('Planned'), tone: 'info' },
  over: { word: tc('maintenance', 'Over'), tone: 'muted' },
  disabled: { word: tc('maintenance', 'Off'), tone: 'muted' },
};

function MaintenanceDialog({ window: w, scope, onClose }: { window: MaintenanceWindow | null; scope?: { type: 'system' | 'agent'; id: string }; onClose: () => void }) {
  const toast = useToast();
  const [f, setF] = useState<MaintenanceForm>(() => (w ? toForm(w) : newForm(scope)));
  const [checked, setChecked] = useState(false);
  const set = (part: Partial<MaintenanceForm>) => setF((x) => ({ ...x, ...part }));
  const save = useApiMutation(
    () => (w ? api.patch<MaintenanceWindow>(`${PATH}/${w.id}`, bodyOf(f)) : api.post<MaintenanceWindow>(PATH, bodyOf(f))),
    {
      invalidate: [PATH],
      onSuccess: () => {
        toast.success(w ? t('Maintenance window saved') : t('Maintenance window created'));
        onClose();
      },
    },
  );
  const errors = formErrors(f);
  const refused = save.error?.fieldErrors() ?? {};
  const fe = { ...refused, ...(checked ? errors : {}) };
  const ready = Object.keys(errors).length === 0;
  return (
    <Modal
      open
      onOpenChange={(o) => !o && onClose()}
      wide
      title={w ? t('Edit maintenance window') : t('New maintenance window')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('Cancel')}
          </Button>
          <Button variant="primary" type="submit" form="maintenance-form" loading={save.isPending}>
            {t('Save')}
          </Button>
        </>
      }
    >
      <form
        id="maintenance-form"
        className="form-grid"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          setChecked(true);
          if (ready) save.mutate();
        }}
      >
        <Field label={t('Name')} htmlFor="mw-name" required error={fe.name} hint={t('For example: Windows updates.')} className="full">
          <Input id="mw-name" value={f.name} maxLength={200} onChange={(e) => set({ name: e.target.value })} />
        </Field>
        <Field label={t('Which computers')} htmlFor="mw-scope">
          <Select
            id="mw-scope"
            value={f.scope_type}
            onChange={(e) => set({ scope_type: e.target.value as MaintenanceForm['scope_type'], scope_id: '' })}
            options={[
              { value: 'all', label: t('All computers') },
              { value: 'system', label: t('One system') },
              { value: 'agent', label: t('One computer') },
            ]}
          />
        </Field>
        {f.scope_type === 'system' ? (
          <Field label={t('System')} htmlFor="mw-system" required error={fe.scope_id}>
            <SystemSelect id="mw-system" value={f.scope_id} required onChange={(v) => set({ scope_id: v })} />
          </Field>
        ) : f.scope_type === 'agent' ? (
          <Field label={t('Computer')} htmlFor="mw-agent" required error={fe.scope_id}>
            <AgentSelect id="mw-agent" value={f.scope_id} allLabel={t('Select a computer')} onChange={(v) => set({ scope_id: v })} />
          </Field>
        ) : null}
        <div className="full">
          <ChoiceCards
            legend={t('When')}
            name="mw-kind"
            value={f.kind}
            onChange={(kind) => set({ kind })}
            options={[
              { value: 'once', label: t('Once'), hint: t('From now or at a time you choose.') },
              { value: 'weekly', label: t('Every week'), hint: t('Always on the same days, for example on Sunday night.') },
            ]}
          />
        </div>
        {f.kind === 'once' ? (
          <>
            <div className="full row">
              <span className="small muted">{t('Start now and last:')}</span>
              {HOURS.map((h) => (
                <Button key={h} size="sm" onClick={() => set(fromNow(h))}>
                  {t('{n} h', { n: h })}
                </Button>
              ))}
            </div>
            <Field label={t('Start')} htmlFor="mw-starts" required error={fe['schedule.starts_at']} hint={t('Time of this computer.')}>
              <Input id="mw-starts" type="datetime-local" value={f.starts} onChange={(e) => set({ starts: e.target.value })} />
            </Field>
            <Field label={t('End')} htmlFor="mw-ends" required error={fe['schedule.ends_at']}>
              <Input id="mw-ends" type="datetime-local" value={f.ends} onChange={(e) => set({ ends: e.target.value })} />
            </Field>
          </>
        ) : (
          <>
            <div className={`full field${fe['schedule.weekdays'] ? ' field-invalid' : ''}`} role="group" aria-label={t('Days')}>
              <span className="field-label">{t('Days')}</span>
              <CheckboxGroup options={WEEKDAYS.map((d) => ({ value: d, label: weekdayName(d) }))} value={f.weekdays} onChange={(v) => set({ weekdays: v as MaintenanceForm['weekdays'] })} />
              {fe['schedule.weekdays'] ? (
                <div className="field-error" role="alert">
                  {fe['schedule.weekdays']}
                </div>
              ) : null}
            </div>
            <Field label={t('Start')} htmlFor="mw-from" required error={fe['schedule.start_time']}>
              <Input id="mw-from" type="time" value={f.start_time} onChange={(e) => set({ start_time: e.target.value })} />
            </Field>
            <Field label={t('End')} htmlFor="mw-to" required error={fe['schedule.end_time']} hint={f.end_time && f.end_time <= f.start_time ? t('On the next day.') : undefined}>
              <Input id="mw-to" type="time" value={f.end_time} onChange={(e) => set({ end_time: e.target.value })} />
            </Field>
            <Field label={t('Time zone')} htmlFor="mw-zone" required error={fe['schedule.time_zone']} hint={t('The hours stay the same when the clocks change.')}>
              <TimeZoneInput id="mw-zone" value={f.time_zone} onChange={(v) => set({ time_zone: v })} />
            </Field>
          </>
        )}
        <div className="full">
          <Switch checked={f.hold_critical} onChange={(v) => set({ hold_critical: v })} label={t('Hold back critical incidents too')} hint={t('Leave this off unless your work is sure to cause critical incidents.')} />
        </div>
        <Field label={t('Note')} htmlFor="mw-reason" error={fe.reason} className="full" hint={t('What is planned and who does it. Only for people who look at this page.')}>
          <Input id="mw-reason" value={f.reason} maxLength={2000} onChange={(e) => set({ reason: e.target.value })} />
        </Field>
        <div className="full banner banner-info" role="note">
          <div className="stack-sm">
            {ready || f.kind === 'weekly' ? <strong>{scheduleWords(scheduleOf(f))}</strong> : null}
            {effectWords(f.hold_critical).map((line) => (
              <span key={line}>{line}</span>
            ))}
          </div>
        </div>
      </form>
      {save.error && Object.keys(refused).length === 0 ? <InlineError error={save.error} /> : null}
    </Modal>
  );
}

/** On other pages: why it is quiet at the moment. Nothing while no maintenance is in progress. */
export function MaintenanceNotice() {
  const { can } = useAuth();
  const q = useApiQuery<ListResponse<MaintenanceWindow>>(can('rules:read') ? PATH : null, { active: true, limit: 200 }, { refetchInterval: 60_000 });
  const active = asItems(q.data).filter((w) => w.state === 'active');
  const first = active[0];
  if (!first) return null;
  return (
    <Summary tone="neutral" icon={CalendarClock} actions={<Link to="/notifications?tab=maintenance">{t('Show maintenance')}</Link>}>
      {active.length === 1
        ? t("Maintenance '{name}' is in progress until {end}. Messages about incidents and silent computers wait. This concerns: {scope}.", { name: first.name, end: formatShortDateTime(first.next?.ends_at), scope: scopeWords(first) })
        : t('Several maintenance windows are in progress ({n}). Messages about the incidents and silent computers they cover wait.', { n: active.length })}
    </Summary>
  );
}

export function MaintenanceTab() {
  const { can } = useAuth();
  const toast = useToast();
  const canWrite = can('rules:write');
  // a window begins and ends without anybody doing anything
  const q = useApiQuery<ListResponse<MaintenanceWindow>>(PATH, { limit: 200 }, { refetchInterval: 60_000 });
  // `?plan=system:<id>` opens the dialog for that system or agent (links from their pages)
  const [u, setU] = useUrlState({ plan: '' });
  const planned = /^(system|agent):(.+)$/.exec(u.plan);
  const [dialog, setDialog] = useState<{ window: MaintenanceWindow | null } | null>(null);
  const open = dialog ?? (planned && canWrite ? { window: null } : null);
  const close = () => {
    setDialog(null);
    if (u.plan) setU({ plan: '' });
  };
  const toggle = useApiMutation(({ w, enabled }: { w: MaintenanceWindow; enabled: boolean }) => api.patch<MaintenanceWindow>(`${PATH}/${w.id}`, { enabled }), {
    invalidate: [PATH],
    onSuccess: (_r, { w, enabled }) =>
      enabled
        ? toast.success(t('Maintenance window turned on'))
        : toast.success(t('Maintenance window turned off'), w.state === 'active' ? t('It has ended now. What was held back is sent in one message.') : undefined),
    onError: (e) => toast.error(t('Could not save'), errorMessage(e)),
  });
  const del = useApiMutation((id: string) => api.del(`${PATH}/${id}`), {
    invalidate: [PATH],
    onSuccess: () => toast.success(t('Maintenance window deleted')),
    onError: (e) => toast.error(t('Delete failed'), errorMessage(e)),
  });
  const zone = ownTimeZone();
  const cols: Column<MaintenanceWindow>[] = [
    {
      id: 'name',
      header: t('Name'),
      sortValue: (w) => w.name,
      cell: (w) => (
        <div style={{ minWidth: 0 }}>
          <strong className="truncate" title={w.name}>{w.name}</strong>
          <div className="small muted">{scopeWords(w)}</div>
          {w.reason ? <div className="small muted truncate" title={w.reason}>{w.reason}</div> : null}
        </div>
      ),
    },
    {
      id: 'when',
      header: t('When'),
      width: '30%',
      cell: (w) => (
        <div className="small" style={{ minWidth: 190 }}>
          {scheduleWords(w.schedule)}
          {w.schedule.type === 'weekly' && w.schedule.time_zone !== zone ? <div className="muted">{t('Time zone: {zone}', { zone: w.schedule.time_zone })}</div> : null}
          {w.hold_critical ? <div className="muted">{t('Critical incidents wait too.')}</div> : null}
        </div>
      ),
    },
    {
      id: 'state',
      header: t('State'),
      width: 150,
      cell: (w) => (
        <div>
          <Badge tone={STATE[w.state].tone}>{STATE[w.state].word}</Badge>
          {w.next ? (
            <div className="small muted">
              {w.state === 'active' ? t('until {time}', { time: formatShortDateTime(w.next.ends_at) }) : t('next: {time}', { time: formatShortDateTime(w.next.starts_at) })}
            </div>
          ) : null}
        </div>
      ),
    },
    { id: 'last', header: t('Last time'), hideBelow: 'md', width: '20%', cell: (w) => <span className="small" style={{ display: 'block', minWidth: 130 }}>{w.last ? heldWords(w.last) : <span className="muted">—</span>}</span> },
    {
      id: 'on',
      header: tc('task', 'Enabled'),
      width: 92,
      nowrap: true,
      cell: (w) =>
        w.state === 'over' ? null : (
          <Switch checked={w.enabled} disabled={!canWrite || toggle.isPending} onChange={(enabled) => toggle.mutate({ w, enabled })} label={<span className="sr-only">{t('Enable {name}', { name: w.name })}</span>} aria-label={t('Enable {name}', { name: w.name })} />
        ),
    },
    {
      id: 'actions',
      header: '',
      width: 130,
      nowrap: true,
      cell: (w) =>
        canWrite ? (
          <span className="row" style={{ flexWrap: 'nowrap', gap: 4 }}>
            <IconButton label={t('Edit {name}', { name: w.name })} onClick={() => setDialog({ window: w })}>
              <Pencil size={14} />
            </IconButton>
            <ConfirmButton
              size="sm"
              variant="ghost"
              icon={<Trash2 size={14} />}
              title={t('Delete maintenance window')}
              message={w.state === 'active' ? t("Delete '{name}'? It is in progress and ends at once. What was held back is sent in one message.", { name: w.name }) : t("Delete '{name}'? Messages are then sent as usual at that time.", { name: w.name })}
              confirmLabel={t('Delete')}
              onConfirm={() => del.mutateAsync(w.id)}
            >
              {t('Delete')}
            </ConfirmButton>
          </span>
        ) : null,
    },
  ];
  const add = canWrite ? (
    <Button variant="primary" size="sm" icon={<Plus size={14} />} onClick={() => setDialog({ window: null })}>
      {t('Plan maintenance')}
    </Button>
  ) : null;
  return (
    <Panel title={t('Maintenance windows')} flush actions={add}>
      <p className="muted small prose-line" style={{ margin: '10px 14px 12px' }}>
        {t('Plan the times when you install updates or restart computers. Until the work ends, messages about incidents and silent computers wait. Nothing is lost: ILIOS records everything and then sends one message.')}
      </p>
      {canWrite ? null : (
        <p className="small" style={{ margin: '0 14px 12px' }} role="note">
          <T text="Planning maintenance needs the permission <span>rules:write</span>, which operators and administrators have." tags={{ span: (c) => <span className="mono">{c}</span> }} />
        </p>
      )}
      <QueryState query={q} isEmpty={(d) => asItems(d).length === 0} empty={<EmptyState title={t('No maintenance planned')} icon={<CalendarClock size={20} />}>{t('Messages are sent at all times.')}</EmptyState>}>
        {(d) => <DataTable columns={cols} rows={asItems(d)} rowKey={(w) => w.id} />}
      </QueryState>
      {open ? (
        <MaintenanceDialog
          key={open.window?.id ?? u.plan}
          window={open.window}
          scope={planned && !open.window ? { type: planned[1] as 'system' | 'agent', id: planned[2]! } : undefined}
          onClose={close}
        />
      ) : null}
    </Panel>
  );
}
