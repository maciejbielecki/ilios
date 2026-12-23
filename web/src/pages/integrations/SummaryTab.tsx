// Notifications, tab "Summary": a regular message that says how things are, also when all is quiet.

import { useState } from 'react';
import { Link } from 'react-router';
import { Send } from 'lucide-react';
import { api, errorMessage } from '../../api/client';
import { useApiMutation, useApiQuery } from '../../api/hooks';
import { WEEKDAYS, type SummarySchedule, type Weekday } from '../../api/operations';
import type { NotificationChannel } from '../../api/types';
import { ChoiceCards } from '../../components/ChoiceCards';
import { QueryState } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { TimeZoneInput } from '../../components/TimeZoneInput';
import { useToast } from '../../components/Toasts';
import { Button, CheckboxGroup, Field, InlineError, Panel, Select, Switch } from '../../components/ui';
import { formatShortDateTime } from '../../lib/format';
import { isTimeZone, ownTimeZone, weekdayName } from '../../lib/weekTime';
import { t, tn } from '../../i18n';
import { T } from '../../i18n/T';

const PATH = '/summary';
const pad = (n: number) => `${String(n).padStart(2, '0')}:00`;

type Form = Pick<SummarySchedule, 'enabled' | 'frequency' | 'weekday' | 'hour' | 'time_zone' | 'channel_ids'>;

export function toForm(s: SummarySchedule): Form {
  // never set up: suggest the time zone of the person instead of UTC
  const fresh = !s.enabled && s.channel_ids.length === 0;
  return { enabled: s.enabled, frequency: s.frequency, weekday: s.weekday, hour: s.hour, time_zone: fresh ? ownTimeZone() : s.time_zone, channel_ids: s.channel_ids };
}

/** What will happen, for the line above the form. */
export function summaryState(s: SummarySchedule, channels: readonly NotificationChannel[]): { tone: 'ok' | 'warn' | 'neutral'; text: string } {
  if (!s.enabled) return { tone: 'neutral', text: t('No summary is sent. Turn it on to get a regular message that also says when all is quiet.') };
  const usable = channels.filter((c) => s.channel_ids.includes(c.id) && c.enabled);
  if (usable.length === 0) return { tone: 'warn', text: t('The summary is on, but none of its channels is on. Nobody gets it.') };
  return { tone: 'ok', text: t('The next summary is sent on {time}.', { time: formatShortDateTime(s.next_at) }) };
}

function SummaryForm({ saved, channels, canWrite }: { saved: SummarySchedule; channels: NotificationChannel[]; canWrite: boolean }) {
  const toast = useToast();
  const [draft, setDraft] = useState<Partial<Form>>({});
  const f: Form = { ...toForm(saved), ...draft };
  const set = (part: Partial<Form>) => setDraft((d) => ({ ...d, ...part }));
  const save = useApiMutation(() => api.put<SummarySchedule>(PATH, { ...f, time_zone: f.time_zone.trim() }), {
    invalidate: [PATH],
    onSuccess: () => {
      setDraft({});
      toast.success(t('Summary saved'));
    },
  });
  const send = useApiMutation(() => api.post<{ channels: number }>(`${PATH}/send`), {
    invalidate: ['/notifications/deliveries'],
    onSuccess: (r) => toast.success(t('Summary is being sent'), tn(r.channels, 'It goes to {n} channel. The delivery log shows whether it arrived.', 'It goes to {n} channels. The delivery log shows whether it arrived.')),
    onError: (e) => toast.error(t('The summary was not sent'), errorMessage(e)),
  });
  const refused = save.error?.fieldErrors() ?? {};
  const zoneError = isTimeZone(f.time_zone.trim()) ? undefined : t('This time zone is not known. Example: Europe/Warsaw.');
  const noChannel = f.enabled && f.channel_ids.length === 0;
  const dirty = Object.keys(draft).length > 0;
  const savedUsable = channels.some((c) => c.enabled && saved.channel_ids.includes(c.id));
  const st = summaryState(saved, channels);
  return (
    <div className="stack">
      <Summary tone={st.tone}>{st.text}</Summary>
      <fieldset className="plain-fieldset stack" disabled={!canWrite}>
        <Switch checked={f.enabled} disabled={!canWrite} onChange={(enabled) => set({ enabled })} label={t('Send a summary regularly')} />
        <ChoiceCards
          legend={t('How often')}
          name="sum-frequency"
          value={f.frequency}
          onChange={(frequency) => set({ frequency })}
          options={[
            { value: 'daily', label: t('Every day'), hint: t('What happened since yesterday.') },
            { value: 'weekly', label: t('Every week'), hint: t('What happened in the last seven days.') },
          ]}
        />
        <div className="form-grid">
          {f.frequency === 'weekly' ? (
            <Field label={t('Day')} htmlFor="sum-day">
              <Select id="sum-day" value={f.weekday} onChange={(e) => set({ weekday: e.target.value as Weekday })} options={WEEKDAYS.map((d) => ({ value: d, label: weekdayName(d) }))} />
            </Field>
          ) : null}
          <Field label={t('Hour')} htmlFor="sum-hour">
            <Select id="sum-hour" value={String(f.hour)} onChange={(e) => set({ hour: Number(e.target.value) })} options={Array.from({ length: 24 }, (_, h) => ({ value: String(h), label: pad(h) }))} />
          </Field>
          <Field label={t('Time zone')} htmlFor="sum-zone" error={zoneError ?? refused.time_zone}>
            <TimeZoneInput id="sum-zone" value={f.time_zone} onChange={(time_zone) => set({ time_zone })} />
          </Field>
        </div>
        <div role="group" aria-label={t('Send to')} className={`field${noChannel ? ' field-invalid' : ''}`}>
          <span className="field-label">{t('Send to')}</span>
          {channels.length === 0 ? (
            <p className="muted small">
              <T text="There is no channel yet. <a>Add one first</a>." tags={{ a: (c) => <Link to="?tab=channels">{c}</Link> }} />
            </p>
          ) : (
            <CheckboxGroup options={channels.map((c) => ({ value: c.id, label: c.enabled ? c.name : t('{name} (off)', { name: c.name }) }))} value={f.channel_ids} onChange={(channel_ids) => set({ channel_ids })} />
          )}
          {noChannel || refused.channel_ids ? (
            <div className="field-error" role="alert">
              {t('Choose at least one channel.')}
            </div>
          ) : null}
        </div>
      </fieldset>
      {save.error && Object.keys(refused).length === 0 ? <InlineError error={save.error} /> : null}
      {canWrite ? (
        <div className="row">
          <Button variant="primary" loading={save.isPending} disabled={!dirty || noChannel || !!zoneError} onClick={() => save.mutate()}>
            {t('Save')}
          </Button>
          <Button icon={<Send size={14} />} loading={send.isPending} disabled={dirty || !savedUsable} onClick={() => send.mutate()}>
            {t('Send now')}
          </Button>
          <span className="small muted">
            {dirty ? t('Save your changes before you send a summary.') : savedUsable ? t('Sends one summary to the chosen channels, as a trial.') : t('Choose a channel that is on and save before you send a summary.')}
          </span>
        </div>
      ) : (
        <p className="small" role="note">
          <T text="Changing and sending the summary needs the permission <span>integrations:write</span>, which operators and administrators have." tags={{ span: (c) => <span className="mono">{c}</span> }} />
        </p>
      )}
    </div>
  );
}

export function SummaryTab({ canWrite, channels }: { canWrite: boolean; channels: NotificationChannel[] }) {
  const q = useApiQuery<SummarySchedule>(PATH);
  return (
    <Panel title={t('Regular summary')} actions={<Link to="?tab=deliveries&d_trigger=summary">{t('Summaries sent so far')}</Link>}>
      <p className="muted small prose-line" style={{ marginTop: 0 }}>
        {t('One message with the new and open incidents, computers that are silent, parts of ILIOS that need attention and agent updates that wait. It is sent also when all is quiet, so a missing summary tells you that something is wrong.')}
      </p>
      <QueryState query={q}>{(d) => <SummaryForm saved={d} channels={channels} canWrite={canWrite} />}</QueryState>
    </Panel>
  );
}
