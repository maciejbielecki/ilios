// Maintenance windows in words, and the form behind the dialog. Pure.

import { WEEKDAYS, type MaintenanceSchedule, type MaintenanceWindow, type Weekday } from '../../api/operations';
import { formatShortDateTime, isoToLocalInput, localInputToIso } from '../../lib/format';
import { inWeekOrder, isTimeZone, ownTimeZone, weekdayName } from '../../lib/weekTime';
import { listAnd, t, tn } from '../../i18n';

/** The server refuses longer ones (api/maintenance_windows.rs `MAX_DAYS`). */
export const MAX_DAYS = 31;

export interface MaintenanceForm {
  name: string;
  reason: string;
  scope_type: MaintenanceWindow['scope_type'];
  scope_id: string;
  kind: MaintenanceSchedule['type'];
  /** Values of `<input type="datetime-local">`. */
  starts: string;
  ends: string;
  weekdays: Weekday[];
  start_time: string;
  end_time: string;
  time_zone: string;
  hold_critical: boolean;
  enabled: boolean;
}

const local = (ms: number) => isoToLocalInput(new Date(ms).toISOString());

/** A window that begins now and lasts `hours`. */
export function fromNow(hours: number, now: number = Date.now()): Pick<MaintenanceForm, 'starts' | 'ends'> {
  return { starts: local(now), ends: local(now + hours * 3_600_000) };
}

export function newForm(scope?: { type: 'system' | 'agent'; id: string }, now: number = Date.now()): MaintenanceForm {
  return {
    name: '', reason: '', scope_type: scope?.type ?? 'all', scope_id: scope?.id ?? '', kind: 'once', ...fromNow(2, now),
    weekdays: ['sun'], start_time: '22:00', end_time: '02:00', time_zone: ownTimeZone(), hold_critical: false, enabled: true,
  };
}

export function toForm(w: MaintenanceWindow): MaintenanceForm {
  const base = { ...newForm(), name: w.name, reason: w.reason, scope_type: w.scope_type, scope_id: w.scope_id ?? '', hold_critical: w.hold_critical, enabled: w.enabled };
  const s = w.schedule;
  return s.type === 'once'
    ? { ...base, kind: 'once', starts: isoToLocalInput(s.starts_at), ends: isoToLocalInput(s.ends_at) }
    : { ...base, kind: 'weekly', weekdays: s.weekdays, start_time: s.start_time, end_time: s.end_time, time_zone: s.time_zone };
}

export function scheduleOf(f: MaintenanceForm): MaintenanceSchedule {
  return f.kind === 'once'
    ? { type: 'once', starts_at: localInputToIso(f.starts) ?? '', ends_at: localInputToIso(f.ends) ?? '' }
    : { type: 'weekly', weekdays: inWeekOrder(f.weekdays), start_time: f.start_time, end_time: f.end_time, time_zone: f.time_zone.trim() };
}

export function bodyOf(f: MaintenanceForm) {
  return {
    name: f.name.trim(),
    reason: f.reason.trim(),
    enabled: f.enabled,
    scope_type: f.scope_type,
    scope_id: f.scope_type === 'all' ? null : f.scope_id,
    schedule: scheduleOf(f),
    hold_critical: f.hold_critical,
  };
}

/** What is still missing, by the name the server gives the field. */
export function formErrors(f: MaintenanceForm, now: number = Date.now()): Record<string, string> {
  const out: Record<string, string> = {};
  if (!f.name.trim()) out.name = t('Enter a name.');
  if (f.scope_type === 'system' && !f.scope_id) out.scope_id = t('Choose a system.');
  if (f.scope_type === 'agent' && !f.scope_id) out.scope_id = t('Choose a computer.');
  if (f.kind === 'once') {
    const [start, end] = [Date.parse(f.starts), Date.parse(f.ends)];
    if (Number.isNaN(start)) out['schedule.starts_at'] = t('Enter the start.');
    if (Number.isNaN(end)) out['schedule.ends_at'] = t('Enter the end.');
    else if (end <= start) out['schedule.ends_at'] = t('The end must be after the start.');
    else if (end <= now) out['schedule.ends_at'] = t('The end is in the past.');
    else if (end - start > MAX_DAYS * 86_400_000) out['schedule.ends_at'] = t('A maintenance window may last at most {days} days.', { days: MAX_DAYS });
  } else {
    if (f.weekdays.length === 0) out['schedule.weekdays'] = t('Choose at least one day.');
    if (!f.start_time) out['schedule.start_time'] = t('Enter the start.');
    if (!f.end_time) out['schedule.end_time'] = t('Enter the end.');
    if (!isTimeZone(f.time_zone.trim())) out['schedule.time_zone'] = t('This time zone is not known. Example: Europe/Warsaw.');
  }
  return out;
}

/** "Every week: Sunday, from 22:00 to 02:00 the next day." */
export function scheduleWords(s: MaintenanceSchedule): string {
  if (s.type === 'once') return t('Once: from {from} to {to}.', { from: formatShortDateTime(s.starts_at), to: formatShortDateTime(s.ends_at) });
  const overnight = s.end_time <= s.start_time;
  const v = { days: listAnd(inWeekOrder(s.weekdays).map(weekdayName)), from: s.start_time, to: s.end_time };
  if (s.weekdays.length === WEEKDAYS.length) {
    return overnight ? t('Every day from {from} to {to} the next day.', v) : t('Every day from {from} to {to}.', v);
  }
  return overnight ? t('Every week: {days}, from {from} to {to} the next day.', v) : t('Every week: {days}, from {from} to {to}.', v);
}

export function scopeWords(w: Pick<MaintenanceWindow, 'scope_type' | 'scope_name'>): string {
  if (w.scope_type === 'all') return t('All computers');
  return w.scope_type === 'system' ? t('System {name}', { name: w.scope_name ?? '—' }) : t('Computer {name}', { name: w.scope_name ?? '—' });
}

/** What the latest occurrence held back: "2 incidents and 1 silent computer were held back.", for one that comes again "last time". */
export function heldWords(w: Pick<MaintenanceWindow, 'last' | 'state'>): string | null {
  const last = w.last;
  if (!last) return null;
  const again = w.state !== 'over';
  const parts: string[] = [];
  if (last.held_incidents > 0) parts.push(tn(last.held_incidents, '{n} incident', '{n} incidents'));
  if (last.silent_agents > 0) parts.push(tn(last.silent_agents, '{n} silent computer', '{n} silent computers'));
  const what = listAnd(parts);
  if (!last.finished) return parts.length === 0 ? t('Nothing held back so far.') : t('Held back so far: {what}.', { what });
  if (parts.length === 0) return again ? t('Nothing was held back last time.') : t('Nothing was held back.');
  return again ? t('Held back last time: {what}.', { what }) : t('Held back: {what}.', { what });
}

/** What the window does, for the person who is about to save it. */
export function effectWords(holdCritical: boolean): string[] {
  return [
    t('During this time ILIOS sends no messages about new incidents and silent computers. It still records and checks everything.'),
    holdCritical ? t('Critical incidents wait as well. You learn about them only when the maintenance ends.') : t('Critical incidents are still reported at once.'),
    t('When the maintenance ends, you get one message with what was held back. A computer that is still silent then is reported.'),
  ];
}
