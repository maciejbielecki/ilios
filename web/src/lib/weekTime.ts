// Days of the week and time zones, as the server names them ("mon", "Europe/Warsaw") and as people do.

import { WEEKDAYS, type Weekday } from '../api/operations';
import { locale } from '../i18n';

const long = new Intl.DateTimeFormat(locale(), { weekday: 'long', timeZone: 'UTC' });
const short = new Intl.DateTimeFormat(locale(), { weekday: 'short', timeZone: 'UTC' });
/** 1 January 2024 was a Monday. */
const dateOf = (d: Weekday) => new Date(Date.UTC(2024, 0, 1 + WEEKDAYS.indexOf(d)));

export const weekdayName = (d: Weekday): string => long.format(dateOf(d));
export const weekdayShort = (d: Weekday): string => short.format(dateOf(d));
/** The chosen days in the order of the week. */
export const inWeekOrder = (days: readonly Weekday[]): Weekday[] => WEEKDAYS.filter((d) => days.includes(d));

/** The time zone of this browser. */
export function ownTimeZone(): string {
  try {
    return new Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

export function timeZones(): string[] {
  try {
    return ['UTC', ...Intl.supportedValuesOf('timeZone').filter((z) => z !== 'UTC')];
  } catch {
    return ['UTC'];
  }
}

export function isTimeZone(zone: string): boolean {
  try {
    new Intl.DateTimeFormat('en', { timeZone: zone });
    return zone.trim() !== '';
  } catch {
    return false;
  }
}
