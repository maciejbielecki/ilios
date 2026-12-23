import { beforeAll, describe, expect, it } from 'vitest';
import type { MaintenanceWindow, Rollout } from '../../api/operations';
import { inPolish } from '../../test/polish';

let m: typeof import('./maintenanceModel');
let r: typeof import('../settings/rolloutText');
let p: typeof import('../modules/profileText');
let i18n: typeof import('../../i18n');

beforeAll(async () => {
  await inPolish();
  [m, r, p, i18n] = await Promise.all([import('./maintenanceModel'), import('../settings/rolloutText'), import('../modules/profileText'), import('../../i18n')]);
});

describe('maintenance, rollouts and profiles in Polish', () => {
  it('maintenance windows', () => {
    expect(m.scheduleWords({ type: 'weekly', weekdays: ['sun', 'sat'], start_time: '22:00', end_time: '02:00', time_zone: 'Europe/Warsaw' })).toBe('Co tydzień: sobota i niedziela, od 22:00 do 02:00 następnego dnia.');
    const last = { starts_at: '', ends_at: '', finished: true, held_incidents: 2, silent_agents: 5 } as NonNullable<MaintenanceWindow['last']>;
    expect(m.heldWords({ state: 'scheduled', last })).toBe('Wstrzymane ostatnim razem: 2 incydenty i 5 milczących komputerów.');
  });

  it('a stopped rollout, with the reason the server writes in English', () => {
    const stopped = { state: 'stopped', stage: 0, stages: [{ test_group: false, percent: 100 }], counts: { failed: 1, silent: 0, manual: 2, total: 8 }, soak_minutes: 60 } as unknown as Rollout;
    expect(r.rolloutSentence(stopped, '2.0.0').text).toBe('ILIOS zatrzymał wersję 2.0.0, bo 1 z 6 komputerów ma z nią problem. Kolejne komputery jej nie dostaną.');
    expect(r.memberWord('failed')).toBe('Aktualizacja nieudana');
    expect(i18n.tServer('went back to version 1.0.0')).toBe('powrót do wersji 1.0.0');
    expect(i18n.tServer('update 2.0.0 was undone, version 1.0.0 is running again: it did not start')).toMatch(/^aktualizacja 2\.0\.0 została cofnięta/);
  });

  it('profiles by their id', () => {
    expect(p.profileName('minimal', 'Minimal')).toBe('Minimalny');
    expect(p.profileDescription('server', 'Always-on machines')).toMatch(/^Komputery stale włączone/);
    expect(p.profileName('kiosk', 'Kiosk')).toBe('Kiosk');
  });
});
