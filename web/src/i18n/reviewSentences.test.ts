// Texts of the server and the agents with other sentences inside.
import { beforeAll, describe, expect, it } from 'vitest';
import { inPolish } from '../test/polish';

let i18n: typeof import('.');

beforeAll(async () => {
  await inPolish();
  i18n = await import('.');
});

describe('sentences of the server that contain others', () => {
  it('are translated as a whole', () => {
    const pl = (s: string) => i18n.tServer(s);
    expect(pl('the isolation could not be set up and was undone: cannot start nft; the isolation from before goes on (isolated until 2026-12-23 10:00 UTC)')).toBe(
      'odcięcia od sieci nie udało się ustawić i zostało cofnięte: nie można uruchomić programu nft; poprzednie odcięcie od sieci trwa dalej, koniec: 2026-12-23 10:00 UTC',
    );
    expect(pl('the agent cannot do this now: the ILIOS server runs on this computer (192.0.2.1); isolating it would cut off the console and all other agents')).toMatch(
      /^agent nie może tego teraz zrobić: na tym komputerze działa serwer ILIOS \(192\.0\.2\.1\)/,
    );
    expect(pl('CommandLine|re: the converted rule would be too large')).toBe('CommandLine|re: po przekształceniu reguła byłaby za duża');
    expect(pl("CommandLine: a value longer than 2000 characters with 'windash' cannot be translated")).toMatch(/^CommandLine: wartości dłuższej niż 2000/);
    expect(pl('more than 500 search identifiers, or one longer than 200 characters')).toMatch(/^więcej niż 500/);
  });
});
