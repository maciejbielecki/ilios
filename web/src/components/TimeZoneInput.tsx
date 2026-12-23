import { useId, useMemo } from 'react';
import { timeZones } from '../lib/weekTime';
import { Input } from './ui';

/** A time zone by its name; the browser suggests the known ones while typing. */
export function TimeZoneInput({ id, value, onChange, disabled }: { id: string; value: string; onChange: (v: string) => void; disabled?: boolean }) {
  const list = useId();
  const zones = useMemo(timeZones, []);
  return (
    <>
      <Input id={id} list={list} value={value} disabled={disabled} autoComplete="off" spellCheck={false} onChange={(e) => onChange(e.target.value)} />
      <datalist id={list}>
        {zones.map((z) => (
          <option key={z} value={z} />
        ))}
      </datalist>
    </>
  );
}
