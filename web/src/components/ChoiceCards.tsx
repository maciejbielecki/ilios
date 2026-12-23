import type { ReactNode } from 'react';
import { cx } from './ui';

/** One choice out of a few, each explained in a sentence: radio buttons drawn as cards. */
export function ChoiceCards<V extends string>({
  legend,
  name,
  value,
  onChange,
  options,
  disabled,
}: {
  legend: ReactNode;
  /** Name of the radio group; unique on the page. */
  name: string;
  value: V | null;
  onChange: (v: V) => void;
  options: readonly { value: V; label: ReactNode; hint?: ReactNode }[];
  disabled?: boolean;
}) {
  return (
    <fieldset className={cx('choices', options.length === 3 && 'choices-3')} disabled={disabled}>
      <legend>{legend}</legend>
      {options.map((o) => (
        <label key={o.value} className={cx(value === o.value && 'is-chosen')}>
          <input type="radio" name={name} value={o.value} checked={value === o.value} onChange={() => onChange(o.value)} />
          <span>
            <strong>{o.label}</strong>
            {o.hint ? <span className="small muted">{o.hint}</span> : null}
          </span>
        </label>
      ))}
    </fieldset>
  );
}
