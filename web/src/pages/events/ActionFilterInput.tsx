// Text filter with suggestions (a native `datalist`), e.g. the action names seen in the "Top actions" facet.

import { useEffect, useId, useState } from 'react';
import { Input } from '../../components/ui';
import { t, tc } from '../../i18n';

export function ActionFilterInput({
  value,
  onChange,
  suggestions,
  delay = 300,
}: {
  value: string;
  onChange: (v: string) => void;
  suggestions: readonly string[];
  delay?: number;
}) {
  const listId = useId();
  const [v, setV] = useState(value);
  useEffect(() => setV(value), [value]);
  useEffect(() => {
    if (v === value) return;
    const ms = setTimeout(() => onChange(v), delay);
    return () => clearTimeout(ms);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v]);
  return (
    <>
      <Input
        mono
        type="text"
        list={listId}
        value={v}
        aria-label={tc('event', 'Action')}
        placeholder={t('Action (pick or type)')}
        autoComplete="off"
        onChange={(e) => setV(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') onChange(v);
        }}
      />
      <datalist id={listId} data-testid="action-suggestions">
        {suggestions.map((s) => (
          <option key={s} value={s} />
        ))}
      </datalist>
    </>
  );
}
