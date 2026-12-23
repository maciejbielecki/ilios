// "What has to match" of a suppression: pick a field and a value, or (expert mode) type the path and the glob.

import { useId, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { useApiQuery } from '../../api/hooks';
import type { TopValue } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Button, IconButton, Input, Select, Switch } from '../../components/ui';
import '../../styles/settings.css';
import { fromPattern, isSimple, MATCH_MODES, PICK_FIELDS, toPattern, type ConditionRow, type MatchMode } from './conditions';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

/** Suggestions from the events of the last day; asked for only once the value is focused. */
function ValueInput({ n, field, mode, text, onText }: { n: number; field: string; mode: MatchMode; text: string; onText: (v: string) => void }) {
  const { can } = useAuth();
  const id = useId();
  const [focused, setFocused] = useState(false);
  const f = PICK_FIELDS.find((x) => x.path === field);
  const top = useApiQuery<TopValue[]>(focused && f?.top && can('events:read') ? '/events/top' : null, { field: f?.top, range: '24h', limit: 50 }, { staleTime: 300_000, placeholderData: undefined });
  const values = Array.isArray(top.data) ? top.data.flatMap((entry) => (entry.value ? [entry.value] : [])) : [];
  return (
    <>
      <Input
        aria-label={t('Condition {n} value', { n })}
        value={text}
        placeholder={f?.example}
        list={mode === 'is' && values.length ? id : undefined}
        onFocus={() => setFocused(true)}
        onChange={(e) => onText(e.target.value)}
      />
      <datalist id={id}>
        {values.map((v) => (
          <option key={v} value={v} />
        ))}
      </datalist>
    </>
  );
}

export function ConditionsEditor({ value, onChange, error }: { value: ConditionRow[]; onChange: (v: ConditionRow[]) => void; error?: string }) {
  const representable = value.every((c) => isSimple(c));
  const [expert, setExpert] = useState(!representable);
  // the mode of a row whose text is still empty: the stored value cannot carry it
  const [modes, setModes] = useState<Record<number, MatchMode>>({});
  const put = (i: number, c: ConditionRow) => onChange(value.map((x, j) => (j === i ? c : x)));
  const drop = (i: number) => {
    setModes({});
    onChange(value.filter((_, j) => j !== i));
  };
  const free = PICK_FIELDS.find((f) => !value.some((c) => c.key === f.path));

  return (
    <fieldset className="schema-group full">
      <legend>{t('What has to match')}</legend>
      <p className="field-hint">
        {t('Every line must be true for the same event. Upper and lower case do not matter. Without any line, everything the rule, system or agent above finds is hidden.')}
      </p>
      {value.map((c, i) => {
        const p = fromPattern(c.value) ?? { mode: 'is' as const, text: c.value };
        const mode = c.value === '' ? (modes[i] ?? 'is') : p.mode;
        return expert ? (
          <div className="row" key={i} style={{ flexWrap: 'nowrap' }}>
            <Input mono aria-label={t('Condition {n} field', { n: i + 1 })} placeholder="process.name" value={c.key} onChange={(e) => put(i, { ...c, key: e.target.value })} />
            <Input mono aria-label={t('Condition {n} value', { n: i + 1 })} placeholder="backup*.exe" value={c.value} onChange={(e) => put(i, { ...c, value: e.target.value })} />
            <IconButton label={t('Remove condition')} onClick={() => drop(i)}>
              <Trash2 size={14} />
            </IconButton>
          </div>
        ) : (
          <div className="cond-row" key={i}>
            <Select
              aria-label={t('Condition {n} field', { n: i + 1 })}
              value={c.key}
              onChange={(e) => put(i, { ...c, key: e.target.value })}
              // a field can be used once: the server keeps one value per field
              options={PICK_FIELDS.map((f) => ({ value: f.path, label: f.label, disabled: f.path !== c.key && value.some((x) => x.key === f.path) }))}
            />
            <Select
              aria-label={t('Condition {n} comparison', { n: i + 1 })}
              value={mode}
              onChange={(e) => {
                const m = e.target.value as MatchMode;
                setModes((s) => ({ ...s, [i]: m }));
                put(i, { ...c, value: toPattern(m, p.text) });
              }}
              options={MATCH_MODES}
            />
            <ValueInput n={i + 1} field={c.key} mode={mode} text={p.text} onText={(txt) => { setModes((s) => ({ ...s, [i]: mode })); put(i, { ...c, value: toPattern(mode, txt) }); }} />
            <IconButton label={t('Remove condition')} onClick={() => drop(i)}>
              <Trash2 size={14} />
            </IconButton>
          </div>
        );
      })}
      <div className="row-between">
        <Button size="sm" icon={<Plus size={13} />} disabled={!expert && !free} onClick={() => onChange([...value, { key: expert ? '' : (free?.path ?? ''), value: '' }])}>
          {t('Add condition')}
        </Button>
        <Switch
          checked={expert}
          disabled={expert && !representable}
          onChange={setExpert}
          label={t('Expert mode')}
          hint={expert && !representable ? t('These conditions can only be shown in expert mode.') : t('Type field paths and patterns yourself.')}
        />
      </div>
      {expert ? (
        <p className="field-hint">
          <T text="Dotted event field path (for example <code>process.name</code>) or a detection field with the <code>detection.</code> prefix (for example <code>detection.host</code>). <code>*</code> stands for any text and <code>?</code> for one character." tags={{ code: (c) => <code>{c}</code> }} />
        </p>
      ) : null}
      {error ? (
        <div className="field-error" role="alert">
          {error}
        </div>
      ) : null}
    </fieldset>
  );
}
