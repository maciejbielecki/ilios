// Renders an editing form from a JSON Schema. Supported: string (incl.
// password / x-secret / multi-line), number, integer, boolean, enum,
// arrays of strings/numbers/enums, nested objects. Anything else falls back to
// a validated JSON text field, so no schema is ever un-editable.

import { useEffect, useId, useState, type ReactNode } from 'react';
import { Eye, EyeOff, KeyRound } from 'lucide-react';
import type { JsonSchema } from '../api/types';
import { differsFromDefault, isAdvancedProperty, isNullable, isSecret, jsonExample, jsonShape, labelForKey, orderedProperties, schemaKind, SECRET_MASK, withDefaults } from '../lib/schema';
import { Checkbox, CheckboxGroup, cx, Disclosure } from './ui';
import { t, tServer } from '../i18n';
import { T } from '../i18n/T';

export interface SchemaFormProps {
  schema: JsonSchema;
  value: Record<string, unknown>;
  onChange: (v: Record<string, unknown>) => void;
  /** Field errors keyed by dotted path (client validation and/or server details). */
  errors?: Record<string, string>;
  /** 'edit': secret fields start empty and are kept server-side when left empty. */
  secretMode?: 'create' | 'edit';
  /** Secret fields that already have a stored value (edit mode). */
  storedSecrets?: ReadonlySet<string>;
  disabled?: boolean;
  idPrefix?: string;
  /**
   * Edit mode only: offer "Remove stored value" for stored secret fields,
   * which sets the field to `null` (the caller must send `null` to the
   * server). Off by default because not every endpoint supports removal.
   */
  allowSecretRemoval?: boolean;
  /**
   * Tuck rarely needed optional properties (`x-advanced: true` or transport
   * tuning keys such as `tls_*`, `proxy*`, `timeout*`) into a closed
   * "Advanced" group. Default true. Submitted values are not affected.
   */
  advanced?: boolean;
}

export function SchemaForm({
  schema,
  value,
  onChange,
  errors = {},
  secretMode = 'create',
  storedSecrets,
  disabled,
  idPrefix,
  allowSecretRemoval,
  advanced = true,
}: SchemaFormProps) {
  const auto = useId();
  const kind = schemaKind(schema);
  if (kind !== 'object') {
    return (
      <SchemaField
        name="value"
        path=""
        schema={schema}
        value={value}
        onChange={(v) => onChange((v ?? {}) as Record<string, unknown>)}
        errors={errors}
        required={false}
        secretMode={secretMode}
        storedSecrets={storedSecrets}
        disabled={disabled}
        idPrefix={idPrefix ?? auto}
        allowSecretRemoval={allowSecretRemoval}
        advanced={advanced}
      />
    );
  }
  const props = Object.entries(schema.properties ?? {});
  if (props.length === 0) return <p className="muted">{t('This module has no configurable settings.')}</p>;
  return (
    <div className="schema-form">
      {errors[''] ? (
        <div className="field-error" role="alert">
          {errors['']}
        </div>
      ) : null}
      <ObjectFields
        schema={schema}
        value={value}
        onChange={onChange}
        path=""
        errors={errors}
        secretMode={secretMode}
        storedSecrets={storedSecrets}
        disabled={disabled}
        idPrefix={idPrefix ?? auto}
        allowSecretRemoval={allowSecretRemoval}
        advanced={advanced}
      />
    </div>
  );
}

interface FieldCtx {
  errors: Record<string, string>;
  secretMode: 'create' | 'edit';
  storedSecrets?: ReadonlySet<string>;
  disabled?: boolean;
  idPrefix: string;
  allowSecretRemoval?: boolean;
  advanced?: boolean;
}

function hasErrorUnder(errors: Record<string, string>, path: string): boolean {
  return Object.keys(errors).some((k) => k === path || k.startsWith(`${path}.`) || k.startsWith(`${path}[`));
}

function ObjectFields({
  schema,
  value,
  onChange,
  path,
  ...ctx
}: FieldCtx & {
  schema: JsonSchema;
  value: Record<string, unknown>;
  onChange: (v: Record<string, unknown>) => void;
  path: string;
}) {
  const req = new Set(schema.required ?? []);
  const entries = orderedProperties(schema).filter(([, p]) => !p.readOnly);
  const isAdv = (k: string, p: JsonSchema) => ctx.advanced !== false && isAdvancedProperty(k, p, req.has(k));
  let main = entries.filter(([k, p]) => !isAdv(k, p));
  let adv = entries.filter(([k, p]) => isAdv(k, p));
  // a form made only of advanced properties is shown as is
  if (main.length === 0) {
    main = entries;
    adv = [];
  }
  const childPath = (k: string) => (path ? `${path}.${k}` : k);
  const renderField = ([k, p]: [string, JsonSchema]) => (
    <SchemaField
      key={k}
      name={k}
      path={childPath(k)}
      schema={p}
      value={value?.[k]}
      required={req.has(k)}
      onChange={(v) => {
        const next = { ...(value ?? {}) };
        if (v === undefined) delete next[k];
        else next[k] = v;
        onChange(next);
      }}
      {...ctx}
    />
  );
  // the group opens by itself when it hides an error or a changed value
  const hasError = adv.some(([k]) => hasErrorUnder(ctx.errors, childPath(k)));
  const changed = adv.some(([k, p]) => differsFromDefault(p, value?.[k]));
  return (
    <>
      {main.map(renderField)}
      {adv.length > 0 ? (
        <Disclosure
          key={hasError ? 'adv-open' : 'adv'}
          id={`${ctx.idPrefix}-advanced-${path.replace(/[^a-zA-Z0-9_-]/g, '_') || 'root'}`}
          title={t('Advanced')}
          count={adv.length}
          defaultOpen={hasError || changed}
        >
          <div className="schema-advanced">{adv.map(renderField)}</div>
        </Disclosure>
      ) : null}
    </>
  );
}

function fieldId(prefix: string, path: string) {
  return `${prefix}-${path.replace(/[^a-zA-Z0-9_-]/g, '_') || 'root'}`;
}

function SchemaField({
  name,
  path,
  schema,
  value,
  onChange,
  required,
  ...ctx
}: FieldCtx & {
  name: string;
  path: string;
  schema: JsonSchema;
  value: unknown;
  onChange: (v: unknown) => void;
  required: boolean;
}) {
  const kind = schemaKind(schema);
  const id = fieldId(ctx.idPrefix, path);
  const label = schema.title ? tServer(schema.title) : labelForKey(name);
  const description = schema.description ? tServer(schema.description) : undefined;
  const error = ctx.errors[path];
  const secret = isSecret(schema);
  const stored = ctx.secretMode === 'edit' && secret && (ctx.storedSecrets ? ctx.storedSecrets.has(path) : true);
  const showRequired = required && !(ctx.secretMode === 'edit' && secret);
  const descId = schema.description ? `${id}-desc` : undefined;
  const errId = error ? `${id}-err` : undefined;
  const describedBy = [errId, descId].filter(Boolean).join(' ') || undefined;

  if (kind === 'object') {
    return (
      <fieldset className="schema-group">
        <legend>{label}</legend>
        {description ? <p className="field-hint">{description}</p> : null}
        <ObjectFields
          schema={schema}
          value={(value && typeof value === 'object' ? value : {}) as Record<string, unknown>}
          onChange={onChange}
          path={path}
          {...ctx}
        />
      </fieldset>
    );
  }

  if (kind === 'boolean') {
    return (
      <div className={cx('field', error && 'field-invalid')}>
        <Checkbox
          label={label}
          checked={value === true}
          disabled={ctx.disabled}
          onChange={(c) => onChange(c)}
        />
        {description ? <div className="field-hint" id={descId}>{description}</div> : null}
        {error ? <div className="field-error" id={errId} role="alert">{t('{label} {problem}', { label, problem: error })}</div> : null}
      </div>
    );
  }

  let control: ReactNode;
  if (kind === 'enum') {
    const opts = schema.enum ?? [];
    control = (
      <select
        id={id}
        className="input select"
        value={value === undefined || value === null ? '' : String(value)}
        disabled={ctx.disabled}
        aria-invalid={!!error}
        aria-describedby={describedBy}
        onChange={(e) => {
          const raw = e.target.value;
          if (raw === '') return onChange(undefined);
          const match = opts.find((o) => String(o) === raw);
          onChange(match);
        }}
      >
        {!required || value === undefined ? <option value="">{required ? t('Select…') : t('(not set)')}</option> : null}
        {opts.map((o) => (
          <option key={String(o)} value={String(o)}>
            {String(o)}
          </option>
        ))}
      </select>
    );
  } else if (kind === 'string') {
    control = secret ? (
      <>
        <SecretInput
          id={id}
          value={typeof value === 'string' ? value : ''}
          onChange={(v) => onChange(v === '' ? undefined : v)}
          stored={stored}
          disabled={ctx.disabled || value === null}
          describedBy={describedBy}
          invalid={!!error}
        />
        {stored && ctx.allowSecretRemoval ? (
          <Checkbox
            label={t('Remove the stored value')}
            checked={value === null}
            disabled={ctx.disabled}
            onChange={(c) => onChange(c ? null : undefined)}
          />
        ) : null}
      </>
    ) : (schema.maxLength ?? 0) > 200 || schema.format === 'textarea' || schema['x-multiline'] === true ? (
      <textarea
        id={id}
        className="input textarea"
        value={typeof value === 'string' ? value : ''}
        disabled={ctx.disabled}
        aria-invalid={!!error}
        aria-describedby={describedBy}
        onChange={(e) => onChange(e.target.value === '' ? undefined : e.target.value)}
      />
    ) : (
      <input
        id={id}
        className={cx('input', (schema.format === 'uri' || schema.format === 'url') && 'mono')}
        type={schema.format === 'email' ? 'email' : schema.format === 'uri' || schema.format === 'url' ? 'url' : 'text'}
        value={typeof value === 'string' ? value : ''}
        placeholder={schema.default !== undefined ? String(schema.default) : undefined}
        disabled={ctx.disabled}
        aria-invalid={!!error}
        aria-describedby={describedBy}
        onChange={(e) => onChange(e.target.value === '' ? (isNullable(schema) ? null : undefined) : e.target.value)}
      />
    );
  } else if (kind === 'number' || kind === 'integer') {
    control = (
      <NumberInput id={id} value={value} integer={kind === 'integer'} schema={schema} onChange={onChange} disabled={ctx.disabled} describedBy={describedBy} invalid={!!error} />
    );
  } else if (kind === 'array') {
    const items = schema.items as JsonSchema;
    const ik = schemaKind(items);
    if (ik === 'enum') {
      const arr = Array.isArray(value) ? value.map(String) : [];
      control = (
        <CheckboxGroup
          options={(items.enum ?? []).map((o) => ({ value: String(o), label: String(o) }))}
          value={arr}
          onChange={(v) => onChange(v)}
        />
      );
    } else {
      control = <LinesInput id={id} value={value} numeric={ik === 'number' || ik === 'integer'} onChange={onChange} disabled={ctx.disabled} describedBy={describedBy} invalid={!!error} />;
    }
  } else if (kind === 'map') {
    control = (
      <MapInput
        id={id}
        label={label}
        value={value}
        secret={secret || isSecret(schema.additionalProperties as JsonSchema)}
        onChange={onChange}
        disabled={ctx.disabled}
      />
    );
  } else if (jsonShape(schema) === 'objects') {
    control = <ObjectListInput id={id} label={label} schema={schema} value={value} onChange={onChange} path={path} ctx={ctx} />;
  } else if (jsonShape(schema) === 'strings') {
    control = <LinesInput id={id} value={value} numeric={false} onChange={onChange} disabled={ctx.disabled} describedBy={describedBy} invalid={!!error} />;
  } else {
    control = <JsonInput id={id} value={value} example={jsonExample(schema)} onChange={onChange} disabled={ctx.disabled} describedBy={describedBy} invalid={!!error} />;
  }

  return (
    <div className={cx('field', error && 'field-invalid')}>
      <label className="field-label" htmlFor={id}>
        {label}
        {showRequired ? <span className="req" aria-hidden> *</span> : null}
        {secret ? <KeyRound size={12} className="faint" aria-label={t('secret')} /> : null}
        <span className="field-key mono">{name}</span>
      </label>
      {control}
      {error ? (
        <div className="field-error" id={errId} role="alert">
          {t('{label} {problem}', { label, problem: error })}
        </div>
      ) : null}
      {description ? (
        <div className="field-hint" id={descId}>
          {description}
        </div>
      ) : null}
      {(kind === 'array' && schemaKind(schema.items as JsonSchema) !== 'enum') || (kind === 'json' && jsonShape(schema) === 'strings') ? (
        <div className="field-hint">{t('One entry per line.')}</div>
      ) : null}
    </div>
  );
}

function SecretInput({
  id,
  value,
  onChange,
  stored,
  disabled,
  describedBy,
  invalid,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  stored: boolean;
  disabled?: boolean;
  describedBy?: string;
  invalid?: boolean;
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="input-group">
      <input
        id={id}
        className="input mono"
        type={show ? 'text' : 'password'}
        autoComplete="new-password"
        value={value}
        placeholder={stored ? t('Stored — leave empty to keep') : ''}
        disabled={disabled}
        aria-invalid={invalid}
        aria-describedby={describedBy}
        onChange={(e) => onChange(e.target.value)}
      />
      <button type="button" className="icon-btn" aria-label={show ? t('Hide value') : t('Show value')} onClick={() => setShow((s) => !s)}>
        {show ? <EyeOff size={14} /> : <Eye size={14} />}
      </button>
    </div>
  );
}

/**
 * Name/value rows for a map of strings. With `secret`, values are write-only:
 * a value equal to the server mask (`********`) stays the mask (= keep the
 * stored value) until the user types a new one.
 */
function MapInput({
  id,
  label,
  value,
  secret,
  onChange,
  disabled,
}: {
  id: string;
  label: string;
  value: unknown;
  secret: boolean;
  onChange: (v: unknown) => void;
  disabled?: boolean;
}) {
  const toRows = (v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v) ? Object.entries(v as Record<string, unknown>).map(([k, x]) => ({ k, v: String(x ?? '') })) : [];
  const [rows, setRows] = useState<{ k: string; v: string }[]>(() => toRows(value));
  const emit = (next: { k: string; v: string }[]) => {
    setRows(next);
    const out: Record<string, string> = {};
    for (const r of next) if (r.k.trim()) out[r.k.trim()] = r.v;
    onChange(next.length === 0 && (value === undefined || value === null) ? undefined : out);
  };
  return (
    <div className="stack-sm" id={id}>
      {rows.map((r, i) => {
        const kept = secret && r.v === SECRET_MASK;
        return (
          <div className="row" key={i} style={{ flexWrap: 'nowrap' }}>
            <input
              className="input mono"
              aria-label={t('{label} name {i}', { label, i: i + 1 })}
              placeholder={t('Name')}
              value={r.k}
              disabled={disabled}
              onChange={(e) => emit(rows.map((x, j) => (j === i ? { ...x, k: e.target.value } : x)))}
            />
            <input
              className="input mono"
              aria-label={t('{label} value {i}', { label, i: i + 1 })}
              type={secret ? 'password' : 'text'}
              autoComplete={secret ? 'new-password' : 'off'}
              placeholder={kept ? t('Stored — leave empty to keep') : t('Value')}
              value={kept ? '' : r.v}
              disabled={disabled}
              onChange={(e) => emit(rows.map((x, j) => (j === i ? { ...x, v: e.target.value === '' && kept ? SECRET_MASK : e.target.value } : x)))}
            />
            <button
              type="button"
              className="icon-btn"
              aria-label={t('Remove {label} {k}', { label, k: r.k || i + 1 })}
              disabled={disabled}
              onClick={() => emit(rows.filter((_, j) => j !== i))}
            >
              ×
            </button>
          </div>
        );
      })}
      <div>
        <button type="button" className="btn btn-secondary btn-sm" disabled={disabled} onClick={() => setRows([...rows, { k: '', v: '' }])}>
          {t('Add entry')}
        </button>
      </div>
    </div>
  );
}

function NumberInput({
  id,
  value,
  integer,
  schema,
  onChange,
  disabled,
  describedBy,
  invalid,
}: {
  id: string;
  value: unknown;
  integer: boolean;
  schema: JsonSchema;
  onChange: (v: unknown) => void;
  disabled?: boolean;
  describedBy?: string;
  invalid?: boolean;
}) {
  const [text, setText] = useState(value === undefined || value === null ? '' : String(value));
  useEffect(() => {
    const cur = text.trim() === '' ? undefined : Number(text);
    if (cur !== value && !(Number.isNaN(cur) && typeof value === 'string')) setText(value === undefined || value === null ? '' : String(value));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value]);
  return (
    <input
      id={id}
      className="input mono"
      inputMode={integer ? 'numeric' : 'decimal'}
      value={text}
      min={schema.minimum}
      max={schema.maximum}
      placeholder={schema.default !== undefined ? String(schema.default) : undefined}
      disabled={disabled}
      aria-invalid={invalid}
      aria-describedby={describedBy}
      onChange={(e) => {
        const txt = e.target.value;
        setText(txt);
        if (txt.trim() === '') return onChange(undefined);
        const n = Number(txt);
        // keep the raw text when it is not a number so validation can report it
        onChange(Number.isNaN(n) ? txt : n);
      }}
    />
  );
}

function LinesInput({
  id,
  value,
  numeric,
  onChange,
  disabled,
  describedBy,
  invalid,
}: {
  id: string;
  value: unknown;
  numeric: boolean;
  onChange: (v: unknown) => void;
  disabled?: boolean;
  describedBy?: string;
  invalid?: boolean;
}) {
  const fromValue = Array.isArray(value) ? value.map(String).join('\n') : '';
  const [text, setText] = useState(fromValue);
  useEffect(() => {
    const parsed = text.split('\n').map((l) => l.trim()).filter(Boolean).join('\n');
    if (parsed !== fromValue) setText(fromValue);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fromValue]);
  return (
    <textarea
      id={id}
      className="input textarea mono"
      rows={Math.min(8, Math.max(3, text.split('\n').length + 1))}
      value={text}
      disabled={disabled}
      aria-invalid={invalid}
      aria-describedby={describedBy}
      onChange={(e) => {
        setText(e.target.value);
        const lines = e.target.value.split('\n').map((l) => l.trim()).filter(Boolean);
        onChange(numeric ? lines.map((l) => (Number.isNaN(Number(l)) ? l : Number(l))) : lines);
      }}
    />
  );
}

/** A list of objects with a known shape: one group of fields per entry, with Add and Remove. */
function ObjectListInput({
  id,
  label,
  schema,
  value,
  onChange,
  path,
  ctx,
}: {
  id: string;
  label: string;
  schema: JsonSchema;
  value: unknown;
  onChange: (v: unknown) => void;
  path: string;
  ctx: FieldCtx;
}) {
  const items = schema.items as JsonSchema;
  const list = Array.isArray(value) ? (value as Record<string, unknown>[]) : [];
  const emit = (next: Record<string, unknown>[]) => onChange(next.length === 0 && schema.default === undefined ? undefined : next);
  return (
    <div className="stack-sm" id={id}>
      {list.length === 0 ? <div className="field-hint">{t('No entries yet.')}</div> : null}
      {list.map((item, i) => (
        <fieldset className="schema-group" key={i}>
          <legend>{`${label} ${i + 1}`}</legend>
          <ObjectFields
            schema={items}
            value={item && typeof item === 'object' ? item : {}}
            onChange={(v) => emit(list.map((x, j) => (j === i ? v : x)))}
            path={`${path}[${i}]`}
            {...ctx}
          />
          <div>
            <button type="button" className="btn btn-ghost btn-sm" disabled={ctx.disabled} aria-label={t('Remove {label} {i}', { label, i: i + 1 })} onClick={() => emit(list.filter((_, j) => j !== i))}>
              {t('Remove')}
            </button>
          </div>
        </fieldset>
      ))}
      <div>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={ctx.disabled}
          onClick={() => emit([...list, withDefaults(items, undefined) as Record<string, unknown>])}
        >
          {t('Add {label} entry', { label: label.toLowerCase() })}
        </button>
      </div>
    </div>
  );
}

function JsonInput({
  id,
  value,
  example,
  onChange,
  disabled,
  describedBy,
  invalid,
}: {
  id: string;
  value: unknown;
  example: string;
  onChange: (v: unknown) => void;
  disabled?: boolean;
  describedBy?: string;
  invalid?: boolean;
}) {
  const [text, setText] = useState(value === undefined ? '' : JSON.stringify(value, null, 2));
  const [parseError, setParseError] = useState<string | null>(null);
  return (
    <>
      <textarea
        id={id}
        className="input textarea mono"
        rows={5}
        placeholder={example}
        value={text}
        disabled={disabled}
        aria-invalid={invalid || !!parseError}
        aria-describedby={describedBy}
        onChange={(e) => {
          setText(e.target.value);
          if (e.target.value.trim() === '') {
            setParseError(null);
            return onChange(undefined);
          }
          try {
            onChange(JSON.parse(e.target.value));
            setParseError(null);
          } catch {
            setParseError(t('Not valid JSON yet.'));
          }
        }}
      />
      {parseError ? <div className="field-error">{parseError}</div> : <div className="field-hint"><T text="Free-form JSON, for example {example}." values={{ example: <span className="mono">{example}</span> }} /></div>}
    </>
  );
}
