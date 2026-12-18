// Helpers for the JSON-Schema (draft 2020-12 subset) used by module
// `config_schema`, notification `config_schema` and remediation
// `params_schema`. The server is the authority on validation; these checks
// give immediate feedback for the common keywords.

import type { JsonSchema } from '../api/types';

export type SchemaKind = 'string' | 'number' | 'integer' | 'boolean' | 'object' | 'array' | 'enum' | 'map' | 'json';

/** Placeholder the server returns for a stored secret (ilios-notify `MASK`); sending it back keeps the value. */
export const SECRET_MASK = '********';

export function isSecret(s: JsonSchema | undefined): boolean {
  if (!s) return false;
  return s['x-secret'] === true || s.writeOnly === true || s.format === 'password';
}

/** Properties in display order: `x-order` first (as listed), then the rest in schema order. */
export function orderedProperties(s: JsonSchema): [string, JsonSchema][] {
  const props = Object.entries(s.properties ?? {});
  const order = Array.isArray(s['x-order']) ? (s['x-order'] as unknown[]).filter((k): k is string => typeof k === 'string') : [];
  if (order.length === 0) return props;
  const rank = (k: string) => {
    const i = order.indexOf(k);
    return i === -1 ? order.length : i;
  };
  return props
    .map((e, i) => ({ e, i }))
    .sort((a, b) => rank(a.e[0]) - rank(b.e[0]) || a.i - b.i)
    .map((x) => x.e);
}

function primaryType(s: JsonSchema): string | undefined {
  if (Array.isArray(s.type)) return s.type.find((t) => t !== 'null');
  return s.type;
}

export function isNullable(s: JsonSchema): boolean {
  return Array.isArray(s.type) && s.type.includes('null');
}

/** How a schema node is rendered. */
export function schemaKind(s: JsonSchema): SchemaKind {
  if (Array.isArray(s.enum) && s.enum.length > 0 && s.enum.every((v) => typeof v === 'string' || typeof v === 'number' || v === null)) return 'enum';
  const t = primaryType(s) ?? (s.properties ? 'object' : s.items ? 'array' : undefined);
  switch (t) {
    case 'string':
    case 'number':
    case 'integer':
    case 'boolean':
      return t;
    case 'object': {
      if (s.properties && Object.keys(s.properties).length > 0) return 'object';
      // a free-form map of strings (e.g. webhook headers)
      const ap = s.additionalProperties;
      if (ap && typeof ap === 'object' && primaryType(ap) === 'string' && !ap.enum) return 'map';
      return 'json';
    }
    case 'array': {
      const it = s.items;
      if (!it) return 'json';
      const ik = schemaKind(it);
      return ik === 'string' || ik === 'number' || ik === 'integer' || ik === 'enum' ? 'array' : 'json';
    }
    default:
      return 'json';
  }
}

function clone<T>(v: T): T {
  return v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T);
}

/** Default value for a schema node (recursively for objects). */
export function defaultFor(s: JsonSchema): unknown {
  if (s.default !== undefined) return clone(s.default);
  if (schemaKind(s) === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, p] of Object.entries(s.properties ?? {})) {
      const d = defaultFor(p);
      if (d !== undefined) out[k] = d;
    }
    return out;
  }
  return undefined;
}

/** `value` with missing properties filled from schema defaults. */
export function withDefaults(s: JsonSchema, value: unknown): unknown {
  if (schemaKind(s) !== 'object') return value === undefined ? defaultFor(s) : value;
  const base = value && typeof value === 'object' && !Array.isArray(value) ? { ...(value as Record<string, unknown>) } : {};
  for (const [k, p] of Object.entries(s.properties ?? {})) {
    if (base[k] === undefined) {
      const d = withDefaults(p, undefined);
      if (d !== undefined) base[k] = d;
    } else if (schemaKind(p) === 'object') {
      base[k] = withDefaults(p, base[k]);
    }
  }
  return base;
}

export interface ValidateOptions {
  /** Secret fields may be empty (edit mode: the stored secret is kept). */
  secretsOptional?: boolean;
}

function typeOk(kind: SchemaKind, v: unknown): string | null {
  switch (kind) {
    case 'string':
      return typeof v === 'string' ? null : 'must be text';
    case 'number':
      return typeof v === 'number' && Number.isFinite(v) ? null : 'must be a number';
    case 'integer':
      return typeof v === 'number' && Number.isInteger(v) ? null : 'must be a whole number';
    case 'boolean':
      return typeof v === 'boolean' ? null : 'must be true or false';
    case 'array':
      return Array.isArray(v) ? null : 'must be a list';
    case 'object':
      return v && typeof v === 'object' && !Array.isArray(v) ? null : 'must be an object';
    case 'map':
      return v && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every((x) => typeof x === 'string')
        ? null
        : 'must be a list of name/value pairs';
    default:
      return null;
  }
}

function empty(v: unknown): boolean {
  return v === undefined || v === null || v === '';
}

/** Validate `value`; returns `{ "a.b": "message" }` (root errors under ""). */
export function validateSchema(s: JsonSchema, value: unknown, opts: ValidateOptions = {}, path = ''): Record<string, string> {
  const errors: Record<string, string> = {};
  const kind = schemaKind(s);
  const set = (p: string, m: string) => {
    if (!errors[p]) errors[p] = m;
  };

  if (kind === 'object') {
    const obj = value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
    const req = new Set(s.required ?? []);
    for (const [k, p] of Object.entries(s.properties ?? {})) {
      const childPath = path ? `${path}.${k}` : k;
      const v = obj[k];
      if (empty(v) || (Array.isArray(v) && v.length === 0 && req.has(k) && schemaKind(p) === 'array')) {
        if (req.has(k) && !(opts.secretsOptional && isSecret(p))) set(childPath, 'is required');
        continue;
      }
      Object.assign(errors, validateSchema(p, v, opts, childPath));
    }
    return errors;
  }

  if (empty(value)) return errors;

  if (kind === 'enum') {
    if (!(s.enum ?? []).some((e) => e === value)) set(path, `must be one of: ${(s.enum ?? []).join(', ')}`);
    return errors;
  }
  if (kind === 'json') return errors;

  const t = typeOk(kind, value);
  if (t) {
    set(path, t);
    return errors;
  }

  if (kind === 'string') {
    const str = value as string;
    if (s.minLength !== undefined && str.length < s.minLength) set(path, `must be at least ${s.minLength} characters`);
    if (s.maxLength !== undefined && str.length > s.maxLength) set(path, `must be at most ${s.maxLength} characters`);
    if (s.pattern) {
      try {
        if (!new RegExp(s.pattern, 'u').test(str)) set(path, `does not match the required format`);
      } catch {
        // pattern not expressible in JS: leave it to the server
      }
    }
    if (s.format === 'uri' || s.format === 'url') {
      try {
        new URL(str);
      } catch {
        set(path, 'must be a valid URL');
      }
    }
    if (s.format === 'email' && !/^[^@\s]+@[^@\s]+$/.test(str)) set(path, 'must be a valid e-mail address');
  }
  if (kind === 'number' || kind === 'integer') {
    const n = value as number;
    if (s.minimum !== undefined && n < s.minimum) set(path, `must be ≥ ${s.minimum}`);
    if (s.maximum !== undefined && n > s.maximum) set(path, `must be ≤ ${s.maximum}`);
    if (s.exclusiveMinimum !== undefined && n <= s.exclusiveMinimum) set(path, `must be > ${s.exclusiveMinimum}`);
    if (s.exclusiveMaximum !== undefined && n >= s.exclusiveMaximum) set(path, `must be < ${s.exclusiveMaximum}`);
  }
  if (kind === 'array') {
    const arr = value as unknown[];
    if (s.minItems !== undefined && arr.length < s.minItems) set(path, `needs at least ${s.minItems} entries`);
    if (s.maxItems !== undefined && arr.length > s.maxItems) set(path, `allows at most ${s.maxItems} entries`);
    if (s.items) {
      arr.forEach((item, i) => {
        const e = validateSchema(s.items as JsonSchema, item, opts, `${path}[${i}]`);
        const first = Object.values(e)[0];
        if (first) set(path, `entry ${i + 1} ${first}`);
      });
    }
  }
  return errors;
}

/**
 * Prepare a value for submission: drop `undefined`, and drop empty secret
 * fields (the server keeps the stored secret when a secret field is omitted).
 */
export function cleanForSubmit(s: JsonSchema, value: unknown): unknown {
  if (schemaKind(s) !== 'object' || !value || typeof value !== 'object' || Array.isArray(value)) return value;
  const out: Record<string, unknown> = {};
  const props = s.properties ?? {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const p = props[k];
    if (v === undefined) continue;
    if (p && isSecret(p) && (v === '' || v === null)) continue;
    out[k] = p ? cleanForSubmit(p, v) : v;
  }
  return out;
}
