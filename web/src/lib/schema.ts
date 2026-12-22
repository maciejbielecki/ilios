// Helpers for the JSON-Schema (draft 2020-12 subset) used by module
// `config_schema`, notification `config_schema` and remediation
// `params_schema`. The server is the authority on validation; these checks
// give immediate feedback for the common keywords.

import type { JsonSchema } from '../api/types';
import { t, tid } from '../i18n';

export type SchemaKind = 'string' | 'number' | 'integer' | 'boolean' | 'object' | 'array' | 'enum' | 'map' | 'json';

/** Placeholder the server returns for a stored secret (ilios-notify `MASK`); sending it back keeps the value. */
export const SECRET_MASK = '********';

export function isSecret(s: JsonSchema | undefined): boolean {
  if (!s) return false;
  return s['x-secret'] === true || s.writeOnly === true || s.format === 'password';
}

/** Keys that identify what an entry is about; they lead the optional properties (and the required ones among themselves). */
const IDENTIFYING_KEYS = ['name', 'id', 'path', 'paths', 'url', 'urls', 'host', 'hosts', 'address', 'endpoint', 'sources', 'targets'];

/**
 * Properties in display order: `x-order` first (as listed), then the rest. Without `x-order`: required
 * properties first, then the identifying keys (name, path(s), url, host, sources…), then lists of entries
 * (an array of objects is something to fill in), then the schema's own order, so a form or a list entry
 * starts with what must be filled in even when the server delivers properties alphabetically.
 */
export function orderedProperties(s: JsonSchema): [string, JsonSchema][] {
  const props = Object.entries(s.properties ?? {});
  const order = Array.isArray(s['x-order']) ? (s['x-order'] as unknown[]).filter((k): k is string => typeof k === 'string') : [];
  const required = new Set(s.required ?? []);
  const rank = (k: string) => {
    const i = order.indexOf(k);
    return i === -1 ? order.length : i;
  };
  const ident = (k: string, p: JsonSchema | undefined) => {
    const i = IDENTIFYING_KEYS.indexOf(k.toLowerCase());
    if (i !== -1) return i;
    return p && primaryType(p) === 'array' && p.items && schemaKind(p.items) === 'object' ? IDENTIFYING_KEYS.length : IDENTIFYING_KEYS.length + 1;
  };
  for (const [, p] of props) parentOf.set(p, s);
  return props
    .map((e, i) => ({ e, i }))
    .sort((a, b) =>
      order.length > 0
        ? rank(a.e[0]) - rank(b.e[0]) || a.i - b.i
        : Number(!required.has(a.e[0])) - Number(!required.has(b.e[0])) || ident(a.e[0], a.e[1]) - ident(b.e[0], b.e[1]) || a.i - b.i,
    )
    .map((x) => x.e);
}

function primaryType(s: JsonSchema): string | undefined {
  if (Array.isArray(s.type)) return s.type.find((txt) => txt !== 'null');
  return s.type;
}

export function isNullable(s: JsonSchema): boolean {
  return Array.isArray(s.type) && s.type.includes('null');
}

/** How a schema node is rendered. */
export function schemaKind(s: JsonSchema): SchemaKind {
  if (Array.isArray(s.enum) && s.enum.length > 0 && s.enum.every((v) => typeof v === 'string' || typeof v === 'number' || v === null)) return 'enum';
  const txt = primaryType(s) ?? (s.properties ? 'object' : s.items ? 'array' : undefined);
  switch (txt) {
    case 'string':
    case 'number':
    case 'integer':
    case 'boolean':
      return txt;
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
      return typeof v === 'string' ? null : t('must be text');
    case 'number':
      return typeof v === 'number' && Number.isFinite(v) ? null : t('must be a number');
    case 'integer':
      return typeof v === 'number' && Number.isInteger(v) ? null : t('must be a whole number');
    case 'boolean':
      return typeof v === 'boolean' ? null : t('must be true or false');
    case 'array':
      return Array.isArray(v) ? null : t('must be a list');
    case 'object':
      return v && typeof v === 'object' && !Array.isArray(v) ? null : t('must be an object');
    case 'map':
      return v && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every((x) => typeof x === 'string')
        ? null
        : t('must be a list of name/value pairs');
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
        if (req.has(k) && !(opts.secretsOptional && isSecret(p))) set(childPath, t('is required'));
        continue;
      }
      Object.assign(errors, validateSchema(p, v, opts, childPath));
    }
    return errors;
  }

  if (empty(value)) return errors;

  if (kind === 'enum') {
    if (!(s.enum ?? []).some((e) => e === value)) set(path, t('must be one of: {values}', { values: (s.enum ?? []).join(', ') }));
    return errors;
  }
  if (kind === 'json') {
    if (jsonShape(s) === 'objects' && Array.isArray(value)) {
      const items = s.items as JsonSchema;
      value.forEach((item, i) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) set(`${path}[${i}]`, t('must be an object'));
        else Object.assign(errors, validateSchema(items, item, opts, `${path}[${i}]`));
      });
    }
    return errors;
  }

  const txt = typeOk(kind, value);
  if (txt) {
    set(path, txt);
    return errors;
  }

  if (kind === 'string') {
    const str = value as string;
    if (s.minLength !== undefined && str.length < s.minLength) set(path, t('must be at least {minLength} characters', { minLength: s.minLength }));
    if (s.maxLength !== undefined && str.length > s.maxLength) set(path, t('must be at most {maxLength} characters', { maxLength: s.maxLength }));
    if (s.pattern) {
      try {
        if (!new RegExp(s.pattern, 'u').test(str)) set(path, t('does not match the required format'));
      } catch {
        // pattern not expressible in JS: leave it to the server
      }
    }
    if (s.format === 'uri' || s.format === 'url') {
      try {
        new URL(str);
      } catch {
        set(path, t('must be a valid URL'));
      }
    }
    if (s.format === 'email' && !/^[^@\s]+@[^@\s]+$/.test(str)) set(path, t('must be a valid e-mail address'));
  }
  if (kind === 'number' || kind === 'integer') {
    const n = value as number;
    if (s.minimum !== undefined && n < s.minimum) set(path, t('must be ≥ {minimum}', { minimum: s.minimum }));
    if (s.maximum !== undefined && n > s.maximum) set(path, t('must be ≤ {maximum}', { maximum: s.maximum }));
    if (s.exclusiveMinimum !== undefined && n <= s.exclusiveMinimum) set(path, t('must be > {minimum}', { minimum: s.exclusiveMinimum }));
    if (s.exclusiveMaximum !== undefined && n >= s.exclusiveMaximum) set(path, t('must be < {maximum}', { maximum: s.exclusiveMaximum }));
  }
  if (kind === 'array') {
    const arr = value as unknown[];
    if (s.minItems !== undefined && arr.length < s.minItems) set(path, t('needs at least {minItems} entries', { minItems: s.minItems }));
    if (s.maxItems !== undefined && arr.length > s.maxItems) set(path, t('allows at most {maxItems} entries', { maxItems: s.maxItems }));
    if (s.items) {
      arr.forEach((item, i) => {
        const e = validateSchema(s.items as JsonSchema, item, opts, `${path}[${i}]`);
        const first = Object.values(e)[0];
        if (first) set(path, t('entry {i} {first}', { i: i + 1, first }));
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

// ---------------------------------------------------------------------------
// Labels and grouping for schema-driven forms
// ---------------------------------------------------------------------------

const ACRONYMS: Record<string, string> = {
  url: 'URL', urls: 'URLs', uri: 'URI', uris: 'URIs', ip: 'IP', ips: 'IPs', id: 'ID', ids: 'IDs', tls: 'TLS', ssl: 'SSL',
  ca: 'CA', api: 'API', http: 'HTTP', https: 'HTTPS', dns: 'DNS', pem: 'PEM', fim: 'FIM', cpu: 'CPU', os: 'OS',
  ssh: 'SSH', smtp: 'SMTP', tcp: 'TCP', udp: 'UDP', json: 'JSON', csv: 'CSV', xml: 'XML', uuid: 'UUID', sql: 'SQL',
  ui: 'UI', ttl: 'TTL', pid: 'PID', jwt: 'JWT', sid: 'SID', ldap: 'LDAP', smb: 'SMB', rdp: 'RDP', usb: 'USB',
  etw: 'ETW', wmi: 'WMI', ntp: 'NTP', mfa: 'MFA', hmac: 'HMAC', sha: 'SHA', tpm: 'TPM', ai: 'AI', llm: 'LLM',
};

const WORDS: Record<string, string> = { dir: 'directory', dirs: 'directories', max: 'maximum', min: 'minimum', cmdline: 'command line', usernames: 'user names', username: 'user name' };

const UNITS: Record<string, string> = {
  ms: 'ms', msec: 'ms', millis: 'ms', secs: 'seconds', sec: 'seconds', seconds: 'seconds', mins: 'minutes', minutes: 'minutes',
  hours: 'hours', days: 'days', bytes: 'bytes', kb: 'KB', mb: 'MB', gb: 'GB', pct: '%', percent: '%',
};

/**
 * Readable label for a property that has no `title`:
 * `max_file_size_bytes` → "Maximum file size (bytes)", `download_dirs` →
 * "Download directories", `api_base_url` → "API base URL". A translation has the id `field.<key>`.
 */
export function labelForKey(key: string): string {
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .split(/[_.\-\s]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
  if (words.length === 0) return key;
  let unit = '';
  const last = words[words.length - 1] as string;
  if (words.length > 1 && UNITS[last]) {
    unit = UNITS[last] as string;
    words.pop();
  }
  const text = words
    .map((w, i) => {
      const acr = ACRONYMS[w];
      if (acr) return acr;
      const word = WORDS[w] ?? w;
      return i === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word;
    })
    .join(' ');
  return tid(`field.${key}`, unit ? `${text} (${unit})` : text);
}

/** Keys that are always connection/transport options of a channel or module, whatever else the name contains. */
const ADVANCED_KEYS: RegExp[] = [
  /^api_base_url$/, /^base_url$/, /^tls_/, /_tls_/, /_ca_pem$/, /^ca_/, /_ca_/, /^proxy/, /_proxy(_|$)/, /^extra_headers$/,
  /^insecure/, /_insecure_/, /^allow_insecure/,
  // webhook delivery details: signature and timestamp header names, content type override
  /^signature_header$/, /^timestamp_header$/, /^content_type$/,
  // optional cosmetics / routing details of notification channels
  /^helo_name$/, /^subject_prefix$/, /^reply_to$/, /^message_thread_id$/, /^thread_id$/, /^silent_low_severity$/, /^avatar_url$/, /^msgtype$/,
];

/** Words that mark a tuning knob wherever they appear in a key (`modify_debounce_ms`, `retry_secs`, `buffer_kb`). */
const TUNING_WORDS = new Set([
  'debounce', 'timeout', 'timeouts', 'retry', 'retries', 'backoff', 'buffer', 'buffers', 'batch', 'queue', 'jitter', 'throttle',
  'burst', 'cooldown', 'poll', 'polling', 'rescan', 'refresh', 'sample', 'sampling', 'threshold', 'thresholds',
]);

/** `max_*` keys are tuning only when they bound a technical quantity, not a business one (`max_uses`). */
const MAX_TECHNICAL = new Set(['bytes', 'kb', 'mb', 'gb', 'length', 'len', 'lines', 'size', 'files', 'depth', 'redirects', 'events', 'concurrent', 'connections', 'attempts', 'diff', 'line', 'file', 'statement']);

/** Properties users came here for; a tuning word inside such a name does not demote it. */
const PRIMARY_WORDS = new Set(['path', 'paths', 'dir', 'dirs', 'url', 'urls', 'webhook', 'chat', 'recipient', 'recipients', 'to', 'channel', 'room', 'topic', 'host', 'hosts', 'port', 'username', 'token', 'secret', 'password', 'source', 'sources', 'include', 'exclude', 'watch', 'target', 'targets', 'email', 'emails', 'address', 'addresses']);

function keyWords(key: string): string[] {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[_.\-\s]+/)
    .filter(Boolean);
}

function isTuningKey(key: string): boolean {
  const words = keyWords(key);
  if (words.some((w) => PRIMARY_WORDS.has(w)) && !words.some((w) => TUNING_WORDS.has(w))) return false;
  if (words.some((w) => TUNING_WORDS.has(w))) return true;
  // `mask_literals`: a switch for how much of a value is kept, never what is collected
  if (words[0] === 'mask') return true;
  if (/(^|_)rate_limit(_|$)/.test(key.toLowerCase())) return true;
  const i = words.indexOf('max');
  return i !== -1 && words.slice(i + 1).some((w) => MAX_TECHNICAL.has(w));
}

/**
 * Whether a property belongs in the closed "Advanced" group of a form:
 * explicitly marked `x-advanced: true`, or (only when optional) a
 * transport/tuning key: `tls_*`, `proxy*`, custom API base URL / CA, webhook
 * signature / timestamp header and content type, and any key containing a
 * tuning word such as debounce, timeout, retry, buffer, batch, backoff,
 * queue, burst, poll, rescan or threshold, a `mask_*` switch, and an optional
 * list of plain strings beside a list of entries (see isSecondaryStringList).
 * `parent` is the object the property belongs to; it defaults to the one
 * `orderedProperties` last listed it under. Required properties and obviously primary
 * ones (paths, URLs of a webhook, chat id, recipients, ...) never are.
 */
export function isAdvancedProperty(key: string, s: JsonSchema, required: boolean, parent?: JsonSchema): boolean {
  if (s['x-advanced'] === true) return true;
  if (s['x-advanced'] === false) return false;
  if (required) return false;
  // a nested group is judged by its own properties, not by its name
  if (schemaKind(s) === 'object') return false;
  if (ADVANCED_KEYS.some((re) => re.test(key))) return true;
  if (isTuningKey(key)) return true;
  return isSecondaryStringList(key, s, parent ?? parentOf.get(s));
}

/** The object schema each property schema was listed under by `orderedProperties`, so a form need not pass it along. */
const parentOf = new WeakMap<JsonSchema, JsonSchema>();

function isListOf(s: JsonSchema, kind: 'object' | 'string'): boolean {
  if (primaryType(s) !== 'array' || !s.items) return false;
  return kind === 'object' ? schemaKind(s.items) === 'object' : primaryType(s.items) === 'string' && !s.items.enum;
}

/**
 * An optional list of plain strings (`sensitive_tables`, `dump_applications`) next to a list of entries the
 * user has to fill in (`sources`, `checks`) is a refinement of that list's detection, not the main input.
 * Lists named for what the user must enter (paths, include/exclude, recipients, targets, hosts) stay primary.
 */
function isSecondaryStringList(key: string, s: JsonSchema, parent: JsonSchema | undefined): boolean {
  if (!parent || !isListOf(s, 'string')) return false;
  if (keyWords(key).some((w) => PRIMARY_WORDS.has(w))) return false;
  return Object.values(parent.properties ?? {}).some((p) => p !== s && isListOf(p, 'object'));
}

// ---------------------------------------------------------------------------
// Free-form JSON fields
// ---------------------------------------------------------------------------

export type JsonShape = 'objects' | 'strings' | 'free';

/**
 * What a field that renders as JSON really holds: a list of objects with a
 * known shape (`items.properties`), a list of strings whose schema just does
 * not say so (no `items`, default of strings), or genuinely free-form JSON.
 */
export function jsonShape(s: JsonSchema): JsonShape {
  if (primaryType(s) === 'array') {
    const it = s.items;
    if (it && schemaKind(it) === 'object') return 'objects';
    if (!it || Object.keys(it).length === 0) {
      if (Array.isArray(s.default) && s.default.length > 0 && s.default.every((v) => typeof v === 'string')) return 'strings';
    }
  }
  return 'free';
}

/** A one-line example of the JSON a free-form field expects. */
export function jsonExample(s: JsonSchema): string {
  const txt = primaryType(s);
  if (txt === 'array') return '["first", "second"]';
  if (txt === 'object' || s.additionalProperties !== undefined) return '{"key": "value"}';
  return '{"key": "value"}';
}

/** True when `value` differs from the schema default (a missing default means "any set value"). */
export function differsFromDefault(s: JsonSchema, value: unknown): boolean {
  if (value === undefined || value === null || value === '') return false;
  if (Array.isArray(value) && value.length === 0 && s.default === undefined) return false;
  if (s.default === undefined && schemaKind(s) === 'object') {
    return Object.entries(value as Record<string, unknown>).some(([k, v]) => differsFromDefault((s.properties ?? {})[k] ?? {}, v));
  }
  return JSON.stringify(value) !== JSON.stringify(s.default);
}
