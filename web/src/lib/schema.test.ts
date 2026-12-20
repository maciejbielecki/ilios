import { describe, expect, it } from 'vitest';
import { differsFromDefault, isAdvancedProperty, labelForKey, orderedProperties } from './schema';

describe('labelForKey', () => {
  it.each([
    ['debounce_ms', 'Debounce (ms)'],
    ['max_file_size_bytes', 'Maximum file size (bytes)'],
    ['rescan_interval_secs', 'Rescan interval (seconds)'],
    ['poll_seconds', 'Poll (seconds)'],
    ['idle_mins', 'Idle (minutes)'],
    ['retention_hours', 'Retention (hours)'],
    ['retention_days', 'Retention (days)'],
    ['buffer_max_mb', 'Buffer maximum (MB)'],
    ['chunk_kb', 'Chunk (KB)'],
    ['download_dirs', 'Download directories'],
    ['min_severity', 'Minimum severity'],
    ['api_base_url', 'API base URL'],
    ['tls_ca_pem', 'TLS CA PEM'],
    ['dns_servers', 'DNS servers'],
    ['fim_paths', 'FIM paths'],
    ['verify_tls', 'Verify TLS'],
    ['target_ip', 'Target IP'],
    ['agentId', 'Agent ID'],
    ['name', 'Name'],
    ['collect_raw', 'Collect raw'],
  ])('%s → %s', (key, label) => {
    expect(labelForKey(key)).toBe(label);
  });

  it('keeps a lone unit word as a word', () => {
    expect(labelForKey('bytes')).toBe('Bytes');
  });
});

describe('isAdvancedProperty', () => {
  it('honours x-advanced', () => {
    expect(isAdvancedProperty('anything', { type: 'string', 'x-advanced': true }, false)).toBe(true);
    expect(isAdvancedProperty('proxy', { type: 'string', 'x-advanced': false }, false)).toBe(false);
  });

  it.each(['api_base_url', 'base_url', 'tls_verify', 'server_ca_pem', 'ca_bundle', 'proxy', 'proxy_url', 'timeout_secs', 'connect_timeout_ms', 'request_timeout_secs', 'retries', 'max_retries', 'debounce_ms', 'extra_headers'])(
    'tuning key %s is advanced when optional',
    (key) => {
      expect(isAdvancedProperty(key, { type: 'string' }, false)).toBe(true);
      expect(isAdvancedProperty(key, { type: 'string' }, true)).toBe(false);
    },
  );

  it.each([
    'modify_debounce_ms', 'retry_secs', 'buffer_kb', 'buffer_max_mb', 'poll_interval_ms', 'rescan_interval_secs', 'glob_refresh_secs',
    'max_line_bytes', 'max_diff_bytes', 'max_statement_length', 'max_files_per_scan', 'rate_limit_per_sec', 'rate_limit_summary_secs', 'burst',
    'tls_ca_pem', 'signature_header', 'timestamp_header', 'content_type', 'helo_name', 'subject_prefix', 'reply_to', 'allow_insecure_auth',
    'message_thread_id', 'silent_low_severity', 'avatar_url', 'thread_id', 'msgtype', 'retry_backoff_ms', 'queue_size', 'batch_size',
  ])('real tuning key %s is advanced when optional, never when required', (key) => {
    expect(isAdvancedProperty(key, { type: 'string' }, false)).toBe(true);
    expect(isAdvancedProperty(key, { type: 'string' }, true)).toBe(false);
  });

  it('never demotes primary properties', () => {
    for (const k of ['paths', 'sources', 'url', 'webhook_url', 'chat_id', 'to', 'room_id', 'topic', 'host', 'port', 'channel', 'max_uses', 'targets', 'recipients', 'exclude', 'include'])
      expect(isAdvancedProperty(k, { type: 'string' }, false)).toBe(false);
  });

  it('leaves ordinary keys alone', () => {
    for (const k of ['url', 'token', 'channel', 'verify_tls', 'paths']) expect(isAdvancedProperty(k, { type: 'string' }, false)).toBe(false);
  });
});

describe('keys whose classification changed with the threshold / mask / secondary-list rules', () => {
  const str = { type: 'string' as const };
  const strings = { type: 'array' as const, items: str };
  const objects = { type: 'array' as const, items: { type: 'object' as const, properties: { a: str } } };

  it.each([
    ['bulk_row_threshold', { type: 'integer' as const }], // agent.database
    ['entropy_threshold', { type: 'number' as const }], // agent.secrets
    ['failure_threshold', { type: 'integer' as const }], // agent.healthcheck, per check
    ['success_threshold', { type: 'integer' as const }], // agent.healthcheck, per check
    ['mask_literals', { type: 'boolean' as const }], // agent.database
  ])('%s is advanced when optional, never when required', (key, schema) => {
    expect(isAdvancedProperty(key, schema, false)).toBe(true);
    expect(isAdvancedProperty(key, schema, true)).toBe(false);
  });

  it('keeps the thresholds group of the metrics module and a threshold-free name primary', () => {
    expect(isAdvancedProperty('thresholds', { type: 'object', properties: { cpu_pct: { type: 'object', properties: { limit: { type: 'number' } } } } }, false)).toBe(false);
    expect(isAdvancedProperty('limit', { type: 'number' }, true)).toBe(false);
    expect(isAdvancedProperty('masking_note', str, false)).toBe(false);
  });

  it('demotes an optional list of strings only beside a list of entries', () => {
    const beside = { type: 'object' as const, properties: { sources: objects, sensitive_tables: strings, dump_applications: strings } };
    const alone = { type: 'object' as const, properties: { sensitive_tables: strings, dump_applications: strings } };
    expect(orderedProperties(beside).map(([k, p]) => [k, isAdvancedProperty(k, p, false)])).toEqual([['sources', false], ['sensitive_tables', true], ['dump_applications', true]]);
    expect(orderedProperties(alone).map(([k, p]) => [k, isAdvancedProperty(k, p, false)])).toEqual([['sensitive_tables', false], ['dump_applications', false]]);
    expect(isAdvancedProperty('sensitive_tables', strings, true, beside)).toBe(false);
    expect(isAdvancedProperty('sensitive_tables', strings, false, beside)).toBe(true);
  });

  it.each(['paths', 'include', 'exclude', 'targets', 'recipients', 'to', 'hosts', 'urls', 'webhook_urls'])('list %s beside a list of entries stays primary', (key) => {
    const s = { type: 'object' as const, properties: { sources: objects, [key]: strings } };
    const entry = orderedProperties(s).find(([k]) => k === key);
    expect(isAdvancedProperty(key, entry![1], false)).toBe(false);
  });

  it('does not touch lists beside no entry list (log source entries, fim, drift, secrets, metrics)', () => {
    const s = { type: 'object' as const, properties: { name: str, paths: strings, exclude: strings, tags: strings, exclude_mounts: strings, suspicious_dirs: strings } };
    expect(orderedProperties(s).filter(([k, p]) => isAdvancedProperty(k, p, false)).map(([k]) => k)).toEqual([]);
  });
});

describe('differsFromDefault', () => {
  it('compares with the default, or treats any set value as changed', () => {
    expect(differsFromDefault({ type: 'integer', default: 3 }, 3)).toBe(false);
    expect(differsFromDefault({ type: 'integer', default: 3 }, 4)).toBe(true);
    expect(differsFromDefault({ type: 'string' }, undefined)).toBe(false);
    expect(differsFromDefault({ type: 'string' }, '')).toBe(false);
    expect(differsFromDefault({ type: 'string' }, 'x')).toBe(true);
    expect(differsFromDefault({ type: 'array', items: { type: 'string' } }, [])).toBe(false);
  });
});

describe('orderedProperties', () => {
  const p = (...keys: string[]) => Object.fromEntries(keys.map((k) => [k, { type: 'string' as const }]));
  const keys = (s: Parameters<typeof orderedProperties>[0]) => orderedProperties(s).map(([k]) => k);

  it('puts required properties first, then identifying keys, then the schema order', () => {
    // alphabetical, as a server might deliver it
    const s = { type: 'object' as const, properties: p('category', 'encoding', 'exclude', 'name', 'paths', 'url'), required: ['paths', 'name'] };
    expect(keys(s)).toEqual(['name', 'paths', 'url', 'category', 'encoding', 'exclude']);
  });

  it('keeps the schema order when nothing is required or identifying', () => {
    expect(keys({ type: 'object', properties: p('zeta', 'alpha', 'mid') })).toEqual(['zeta', 'alpha', 'mid']);
  });

  it('lets x-order win', () => {
    const s = { type: 'object' as const, properties: p('a', 'b', 'c'), required: ['c'], 'x-order': ['b', 'a'] };
    expect(keys(s)).toEqual(['b', 'a', 'c']);
  });
});

// The settings schema of `agent.database` (crates/ilios-collectors/src/database/mod.rs), as the server delivers it:
// serde_json sorts the keys alphabetically, so the list the user must fill in ("sources") comes last.
export const DATABASE_SCHEMA = {
  type: 'object' as const,
  properties: {
    auto_discover: { type: 'boolean' as const, default: true },
    bulk_row_threshold: { type: 'integer' as const, minimum: 0, default: 10000 },
    dump_applications: { type: 'array' as const, items: { type: 'string' as const } },
    glob_refresh_secs: { type: 'integer' as const, minimum: 1, default: 30 },
    mask_literals: { type: 'boolean' as const, default: true },
    max_statement_length: { type: 'integer' as const, minimum: 64, default: 4096 },
    poll_interval_ms: { type: 'integer' as const, minimum: 50, default: 1000 },
    query_sample_rate: { type: 'number' as const, minimum: 0, maximum: 1, default: 0 },
    sensitive_tables: { type: 'array' as const, items: { type: 'string' as const } },
    sources: {
      type: 'array' as const,
      items: {
        type: 'object' as const,
        required: ['engine'],
        properties: {
          encoding: { type: 'string' as const, enum: ['auto', 'utf8'], default: 'auto' },
          engine: { type: 'string' as const, enum: ['postgresql', 'mysql'] },
          exclude: { type: 'array' as const, items: { type: 'string' as const } },
          paths: { type: 'array' as const, items: { type: 'string' as const } },
          start_at_end: { type: 'boolean' as const, default: true },
        },
      },
    },
  },
};

describe('the database module form', () => {
  const props = DATABASE_SCHEMA.properties as Record<string, Parameters<typeof isAdvancedProperty>[1]>;

  it('asks for the sources first, whatever order the server delivers', () => {
    expect(orderedProperties(DATABASE_SCHEMA)[0]?.[0]).toBe('sources');
    expect(orderedProperties(DATABASE_SCHEMA).map(([k]) => k)).toEqual([
      'sources', 'auto_discover', 'bulk_row_threshold', 'dump_applications', 'glob_refresh_secs', 'mask_literals', 'max_statement_length',
      'poll_interval_ms', 'query_sample_rate', 'sensitive_tables',
    ]);
  });

  it('puts an entry as it does a form: required engine first, then its paths', () => {
    const entry = (DATABASE_SCHEMA.properties.sources.items as Parameters<typeof orderedProperties>[0]);
    expect(orderedProperties(entry).map(([k]) => k)).toEqual(['engine', 'paths', 'encoding', 'exclude', 'start_at_end']);
  });

  it.each([
    ['sources', false],
    ['auto_discover', false],
    ['mask_literals', true],
    ['sensitive_tables', true],
    ['dump_applications', true],
    ['bulk_row_threshold', true],
    ['query_sample_rate', true],
    ['max_statement_length', true],
    ['poll_interval_ms', true],
    ['glob_refresh_secs', true],
  ])('%s: advanced = %s', (key, advanced) => {
    expect(isAdvancedProperty(key, props[key] as never, false)).toBe(advanced);
  });

  it('judges the same keys the same way once orderedProperties has listed them (what the form does)', () => {
    const listed = orderedProperties(DATABASE_SCHEMA);
    const advanced = listed.filter(([k, p]) => isAdvancedProperty(k, p, false)).map(([k]) => k);
    expect(advanced).toEqual(['bulk_row_threshold', 'dump_applications', 'glob_refresh_secs', 'mask_literals', 'max_statement_length', 'poll_interval_ms', 'query_sample_rate', 'sensitive_tables']);
  });

  it('never makes a required property advanced', () => {
    for (const k of Object.keys(props)) expect(isAdvancedProperty(k, props[k] as never, true)).toBe(false);
  });

  it.each([
    ['sample_rate', true],
    ['trace_sampling', true],
    ['sources', false],
    ['targets', false],
  ])('table: %s → advanced %s', (key, advanced) => {
    expect(isAdvancedProperty(key, { type: key.endsWith('s') ? 'array' : 'number' }, false)).toBe(advanced);
  });

  it('orders lists of entries before plain options, and named identifying keys before both', () => {
    const s = {
      type: 'object' as const,
      properties: {
        alpha: { type: 'boolean' as const },
        rules: { type: 'array' as const, items: { type: 'object' as const, properties: { a: { type: 'string' as const } } } },
        tags: { type: 'array' as const, items: { type: 'string' as const } },
        name: { type: 'string' as const },
      },
    };
    expect(orderedProperties(s).map(([k]) => k)).toEqual(['name', 'rules', 'alpha', 'tags']);
  });
});
