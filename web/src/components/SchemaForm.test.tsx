import { describe, expect, it, vi } from 'vitest';
import { useState } from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { JsonSchema } from '../api/types';
import { cleanForSubmit, defaultFor, schemaKind, validateSchema, withDefaults } from '../lib/schema';
import { SchemaForm } from './SchemaForm';

const schema: JsonSchema = {
  type: 'object',
  required: ['url', 'token'],
  properties: {
    url: { type: 'string', format: 'uri', title: 'Server URL', description: 'Base URL of the server' },
    token: { type: 'string', 'x-secret': true, title: 'Access token' },
    port: { type: 'integer', minimum: 1, maximum: 65535, default: 443 },
    ratio: { type: 'number' },
    verify_tls: { type: 'boolean', default: true },
    priority: { type: 'string', enum: ['low', 'normal', 'high'], default: 'normal' },
    tags: { type: 'array', items: { type: 'string' } },
    levels: { type: 'array', items: { type: 'string', enum: ['info', 'warn'] } },
    retry: {
      type: 'object',
      properties: { attempts: { type: 'integer', default: 3 }, backoff_ms: { type: 'integer' } },
    },
    extra: { type: 'object', additionalProperties: true },
  },
};

describe('schema helpers', () => {
  it('classifies nodes', () => {
    const p = schema.properties!;
    expect(schemaKind(p.url!)).toBe('string');
    expect(schemaKind(p.port!)).toBe('integer');
    expect(schemaKind(p.priority!)).toBe('enum');
    expect(schemaKind(p.tags!)).toBe('array');
    expect(schemaKind(p.retry!)).toBe('object');
    expect(schemaKind(p.extra!)).toBe('json');
    expect(schemaKind({ type: ['string', 'null'] })).toBe('string');
    expect(schemaKind({ type: 'array', items: { type: 'object', properties: { a: { type: 'string' } } } })).toBe('json');
  });

  it('computes defaults recursively', () => {
    expect(defaultFor(schema)).toEqual({ port: 443, verify_tls: true, priority: 'normal', retry: { attempts: 3 } });
    expect(withDefaults(schema, { port: 8443, retry: { backoff_ms: 10 } })).toEqual({
      port: 8443,
      verify_tls: true,
      priority: 'normal',
      retry: { attempts: 3, backoff_ms: 10 },
    });
  });

  it('validates required, types, ranges, enums and formats', () => {
    const e = validateSchema(schema, { url: 'not a url', port: 70000, ratio: 'abc', priority: 'urgent', tags: ['a'] });
    expect(e.url).toMatch(/URL/);
    expect(e.token).toBe('is required');
    expect(e.port).toMatch(/≤ 65535/);
    expect(e.ratio).toMatch(/number/);
    expect(e.priority).toMatch(/one of/);
    expect(validateSchema(schema, { url: 'https://x', token: 't', port: 1.5 }).port).toMatch(/whole number/);
    expect(validateSchema(schema, { url: 'https://x', token: 't' })).toEqual({});
  });

  it('allows empty secrets in edit mode and strips them before submit', () => {
    expect(validateSchema(schema, { url: 'https://x' }, { secretsOptional: true })).toEqual({});
    expect(cleanForSubmit(schema, { url: 'https://x', token: '', port: 1, ratio: undefined })).toEqual({ url: 'https://x', port: 1 });
    expect(cleanForSubmit(schema, { url: 'https://x', token: 'new' })).toEqual({ url: 'https://x', token: 'new' });
  });
});

function Harness({ onValue, secretMode, errors }: { onValue: (v: Record<string, unknown>) => void; secretMode?: 'create' | 'edit'; errors?: Record<string, string> }) {
  const [v, setV] = useState<Record<string, unknown>>(withDefaults(schema, {}) as Record<string, unknown>);
  return (
    <SchemaForm
      schema={schema}
      value={v}
      secretMode={secretMode}
      errors={errors}
      onChange={(nv) => {
        setV(nv);
        onValue(nv);
      }}
    />
  );
}

describe('<SchemaForm>', () => {
  it('renders labelled controls with defaults and descriptions', () => {
    render(<Harness onValue={() => undefined} />);
    expect(screen.getByLabelText(/Server URL/)).toHaveAttribute('type', 'url');
    expect(screen.getByText('Base URL of the server')).toBeInTheDocument();
    expect(screen.getByLabelText(/Access token/)).toHaveAttribute('type', 'password');
    expect(screen.getByLabelText(/^Port/)).toHaveValue('443');
    expect(screen.getByLabelText('Verify TLS')).toBeChecked();
    expect(screen.getByLabelText(/Priority/)).toHaveValue('normal');
    expect(screen.getByText('Retry')).toBeInTheDocument(); // nested fieldset legend
    expect(screen.getByLabelText(/Attempts/)).toHaveValue('3');
  });

  it('emits typed values', async () => {
    const user = userEvent.setup();
    const onValue = vi.fn();
    render(<Harness onValue={onValue} />);
    await user.type(screen.getByLabelText(/Server URL/), 'https://h');
    await user.clear(screen.getByLabelText(/^Port/));
    await user.type(screen.getByLabelText(/^Port/), '8443');
    await user.click(screen.getByLabelText('Verify TLS'));
    await user.selectOptions(screen.getByLabelText(/Priority/), 'high');
    await user.type(screen.getByLabelText(/^Tags/), 'a{enter}b');
    await user.click(screen.getByLabelText('warn'));
    const last = onValue.mock.calls.at(-1)![0] as Record<string, unknown>;
    expect(last).toMatchObject({ url: 'https://h', port: 8443, verify_tls: false, priority: 'high', tags: ['a', 'b'], levels: ['warn'] });
    expect(typeof last.port).toBe('number');
  });

  it('shows the stored-secret hint in edit mode and leaves the field empty', () => {
    render(<Harness onValue={() => undefined} secretMode="edit" />);
    const token = screen.getByLabelText(/Access token/);
    expect(token).toHaveValue('');
    expect(token).toHaveAttribute('placeholder', 'Stored — leave empty to keep');
  });

  it('displays field errors (e.g. from the server) at the field', () => {
    render(<Harness onValue={() => undefined} errors={{ 'retry.attempts': 'must be ≤ 10', url: 'is required' }} />);
    expect(screen.getByText('Attempts must be ≤ 10')).toBeInTheDocument();
    expect(screen.getByLabelText(/Server URL/)).toHaveAttribute('aria-invalid', 'true');
  });

  it('falls back to a JSON editor for free-form objects', async () => {
    const user = userEvent.setup();
    const onValue = vi.fn();
    render(<Harness onValue={onValue} />);
    const extra = screen.getByLabelText(/^Extra/);
    await user.click(extra);
    await user.paste('{"a":1}');
    expect(onValue.mock.calls.at(-1)![0].extra).toEqual({ a: 1 });
  });
});

describe('<SchemaForm> labels and Advanced group', () => {
  const adv: JsonSchema = {
    type: 'object',
    required: ['url'],
    properties: {
      url: { type: 'string', title: 'Server URL' },
      debounce_ms: { type: 'integer', default: 200 },
      download_dirs: { type: 'array', items: { type: 'string' } },
      api_base_url: { type: 'string', format: 'uri' },
      tls_verify: { type: 'boolean', default: true },
      note: { type: 'string', 'x-advanced': true },
      timeout_secs: { type: 'integer', default: 30 },
    },
  };

  function AdvHarness({
    initial,
    errors,
    advanced,
    onValue,
  }: {
    initial: Record<string, unknown>;
    errors?: Record<string, string>;
    advanced?: boolean;
    onValue?: (v: Record<string, unknown>) => void;
  }) {
    const [v, setV] = useState<Record<string, unknown>>(withDefaults(adv, initial) as Record<string, unknown>);
    return (
      <SchemaForm
        schema={adv}
        value={v}
        errors={errors}
        advanced={advanced}
        onChange={(nv) => {
          setV(nv);
          onValue?.(nv);
        }}
      />
    );
  }

  it('derives readable labels with units when the schema has no title', () => {
    render(<AdvHarness initial={{}} />);
    expect(screen.getByLabelText(/^Server URL/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Download directories/)).toBeInTheDocument();
  });

  it('keeps tuning fields in a closed Advanced group', async () => {
    const user = userEvent.setup();
    render(<AdvHarness initial={{}} />);
    const toggle = screen.getByRole('button', { name: /Advanced/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByLabelText(/^Debounce \(ms\)/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^API base URL/)).not.toBeInTheDocument();
    expect(screen.getByLabelText(/^Download directories/)).toBeInTheDocument();
    await user.click(toggle);
    expect(screen.getByLabelText(/^Debounce \(ms\)/)).toHaveValue('200');
    expect(screen.getByLabelText(/^API base URL/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Note/)).toBeInTheDocument();
  });

  it('opens by itself for an error or a non-default value', () => {
    const { unmount } = render(<AdvHarness initial={{}} errors={{ api_base_url: 'must be a valid URL' }} />);
    expect(screen.getByRole('button', { name: /Advanced/ })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByLabelText(/^API base URL/)).toBeInTheDocument();
    unmount();
    render(<AdvHarness initial={{ timeout_secs: 90 }} />);
    expect(screen.getByRole('button', { name: /Advanced/ })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByLabelText(/^Timeout \(seconds\)/)).toHaveValue('90');
  });

  it('can switch the grouping off', () => {
    render(<AdvHarness initial={{}} advanced={false} />);
    expect(screen.queryByRole('button', { name: /Advanced/ })).not.toBeInTheDocument();
    expect(screen.getByLabelText(/^Debounce \(ms\)/)).toBeInTheDocument();
  });

  it('submits the same values whether or not the group is shown', async () => {
    const user = userEvent.setup();
    const on = vi.fn();
    const off = vi.fn();
    const a = render(<AdvHarness initial={{}} onValue={on} />);
    await user.type(screen.getByLabelText(/^Server URL/), 'https://x');
    await user.click(screen.getByRole('button', { name: /Advanced/ }));
    await user.clear(screen.getByLabelText(/^Debounce \(ms\)/));
    await user.type(screen.getByLabelText(/^Debounce \(ms\)/), '500');
    a.unmount();
    render(<AdvHarness initial={{}} advanced={false} onValue={off} />);
    await user.type(screen.getByLabelText(/^Server URL/), 'https://x');
    await user.clear(screen.getByLabelText(/^Debounce \(ms\)/));
    await user.type(screen.getByLabelText(/^Debounce \(ms\)/), '500');
    expect(on.mock.calls.at(-1)![0]).toEqual(off.mock.calls.at(-1)![0]);
    expect(on.mock.calls.at(-1)![0]).toMatchObject({ url: 'https://x', debounce_ms: 500, timeout_secs: 30, tls_verify: true });
  });
});

describe('<SchemaForm> JSON-typed fields', () => {
  const sch: JsonSchema = {
    type: 'object',
    properties: {
      watch: { type: 'array', default: ['a'] },
      sources: {
        type: 'array',
        default: [],
        items: {
          type: 'object',
          required: ['name'],
          properties: { name: { type: 'string' }, paths: { type: 'array', items: { type: 'string' } }, start_at_end: { type: 'boolean', default: true } },
        },
      },
      extra: { type: 'object', additionalProperties: true },
    },
  };
  function H({ onValue }: { onValue: (v: Record<string, unknown>) => void }) {
    const [v, setV] = useState<Record<string, unknown>>(withDefaults(sch, {}) as Record<string, unknown>);
    return <SchemaForm schema={sch} value={v} onChange={(n) => { setV(n); onValue(n); }} />;
  }

  it('edits a list of strings one per line, typed as an array', async () => {
    const user = userEvent.setup();
    const on = vi.fn();
    render(<H onValue={on} />);
    const box = screen.getByLabelText(/^Watch/);
    await user.clear(box);
    await user.type(box, 'x{enter}y');
    expect(on.mock.calls.at(-1)![0].watch).toEqual(['x', 'y']);
    expect(screen.queryByText(/JSON value/)).not.toBeInTheDocument();
  });

  it('edits a list of objects as groups of fields and validates each entry', async () => {
    const user = userEvent.setup();
    const on = vi.fn();
    render(<H onValue={on} />);
    await user.click(screen.getByRole('button', { name: /Add sources entry/i }));
    await user.type(screen.getByLabelText(/^Name/), 'nginx');
    await user.type(screen.getByLabelText(/^Paths/), '/var/log/a.log');
    const v = on.mock.calls.at(-1)![0] as Record<string, unknown>;
    expect(v.sources).toEqual([{ name: 'nginx', paths: ['/var/log/a.log'], start_at_end: true }]);
    expect(validateSchema(sch, { sources: [{ paths: [] }] })).toEqual({ 'sources[0].name': 'is required' });
    await user.click(screen.getByRole('button', { name: 'Remove Sources 1' }));
    expect(on.mock.calls.at(-1)![0].sources).toEqual([]);
  });

  it('lists the required fields of a list entry first, whatever order the server delivers the properties in', async () => {
    const sch: JsonSchema = {
      type: 'object',
      properties: {
        sources: {
          type: 'array',
          items: {
            type: 'object',
            required: ['name', 'paths'],
            // alphabetical, as the server serialises it
            properties: {
              category: { type: 'string' },
              encoding: { type: 'string' },
              exclude: { type: 'array', items: { type: 'string' } },
              name: { type: 'string' },
              paths: { type: 'array', items: { type: 'string' } },
            },
          },
        },
      },
    };
    render(<SchemaForm schema={sch} value={{ sources: [{}] }} onChange={() => undefined} />);
    const group = screen.getByRole('group', { name: 'Sources 1' });
    const labels = Array.from(group.querySelectorAll('label')).map((l) => l.textContent?.trim().split(/\s+/)[0]);
    expect(labels.slice(0, 2)).toEqual(['Name', 'Paths']);
  });

  it('database module: Sources comes first and the tuning options sit in a closed Advanced group', async () => {
    const user = userEvent.setup();
    const t = (type: 'string') => ({ type });
    // alphabetical, as the server serialises `agent.database`
    const db: JsonSchema = {
      type: 'object',
      properties: {
        auto_discover: { type: 'boolean', default: true },
        bulk_row_threshold: { type: 'integer', default: 10000 },
        dump_applications: { type: 'array', items: t('string') },
        glob_refresh_secs: { type: 'integer', default: 30 },
        mask_literals: { type: 'boolean', default: true },
        max_statement_length: { type: 'integer', default: 4096 },
        poll_interval_ms: { type: 'integer', default: 1000 },
        query_sample_rate: { type: 'number', default: 0 },
        sensitive_tables: { type: 'array', items: t('string') },
        sources: { type: 'array', items: { type: 'object', required: ['engine'], properties: { engine: { type: 'string', enum: ['postgresql', 'mysql'] }, paths: { type: 'array', items: t('string') } } } },
      },
    };
    const { container } = render(<SchemaForm schema={db} value={{ sources: [] }} onChange={() => undefined} idPrefix="db" />);
    const advanced = screen.getByRole('button', { name: /Advanced/ });
    expect(advanced).toHaveAttribute('aria-expanded', 'false');
    // the first field the user meets is the list of sources, before every option and before the Advanced group
    const first = container.querySelector('.field, fieldset, [role="group"]');
    expect(first?.textContent).toMatch(/^Sources/);
    expect(first?.compareDocumentPosition(screen.getByLabelText(/^Auto discover/)) ?? 0).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    const secondary = [/^Polling interval|^Poll interval/, /^Glob refresh/, /^Maximum statement length/, /^Query sample rate/, /^Bulk row threshold/, /^Mask literals/, /^Sensitive tables/, /^Dump applications/];
    for (const hidden of secondary) expect(screen.queryByLabelText(hidden)).not.toBeInTheDocument();
    await user.click(advanced);
    for (const shown of secondary) expect(screen.getByLabelText(shown)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Poll interval/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Query sample rate/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Maximum statement length/)).toBeInTheDocument();
  });

  it('labels genuinely free-form JSON with an example', () => {
    render(<H onValue={() => undefined} />);
    expect(screen.getByText(/Free-form JSON, for example/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Extra/)).toHaveAttribute('placeholder', '{"key": "value"}');
  });
});
