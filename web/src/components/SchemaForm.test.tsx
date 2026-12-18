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
    expect(screen.getByLabelText('Verify tls')).toBeChecked();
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
    await user.click(screen.getByLabelText('Verify tls'));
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
