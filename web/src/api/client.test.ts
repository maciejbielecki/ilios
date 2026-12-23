import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, asItems, buildQuery, setCsrfToken, setUnauthorizedHandler, totalOf } from './client';

function jsonResponse(status: number, body: unknown) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('buildQuery', () => {
  it('omits empty values and joins arrays', () => {
    expect(buildQuery({ a: 'x', b: '', c: undefined, d: null, e: ['p', 'q'], f: [], g: 0, h: false })).toBe('?a=x&e=p%2Cq&g=0&h=false');
  });
  it('returns empty string when nothing is set', () => {
    expect(buildQuery({ a: undefined })).toBe('');
    expect(buildQuery()).toBe('');
  });
});

describe('request wrapper', () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    setCsrfToken(null);
    setUnauthorizedHandler(null);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('prefixes /api/v1, serializes the query and parses JSON', async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { items: [1], total: 1, limit: 50, offset: 0 }));
    const r = await api.get<{ items: number[] }>('/systems', { limit: 50, q: 'web' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe('/api/v1/systems?limit=50&q=web');
    expect(init.method).toBe('GET');
    expect(init.credentials).toBe('same-origin');
    expect(r.items).toEqual([1]);
  });

  it('sends X-CSRF-Token on mutating requests only', async () => {
    setCsrfToken('tok-123');
    fetchMock.mockImplementation(async () => jsonResponse(200, {}));
    await api.get('/systems');
    await api.post('/systems', { name: 'a' });
    await api.patch('/systems/1', { name: 'b' });
    await api.put('/settings/x', { value: 1 });
    await api.del('/systems/1');
    const headers = fetchMock.mock.calls.map((c) => c[1].headers as Record<string, string>);
    expect(headers[0]!['X-CSRF-Token']).toBeUndefined();
    for (const h of headers.slice(1)) expect(h['X-CSRF-Token']).toBe('tok-123');
    expect(fetchMock.mock.calls[1]![1].body).toBe(JSON.stringify({ name: 'a' }));
    expect(headers[1]!['Content-Type']).toBe('application/json');
  });

  it('does not set a JSON content type for multipart uploads', async () => {
    setCsrfToken('t');
    fetchMock.mockResolvedValue(jsonResponse(201, { id: 'x' }));
    const fd = new FormData();
    fd.set('file', new Blob(['x']), 'a.bin');
    await api.upload('/modules/install', fd);
    const init = fetchMock.mock.calls[0]![1];
    expect(init.body).toBe(fd);
    expect(init.headers['Content-Type']).toBeUndefined();
    expect(init.headers['X-CSRF-Token']).toBe('t');
  });

  it('maps the error envelope to ApiError', async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(422, { error: { code: 'validation_failed', message: 'name is required', details: { fields: { name: 'is required' } } } }),
    );
    const err = await api.post('/systems', {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.status).toBe(422);
    expect(e.code).toBe('validation_failed');
    expect(e.message).toBe('name is required');
    expect(e.envelope).toBe(true);
    expect(e.isUnavailable).toBe(false);
    expect(e.fieldErrors()).toEqual({ name: 'is required' });
  });

  it('reads field errors given as a list with JSON pointers', () => {
    const e = new ApiError(422, 'invalid_settings', 'bad', { errors: [{ path: '/settings/port', message: 'must be ≤ 65535' }] }, true);
    expect(e.fieldErrors()).toEqual({ 'settings.port': 'must be ≤ 65535' });
  });

  it('classifies 404 without envelope, 405 and 501 as "not available"', async () => {
    fetchMock.mockResolvedValueOnce(new Response('', { status: 404 }));
    const a = (await api.get('/ai/status').catch((e: unknown) => e)) as ApiError;
    expect(a.isUnavailable).toBe(true);

    fetchMock.mockResolvedValueOnce(jsonResponse(404, { error: { code: 'not_found', message: 'incident not found' } }));
    const b = (await api.get('/incidents/x').catch((e: unknown) => e)) as ApiError;
    expect(b.isUnavailable).toBe(false);
    expect(b.message).toBe('incident not found');

    fetchMock.mockResolvedValueOnce(jsonResponse(501, { error: { code: 'not_implemented', message: 'later' } }));
    const c = (await api.get('/reports').catch((e: unknown) => e)) as ApiError;
    expect(c.isUnavailable).toBe(true);

    fetchMock.mockResolvedValueOnce(new Response('', { status: 405 }));
    const d = (await api.post('/x').catch((e: unknown) => e)) as ApiError;
    expect(d.isUnavailable).toBe(true);
  });

  it('calls the 401 handler unless skipAuthRedirect is set', async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    fetchMock.mockImplementation(async () => jsonResponse(401, { error: { code: 'unauthenticated', message: 'login required' } }));
    await expect(api.get('/agents')).rejects.toMatchObject({ status: 401 });
    expect(handler).toHaveBeenCalledWith('/agents');
    handler.mockClear();
    await expect(api.get('/auth/me', undefined, { skipAuthRedirect: true })).rejects.toMatchObject({ status: 401 });
    expect(handler).not.toHaveBeenCalled();
  });

  it.each([
    ['unauthenticated', true],
    ['mfa_required', true],
    ['invalid_credentials', false],
    ['invalid_code', false],
    ['passkey_rejected', false],
  ])('takes a 401 with the code %s for the end of the session: %s', async (code, over) => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    fetchMock.mockImplementation(async () => jsonResponse(401, { error: { code, message: 'no' } }));
    await expect(api.post('/auth/password')).rejects.toMatchObject({ status: 401, code });
    expect(handler).toHaveBeenCalledTimes(over ? 1 : 0);
  });

  it('turns network failures into a status-0 ApiError', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const e = (await api.get('/health').catch((x: unknown) => x)) as ApiError;
    expect(e).toBeInstanceOf(ApiError);
    expect(e.isNetwork).toBe(true);
    expect(e.code).toBe('network_error');
  });

  it('keeps the status text for non-JSON error bodies', async () => {
    fetchMock.mockResolvedValue(new Response('upstream down', { status: 502, statusText: 'Bad Gateway' }));
    const e = (await api.get('/health').catch((x: unknown) => x)) as ApiError;
    expect(e.status).toBe(502);
    expect(e.envelope).toBe(false);
    expect(e.message).toContain('Bad Gateway');
  });

  it('says that a busy server is busy, and keeps how long to wait', async () => {
    const refuse = (code: string) => new Response(JSON.stringify({ error: { code, message: 'too many requests, slow down' } }), { status: 429, headers: { 'Retry-After': '5' } });
    fetchMock.mockImplementation(async () => refuse('rate_limited'));
    const e = (await api.get('/events').catch((x: unknown) => x)) as ApiError;
    expect(e).toMatchObject({ isBusy: true, retryAfter: 5, message: 'The server is busy right now. Try again in a moment.' });
    // guessing passwords is refused with the same code: there the server is not busy
    await expect(api.post('/auth/confirm', {})).rejects.toMatchObject({ message: 'Too many attempts. Wait a moment and try again.' });
    fetchMock.mockImplementation(async () => refuse('dry_run_busy'));
    await expect(api.post('/rules/test', {})).rejects.toMatchObject({ isBusy: true, message: 'Another rule test is still running. Try again in a moment.' });
  });

  it('returns undefined for 204', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
    await expect(api.del('/systems/1')).resolves.toBeUndefined();
  });
});

describe('pagination helpers', () => {
  it('accepts envelopes and plain arrays', () => {
    expect(asItems({ items: [1, 2], total: 9, limit: 2, offset: 0 })).toEqual([1, 2]);
    expect(asItems([3])).toEqual([3]);
    expect(asItems(undefined)).toEqual([]);
    expect(totalOf({ items: [1, 2], total: 9, limit: 2, offset: 0 })).toBe(9);
    expect(totalOf([1, 2, 3])).toBe(3);
  });
});
