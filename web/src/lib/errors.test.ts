import { describe, expect, it } from 'vitest';
import { humanizeError } from './errors';

describe('humanizeError', () => {
  const cases: [string, string, RegExp | null][] = [
    ['connect: os error 10061', 'The target refused the connection', /service is running/],
    ['dial tcp: ECONNREFUSED 127.0.0.1:5432', 'The target refused the connection', null],
    ['Connection refused (os error 111)', 'The target refused the connection', null],
    ['Nie można nawiązać połączenia, ponieważ komputer docelowy aktywnie go odmawia.', 'The target refused the connection', null],
    ['operation timed out after 30s', 'The request timed out', null],
    ['getaddrinfo ENOTFOUND db.internal', 'The host name could not be resolved', null],
    ['no such host', 'The host name could not be resolved', null],
    ['x509: certificate has expired', 'The secure (TLS) connection could not be verified', null],
    ['Access is denied. (os error 5)', 'Access denied', /higher privileges/],
    ['ERROR_ACCESS_DENIED', 'Access denied', null],
    ['open /var/log/auth.log: Permission denied', 'Access denied', null],
    ['EACCES: permission denied', 'Access denied', null],
    ['Odmowa dostępu.', 'Access denied', null],
    ['PathNotFound: C:\\logs', 'The file or path was not found', null],
    ['The system cannot find the file (os error 2)', 'The file or path was not found', null],
    ['os error 3', 'The file or path was not found', null],
    ['No such file or directory', 'The file or path was not found', null],
    ['HTTP 401 Unauthorized', 'Authentication failed', /credentials/],
    ['HTTP 403', 'Not allowed to do this', null],
    ['HTTP 404 from upstream', 'Not found (404)', null],
    ['429 Too Many Requests', 'Rate limit reached', null],
    ['HTTP 503 Service Unavailable', 'The remote service reported an error', null],
    ['collector disabled by configuration', 'Turned off in the module configuration', null],
  ];
  it.each(cases)('maps %s', (raw, summary, hint) => {
    const h = humanizeError(raw);
    expect(h.summary).toBe(summary);
    expect(h.raw).toBe(raw);
    if (hint) expect(h.hint).toMatch(hint);
  });

  it('keeps unknown text to its first sentence without a hint', () => {
    const h = humanizeError('Widget exploded. Second sentence here.');
    expect(h.summary).toBe('Widget exploded.');
    expect(h.hint).toBeUndefined();
  });

  it('truncates long unknown text to 140 characters', () => {
    const h = humanizeError('x'.repeat(400));
    expect(h.summary.length).toBeLessThanOrEqual(140);
    expect(h.summary.endsWith('…')).toBe(true);
  });

  it('does not throw on odd input', () => {
    for (const v of [null, undefined, '', '   ', 5 as unknown as string, {} as unknown as string]) {
      expect(() => humanizeError(v)).not.toThrow();
    }
    expect(humanizeError(null).summary).toBe('');
  });
});
