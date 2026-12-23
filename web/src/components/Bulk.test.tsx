import { describe, expect, it, vi } from 'vitest';
import { runBulk, type BulkResult } from './Bulk';

const items = Array.from({ length: 9 }, (_, i) => ({ id: String(i), label: `row ${i}` }));

describe('runBulk', () => {
  it('goes on after a failure and reports every item once', async () => {
    const out: BulkResult[] = [];
    await runBulk(items, (id) => (id === '3' ? Promise.reject(new Error('refused')) : Promise.resolve()), (r) => out.push(r));
    expect(out).toHaveLength(9);
    expect(out.filter((r) => r.error)).toEqual([{ id: '3', label: 'row 3', error: 'refused' }]);
  });

  it('sends only a few requests at once', async () => {
    let now = 0;
    let most = 0;
    const run = vi.fn(async () => {
      most = Math.max(most, ++now);
      await Promise.resolve();
      now--;
    });
    await runBulk(items, run, () => undefined);
    expect(run).toHaveBeenCalledTimes(9);
    expect(most).toBeLessThanOrEqual(4);
  });
});
