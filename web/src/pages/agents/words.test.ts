import { describe, expect, it } from 'vitest';
import { isAre, nOfM } from './words';
describe('words', () => {
  it.each([[0, 1, 'host', '0 of 1 host is reporting'], [1, 2, 'agent', '1 of 2 agents is reporting'], [2, 3, 'agent', '2 of 3 agents are reporting'], [0, 2, 'host', '0 of 2 hosts is reporting']])('%j', (n, m, noun, out) => {
    expect(nOfM(n, m, noun, 'reporting')).toBe(out);
  });
  it('isAre', () => expect([0, 1, 2].map(isAre)).toEqual(['is', 'is', 'are']));
});
