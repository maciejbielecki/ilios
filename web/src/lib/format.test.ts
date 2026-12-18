import { describe, expect, it } from 'vitest';
import { formatCount } from './format';

describe('formatCount', () => {
  it('uses the singular only for exactly one', () => {
    expect(formatCount(1, 'system')).toBe('1 system');
    expect(formatCount(0, 'system')).toBe('0 systems');
    expect(formatCount(2, 'system')).toBe('2 systems');
  });

  it('takes an irregular plural', () => {
    expect(formatCount(1, 'entry', 'entries')).toBe('1 entry');
    expect(formatCount(3, 'entry', 'entries')).toBe('3 entries');
  });

  it('shows a dash for a missing value', () => {
    expect(formatCount(undefined, 'agent')).toBe('— agents');
    expect(formatCount(null, 'agent')).toBe('— agents');
  });
});
