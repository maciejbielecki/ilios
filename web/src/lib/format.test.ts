import { describe, expect, it } from 'vitest';
import { formatCount, humanize, proposerLabel } from './format';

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

describe('proposerLabel', () => {
  it('shows the username for a user proposal and the kind otherwise', () => {
    expect(proposerLabel({ proposed_by_type: 'user', proposed_by_name: 'alice' })).toBe('alice');
    expect(proposerLabel({ proposed_by_type: 'user', proposed_by_name: null })).toBe(humanize('user'));
    expect(proposerLabel({ proposed_by_type: 'user' })).toBe(humanize('user'));
    expect(proposerLabel({ proposed_by_type: 'ai', proposed_by_name: 'ignored' })).toBe(humanize('ai'));
  });
});
