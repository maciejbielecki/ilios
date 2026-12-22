import { describe, expect, it } from 'vitest';
import { humanize, proposerLabel } from './format';

describe('proposerLabel', () => {
  it('shows the username for a user proposal and the kind otherwise', () => {
    expect(proposerLabel({ proposed_by_type: 'user', proposed_by_name: 'alice' })).toBe('alice');
    expect(proposerLabel({ proposed_by_type: 'user', proposed_by_name: null })).toBe(humanize('user'));
    expect(proposerLabel({ proposed_by_type: 'user' })).toBe(humanize('user'));
    expect(proposerLabel({ proposed_by_type: 'ai', proposed_by_name: 'ignored' })).toBe(humanize('ai'));
  });
});
