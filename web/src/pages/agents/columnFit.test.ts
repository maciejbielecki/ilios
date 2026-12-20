import { describe, expect, it } from 'vitest';
import { AGENT_COLUMN_ORDER, AGENT_NAME_MIN } from './AgentsPage';
import { RULE_COLUMN_ORDER, RULE_NAME_MIN } from '../rules/RulesPage';
import { fitColumns, neededWidth } from './columnFit';

describe('list columns never need more than the list box', () => {
  const widths = [347, 400, 600, 955, 1313, 1615, 1630, 2117, 2200];
  it.each(widths)('rules at %i px', (w) => {
    const chosen = fitColumns(RULE_COLUMN_ORDER, RULE_NAME_MIN, w);
    expect(neededWidth(RULE_COLUMN_ORDER, RULE_NAME_MIN, chosen)).toBeLessThanOrEqual(Math.max(w, RULE_NAME_MIN));
  });
  it.each(widths)('agents at %i px', (w) => {
    const chosen = fitColumns(AGENT_COLUMN_ORDER, AGENT_NAME_MIN, w);
    expect(neededWidth(AGENT_COLUMN_ORDER, AGENT_NAME_MIN, chosen)).toBeLessThanOrEqual(Math.max(w, AGENT_NAME_MIN));
  });
  it('takes columns in priority order and everything when unmeasured', () => {
    expect([...(fitColumns(RULE_COLUMN_ORDER, RULE_NAME_MIN, 600) as Set<string>)]).toEqual(['enabled', 'severity', 'reach']);
    expect(fitColumns(RULE_COLUMN_ORDER, RULE_NAME_MIN, null)).toBeNull();
    expect((fitColumns(RULE_COLUMN_ORDER, RULE_NAME_MIN, 2117) as Set<string>).size).toBe(RULE_COLUMN_ORDER.length);
  });
});
