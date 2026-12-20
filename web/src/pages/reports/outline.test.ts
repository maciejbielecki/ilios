import { describe, expect, it } from 'vitest';
import type { Report } from '../../api/types';
import listJson from '../../test/fixtures/reports/reports-list.json';
import { reportHeadings, reportsSummary } from './outline';

describe('reportHeadings', () => {
  it('lists headings in order, strips emphasis and ignores code fences', () => {
    const md = '# Title\n\ntext\n## **Facts**\n```\n# not a heading\n```\n### `Timeline` 1\n####### seven';
    expect(reportHeadings(md)).toEqual([
      { level: 1, text: 'Title' },
      { level: 2, text: 'Facts' },
      { level: 3, text: 'Timeline 1' },
    ]);
  });
  it('is empty for text without headings', () => expect(reportHeadings('just text')).toEqual([]));
});

describe('reportsSummary', () => {
  const items = (listJson as unknown as { items: Report[] }).items;
  const now = Date.parse('2026-12-18T00:00:00Z');
  it('empty list', () => expect(reportsSummary([], 0)).toMatch(/No report has been generated yet/));
  it('names the newest report and counts AI narratives', () => {
    const s = reportsSummary(items, items.length, now);
    expect(s).toContain(`${items.length} report`);
    expect(s).toMatch(/The newest is “/);
    expect(s).toMatch(/AI-written narrative/);
  });
  it('says when more exist than are loaded', () => {
    expect(reportsSummary(items, 900, now)).toMatch(/^900 reports\./);
  });
});

import { reportLead, tableFacts } from './outline';

describe('reportLead', () => {
  const base = { id: 'r', kind: 'incident', title: 't', params: {}, format: 'markdown', ai_generated: false, ai_model: '', created_by: null, created_by_name: 'admin', created_at: '2026-12-18T00:00:00Z', size: 1 } as unknown as Report;
  const now = Date.parse('2026-12-18T02:00:00Z');
  it('reads facts from the table of an incident report', () => {
    const r = { ...base, content: '# x\n\n| Field | Value |\n|---|---|\n| Severity | medium |\n| Status | open |\n' };
    expect(tableFacts(r.content!).get('Severity')).toBe('medium');
    expect(reportLead(r, now)).toBe('Incident report for one incident, made 2h ago by admin. The incident is medium severity and open. It has no AI narrative.');
  });
  it('other kinds name their scope; an AI request that produced nothing is said', () => {
    const r = { ...base, kind: 'security_overview', content: '| Incidents | 12 |', params: { use_ai: true } } as unknown as Report;
    expect(reportLead(r, now)).toBe('Security overview for all systems, made 2h ago by admin. It counts 12 incidents. An AI narrative was requested but not included.');
  });
  it('no content is fine', () => expect(reportLead({ ...base, kind: 'system_summary', params: { system_id: 's' }, ai_generated: true, content: undefined } as unknown as Report, now)).toContain('System summary for one system'));
});
