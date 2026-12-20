import { describe, expect, it } from 'vitest';
import type { Agent, ModuleCatalogEntry, ModuleHealthCounts, NotificationPolicy } from '../../api/types';
import { categoryCoverage, categoriesOfModule, modulesForCategory } from '../modules/dataSources';
import { deriveRuleFit, detectionWords, failingChannels, fitStages, policiesFor, testSentence, yamlProblem } from './ruleFit';
import { RULE_TEMPLATES } from './ruleTemplates';

const tpl = (id: string) => RULE_TEMPLATES.find((t) => t.id === id)!.yaml;

const counts = (o: Partial<ModuleHealthCounts>): ModuleHealthCounts => ({ agents: 0, off: 0, working: 0, limited: 0, needs_attention: 0, not_available: 0, ...o });
const entry = (id: string, name: string, hs: ModuleCatalogEntry['health_summary']): ModuleCatalogEntry => ({ id, name, agents_reporting: 0, health_summary: hs });
const agent = (id: string, os: 'windows' | 'linux', status: Agent['status'] = 'active'): Agent => ({ id, os_family: os, status, name: id, hostname: id, online: true, last_seen_at: '2026-12-20T11:59:00Z' } as Agent);
const policy = (p: Partial<NotificationPolicy>): NotificationPolicy => ({ id: 'p', name: 'P', enabled: true, triggers: ['incident_created'], min_severity: 'low', system_ids: [], categories: [], channel_ids: [], throttle_window_secs: 0, throttle_max: 0, dedup_window_secs: 0, created_at: '', updated_at: '', ...p });

describe('deriveRuleFit: the six rule templates', () => {
  const cases: { id: string; kind: string; severity: string; reads: string[]; actions: string[]; condition: RegExp }[] = [
    { id: 'process-started', kind: 'match', severity: 'medium', reads: ['process'], actions: ['process_start'], condition: /^a “process start” event happens where process\.name is example\.exe$/ },
    { id: 'command-line', kind: 'match', severity: 'high', reads: ['process'], actions: ['process_start'], condition: /process\.cmdline contains any of --insecure, \| sh/ },
    { id: 'threshold', kind: 'threshold', severity: 'high', reads: ['authentication'], actions: ['login_failed'], condition: /^5 or more “login failed” events happen for the same auth\.src_ip within 5 minutes$/ },
    { id: 'file-change', kind: 'match', severity: 'medium', reads: ['file'], actions: ['file_create', 'file_modify', 'file_rename', 'file_permission_change', 'integrity_violation'], condition: /file\.path starts with \/etc\/example\.d\// },
    { id: 'sequence', kind: 'sequence', severity: 'high', reads: ['authentication'], actions: ['login_failed', 'login_success'], condition: /^2 steps happen in order within 15 minutes$/ },
    { id: 'absence', kind: 'absence', severity: 'medium', reads: ['application'], actions: ['app_restart', 'health_ok'], condition: /^a trigger event is not followed by the expected event within 5 minutes$/ },
  ];
  it.each(cases)('$id', ({ id, kind, severity, reads, actions, condition }) => {
    const f = deriveRuleFit(tpl(id));
    expect(f.kind).toBe(kind);
    expect(f.severity).toBe(severity);
    expect(f.reads).toEqual(reads);
    expect(f.actions).toEqual(actions);
    expect(f.condition).toMatch(condition);
  });

  it('does not count the events of the embedded tests, the commented os line or the incident category', () => {
    const f = deriveRuleFit(tpl('process-started'));
    expect(f.os).toBeNull();
    expect(f.reads).toEqual(['process']);
  });

  it('reads os and group_by from the top level only', () => {
    const f = deriveRuleFit(tpl('file-change').replace('tags: [fim]', 'tags: [fim]\nos: linux'));
    expect(f.os).toBe('linux');
    expect(f.groupBy).toEqual(['file.path']);
  });

  it('ignores categories under not:', () => {
    const y = `id: x\nname: X\nseverity: low\ncategory: c\ntitle: t\ndetect:\n  match:\n    category: process\n    not:\n      category: file\n`;
    expect(deriveRuleFit(y).reads).toEqual(['process']);
    const inline = `severity: low\ndetect:\n  match:\n    category: network\n    not: {category: file}\n`;
    expect(deriveRuleFit(inline).reads).toEqual(['network']);
  });

  it('reads inline maps and lists', () => {
    const y = `severity: low\ndetect:\n  absence:\n    trigger: {category: application, action: app_restart}\n    expected: {category: [log, application], action: health_ok}\n    within: 90s\n`;
    const f = deriveRuleFit(y);
    expect(f.reads).toEqual(['application', 'log']);
    expect(f.condition).toMatch(/within 90 seconds/);
  });

  it('returns nothing it cannot prove for broken or empty text', () => {
    for (const y of ['', 'detect:', 'severity: loud\nos: bsd\n', '{{{{']) {
      const f = deriveRuleFit(y);
      expect(f.reads).toEqual([]);
      expect(f.condition).toBeNull();
      expect(f.severity).toBeNull();
      expect(f.os).toBeNull();
    }
  });
});

describe('data source mapping', () => {
  it('maps both ways and respects the OS', () => {
    expect(modulesForCategory('process', 'windows')).toEqual(['windows.process']);
    expect(modulesForCategory('process', 'linux')).toEqual(['linux.process', 'linux.auditd']);
    expect(modulesForCategory('database')).toEqual(['agent.database']);
    expect(categoriesOfModule('agent.database')).toEqual(['database']);
    expect(categoriesOfModule('windows.eventlog')).toEqual(expect.arrayContaining(['authentication', 'account', 'log']));
    expect(modulesForCategory('vulnerability')).toEqual([]);
  });
});

describe('categoryCoverage', () => {
  const catalog = [
    entry('windows.process', 'Process monitor (Windows)', { windows: counts({ agents: 2, working: 1, limited: 1 }) }),
    entry('linux.process', 'Process monitor (Linux)', { linux: counts({ agents: 1, off: 1 }) }),
  ];
  const agents = [agent('w1', 'windows'), agent('w2', 'windows'), agent('l1', 'linux'), agent('old', 'windows', 'revoked')];

  it('counts hosts of the rule’s OS that have a working source (limited counts as working)', () => {
    const c = categoryCoverage('process', 'windows', catalog, agents);
    expect(c).toMatchObject({ verdict: 'all', hosts: 2, covered: 2 });
    expect(c.modules.map((m) => m.id)).toEqual(['windows.process']);
  });
  it('is partial or none across both OSes, ignoring revoked agents', () => {
    expect(categoryCoverage('process', null, catalog, agents)).toMatchObject({ verdict: 'some', hosts: 3, covered: 2 });
    expect(categoryCoverage('process', 'linux', catalog, agents)).toMatchObject({ verdict: 'none', hosts: 1, covered: 0 });
  });
  it('says unknown when the catalog cannot prove it', () => {
    expect(categoryCoverage('vulnerability', null, catalog, agents).verdict).toBe('unknown');
    expect(categoryCoverage('process', 'windows', [entry('windows.process', 'P', undefined)], agents).verdict).toBe('unknown');
    expect(categoryCoverage('process', 'windows', catalog, []).verdict).toBe('no-host');
    expect(categoryCoverage('process', null, catalog, []).verdict).toBe('unknown');
  });
});

describe('fitStages', () => {
  const catalog = [entry('windows.process', 'Process monitor', { windows: counts({ agents: 2, working: 2 }) })];
  const agents = [agent('w1', 'windows'), agent('w2', 'windows')];

  it('puts the four stages in order with the sentences of the brief', () => {
    const { stages } = fitStages(tpl('process-started').replace('# os: windows', 'os: windows'), { catalog, agents, policies: [policy({ name: 'Everything' })] });
    expect(stages.map((s) => s.id)).toEqual(['reads', 'matches', 'creates', 'then']);
    expect(stages[0]).toMatchObject({ value: 'process events', tone: 'ok' });
    expect(stages[0]?.sublabel).toContain('Process monitor');
    expect(stages[0]?.sublabel).toContain('on 2 of 2 hosts');
    expect(stages[2]?.value).toBe('a medium detection');
    expect(stages[2]?.sublabel).toContain('one live incident per rule and host');
    expect(stages[3]).toMatchObject({ value: '1 notification policy would tell someone', tone: 'ok' });
  });

  it('warns when the data source is off, and when no policy covers the severity', () => {
    const off = [entry('windows.process', 'Process monitor', { windows: counts({ agents: 2, off: 2 }) })];
    const { stages } = fitStages(tpl('process-started').replace('# os: windows', 'os: windows'), { catalog: off, agents, policies: [policy({ min_severity: 'critical' })] });
    expect(stages[0]?.tone).toBe('bad');
    expect(stages[0]?.sublabel).toBe('process events: Process monitor off on 2 of 2 hosts');
    expect(stages[3]).toMatchObject({ tone: 'warn', value: 'No notification policy covers this severity' });
  });

  it('falls back to the rule title and states what it does not know', () => {
    const { stages } = fitStages('severity: low\ntitle: x\ndetect:\n  match:\n    process.name: a\n', { title: 'Odd rule' });
    expect(stages[0]?.value).toBe('Not clear from the text yet');
    expect(stages[1]?.value).toBe('Odd rule');
    expect(stages[3]?.value).toBe('Notification policies decide who is told');
  });

  it('puts group_by fields into the grouping sentence', () => {
    const { stages } = fitStages(tpl('file-change'), { catalog: [], agents: [] });
    expect(stages[2]?.sublabel).toContain('host, plus file.path');
  });
});

describe('policiesFor and detectionWords', () => {
  it('keeps enabled policies at or below the severity that react to new incidents', () => {
    const ps = [policy({ id: 'a' }), policy({ id: 'b', min_severity: 'high' }), policy({ id: 'c', enabled: false }), policy({ id: 'd', triggers: ['agent_offline'] }), policy({ id: 'e', min_severity: 2 })];
    expect(policiesFor('medium', ps).map((p) => p.id)).toEqual(['a', 'e']);
    expect(policiesFor('critical', ps).map((p) => p.id)).toEqual(['a', 'b', 'e']);
    expect(policiesFor(null, ps)).toEqual([]);
  });
  it('uses the right article', () => {
    expect(detectionWords('info')).toBe('an info detection');
    expect(detectionWords('high')).toBe('a high detection');
    expect(detectionWords(null)).toBe('a detection');
  });
});

describe('testSentence', () => {
  const det = (host: string, agent: string | null = null) => ({ host, agent_id: agent });
  it.each([
    [{ events_scanned: 1200, truncated: false, detection_count: 14, detections: Array.from({ length: 14 }, () => det('A', 'a1')) }, '24h', 'Would have fired 14 times in the last 24 hours, on 1 host. 1,200 events were checked.'],
    [{ events_scanned: 5, truncated: false, detection_count: 1, detections: [det('A')] }, '1h', 'Would have fired once in the last hour, on 1 host. 5 events were checked.'],
    [{ events_scanned: 1, truncated: false, detection_count: 0, detections: [] }, '7d', 'Would not have fired in the last 7 days. 1 event was checked.'],
    [{ events_scanned: 9, truncated: true, detection_count: 3, detections: [det('A'), det('B'), det('B')] }, '6h', 'Would have fired 3 times in the last 6 hours, on 2 hosts. 9 events were checked. The scan stopped at the event limit, so older events in the window were not checked.'],
    [{ events_scanned: 9, truncated: false, detection_count: 2000, detections: [det('A')] }, 'weird', 'Would have fired 2,000 times in the selected window, on at least 1 host. 9 events were checked.'],
  ])('%#', (res, range, text) => {
    expect(testSentence(res, range)).toBe(text);
  });
});

describe('what the reads stage says (no false attributions)', () => {
  const agents2 = [agent('w1', 'windows'), agent('w2', 'windows')];
  const yamlOf = (cat: string, os = '') => `severity: low\n${os}detect:\n  match:\n    category: ${cat}\n    action: x\n`;
  it('(a) degraded on both hosts says failing, not "working" or a count of working hosts', () => {
    const cat = [entry('windows.process', 'Process monitor', { windows: counts({ agents: 2, needs_attention: 2 }) })];
    const { stages } = fitStages(yamlOf('process', 'os: windows\n'), { catalog: cat, agents: agents2 });
    expect(stages[0]?.sublabel).toBe('process events: Process monitor failing on 2 of 2 hosts');
    expect(stages[0]?.tone).toBe('bad');
  });
  it('(b) names the module that really delivers and says which are off; metrics is not an application source', () => {
    const cat = [
      entry('agent.healthcheck', 'Application health checks', { windows: counts({ agents: 2, off: 2 }) }),
      entry('agent.logfile', 'Application log files', { windows: counts({ agents: 2, off: 2 }) }),
      entry('agent.metrics', 'Metrics', { windows: counts({ agents: 2, working: 2 }) }),
    ];
    const { stages } = fitStages(yamlOf('application', 'os: windows\n'), { catalog: cat, agents: agents2 });
    expect(stages[0]?.sublabel).toBe('application events: Application health checks off on 2 of 2 hosts; Application log files off on 2 of 2 hosts');
    expect(stages[0]?.tone).toBe('bad');
    expect(modulesForCategory('application')).not.toContain('agent.metrics');
    const mixed = [entry('agent.healthcheck', 'Application health checks', { windows: counts({ agents: 2, working: 1, off: 1 }) })];
    expect(fitStages(yamlOf('application', 'os: windows\n'), { catalog: mixed, agents: agents2 }).stages[0]?.sublabel).toContain('Application health checks working on 1 of 2 hosts');
  });
  it('(c) a rule for an OS with no host says so, like the rules list', () => {
    const { stages } = fitStages(yamlOf('process', 'os: linux\n'), { catalog: [entry('linux.process', 'P', { linux: counts({ agents: 0 }) })], agents: agents2 });
    expect(stages[0]).toMatchObject({ tone: 'bad', sublabel: 'No Linux host is enrolled, so this rule cannot fire yet.' });
  });
});

describe('(d) YAML that cannot be drawn', () => {
  it.each([
    ['', /editor is empty/],
    ['name: [unclosed\nseverity: low\ndetect:\n  match:\n    category: process\n', /Line 1 has an unclosed \[ or \{/],
    ['name: "oops\n', /Line 1 has an unclosed quote/],
    ['severity: low\nname: x\n', /no detect: section/],
    ['severity: low\ndetect:\n  note: x\n', /no condition yet/],
  ])('%j', (y, re) => {
    expect(yamlProblem(y)).toMatch(re);
    const r = fitStages(y, {});
    expect(r.stages).toEqual([]);
    expect(r.problem).toMatch(re);
  });
  it('is quiet for every template and for brackets inside quotes', () => {
    for (const t of RULE_TEMPLATES) expect(yamlProblem(t.yaml)).toBeNull();
    expect(yamlProblem('severity: low\ntitle: "a [ b"\ndetect:\n  match:\n    category: x\n')).toBeNull();
  });
});

describe('(e) notification channel health', () => {
  const ch = (o: object) => ({ id: 'c1', name: 'e2e webhook', kind: 'webhook', enabled: true, config: {}, last_test_at: null, last_test_ok: null, last_test_detail: '', last_sent_at: null, last_delivery_status: null, created_at: '', updated_at: '', ...o }) as never;
  const pol = policy({ channel_ids: ['c1'], name: 'All' });
  it('flags a channel that fails', () => {
    expect(failingChannels([pol], [ch({ last_test_ok: false })])).toEqual({ names: ['e2e webhook'], allFail: true });
    expect(failingChannels([pol], [ch({ enabled: false })]).allFail).toBe(true);
    expect(failingChannels([pol], [ch({ last_delivery_status: 'failed' })]).allFail).toBe(true);
    expect(failingChannels([pol], [ch({})])).toEqual({ names: [], allFail: false });
    expect(failingChannels([pol], []).allFail).toBe(false);
  });
  it('turns the Then stage to a warning naming the channel', () => {
    const y = tpl('process-started');
    const bad = fitStages(y, { policies: [pol], channels: [ch({ last_test_ok: false })] }).stages[3];
    expect(bad).toMatchObject({ tone: 'warn', value: '1 policy would tell someone, but its channel “e2e webhook” is failing' });
    expect(fitStages(y, { policies: [pol], channels: [ch({})] }).stages[3]).toMatchObject({ tone: 'ok' });
  });
});

describe('(6) a source on a silent host', () => {
  const NOW = Date.parse('2026-12-20T12:00:00Z');
  const cat = [entry('windows.process', 'Process monitor', { windows: counts({ agents: 1, working: 1 }) })];
  const y = 'severity: low\nos: windows\ndetect:\n  match:\n    category: process\n    action: x\n';
  it('says it was working when the host last reported, and warns', () => {
    const silent = { ...agent('w1', 'windows'), online: false, last_seen_at: '2026-12-19T18:00:00Z' } as Agent;
    const st = fitStages(y, { catalog: cat, agents: [silent], now: NOW }).stages[0];
    expect(st?.sublabel).toBe('process events: Process monitor was working when the host last reported (18 hours ago) · the host is not reporting (18 hours ago), so the rule cannot fire now');
    expect(st?.tone).toBe('warn');
  });
  it('leaves a reporting host alone', () => {
    const st = fitStages(y, { catalog: cat, agents: [agent('w1', 'windows')], now: NOW }).stages[0];
    expect(st?.sublabel).toBe('process events: Process monitor working on 1 of 1 host');
    expect(st?.tone).toBe('ok');
  });
});
