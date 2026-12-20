import { describe, expect, it } from 'vitest';
import type { Detection, IliosEvent, IncidentEventRow } from '../../api/types';
import { incidentDetections, incidentEvents } from '../../test/fixtures/incidents';
import { type ProcTreeNode, basename, buildProcessTree, buildStory, evidenceWindow, MAX_PER_COLUMN, overflowSentence, truncate } from './storyModel';

let seq = 0;
function ev(data: Partial<IliosEvent>, extra: Partial<IncidentEventRow> = {}): IncidentEventRow {
  const id = `e${++seq}`;
  const full = { id, ts: `2026-12-17T19:0${seq % 10}:00Z`, observed_at: '', os: 'windows', host: 'WIN-1', module: 'm', category: 'process', action: 'process_start', outcome: 'unknown', severity: 'info', message: '', ...data } as IliosEvent;
  return {
    id, ts: full.ts, added_at: full.ts, agent_id: 'a1', system_id: 's1', os: 'windows', host: full.host, module: 'm', category: full.category, action: full.action,
    outcome: 'unknown', severity: 'info', message: '', data: full, ...extra,
  };
}
function det(rule: string, events: IncidentEventRow[], extra: Partial<Detection> = {}): Detection {
  return {
    id: `d-${rule}`, ts: '2026-12-17T19:05:00Z', rule_id: rule, rule_name: `Rule ${rule}`, source: 'rule', severity: 'high', confidence: 0.8, system_id: 's1', system_name: 'sys',
    agent_id: 'a1', agent_name: 'agent', host: 'WIN-1', group_key: 'g', title: 't', summary: '', event_ids: events.map((e) => e.id), context: {}, incident_id: null, incident_ref: null,
    suppressed: false, suppression_id: null, ...extra,
  };
}

const ps = ev({ process: { pid: 4242, ppid: 100, name: 'powershell.exe', parent_name: 'winword.exe', cmdline: 'powershell -enc AAAA' }, actor: { user: 'ola', domain: 'CORP' } });
const wr = ev({ category: 'file', action: 'file_create', process: { pid: 4242, name: 'powershell.exe' }, file: { path: 'C:\\Users\\ola\\AppData\\payload.dll' } });
const net = ev({ category: 'network', action: 'connect', process: { pid: 4242, name: 'powershell.exe' }, network: { dst_ip: '198.51.100.7', dst_port: 443, protocol: 'tcp' } });

describe('buildStory', () => {
  it('draws host and user → process → what it touched → the rule that fired, from the evidence', () => {
    const g = buildStory([ps, wr, net], [det('r1', [ps])])!;
    expect(g.columns).toEqual(['Where and who', 'What ran', 'What it touched', 'What noticed it']);
    const ids = g.nodes.map((n) => n.id);
    expect(ids).toEqual(expect.arrayContaining(['host:win-1', 'user:corp\\ola', 'process:powershell.exe', 'file:c:\\users\\ola\\appdata\\payload.dll', 'net:198.51.100.7:443', 'rule:r1']));
    const has = (from: string, to: string) => g.edges.some((e) => e.from === from && e.to === to);
    expect(has('host:win-1', 'process:powershell.exe')).toBe(true);
    expect(has('user:corp\\ola', 'process:powershell.exe')).toBe(true);
    expect(has('process:powershell.exe', 'net:198.51.100.7:443')).toBe(true);
    expect(has('process:powershell.exe', 'rule:r1')).toBe(true);
    const proc = g.nodes.find((n) => n.kind === 'process')!;
    expect(proc.value).toBe(3);
    expect(proc.tone).toBe('warn'); // a rule fired on it
    expect(g.nodes.find((n) => n.kind === 'rule')!.tone).toBe('bad'); // high severity
    expect(g.nodes.find((n) => n.kind === 'file')!.label).toBe('payload.dll');
  });

  it('links nodes to the events explorer, pinned to the time window of the evidence', () => {
    const win = evidenceWindow([ps, wr, net]);
    const g = buildStory([ps, wr, net], [det('r1', [ps])], win)!;
    const u = (kind: string) => new URL(g.nodes.find((n) => n.kind === kind)!.to!, 'http://x');
    expect(u('process').pathname).toBe('/processes');
    expect(u('process').searchParams.get('process')).toBe('powershell.exe');
    expect(u('process').searchParams.get('from')).toMatch(/^2026-12-17T/);
    expect(u('network').pathname).toBe('/network');
    expect(u('network').searchParams.get('ip')).toBe('198.51.100.7');
    expect(u('file').searchParams.get('path')).toContain('payload.dll');
    expect(u('host').searchParams.get('host')).toBe('WIN-1');
    expect(u('user').searchParams.get('user')).toBe('ola');
    expect(g.nodes.find((n) => n.kind === 'rule')!.to).toBe('/rules/r1');
  });

  it('shows nothing for a single event or for evidence without entities', () => {
    expect(buildStory([ps], [det('r1', [ps])])).toBeNull();
    expect(buildStory([], [])).toBeNull();
    const bare = [ev({ host: '', message: 'x' }, { host: null }), ev({ host: '', message: 'y' }, { host: null })];
    expect(buildStory(bare, [])).toBeNull();
  });

  it('ties a detection whose events are not in the evidence to its host', () => {
    const g = buildStory([ps, wr], [det('r9', ['missing'].map((id) => ({ id }) as IncidentEventRow))])!;
    expect(g.edges.some((e) => e.from === 'host:win-1' && e.to === 'rule:r9')).toBe(true);
  });

  it('caps each column at 8 nodes, keeps the ones a rule fired on, and counts the rest', () => {
    const many = Array.from({ length: 20 }, (_, i) => ev({ process: { pid: 1000 + i, name: `proc${String(i).padStart(2, '0')}.exe` } }));
    const last = many[19]!; // sorts last by name, but a rule fired on it
    const g = buildStory(many, [det('r1', [last])])!;
    const procs = g.nodes.filter((n) => n.kind === 'process');
    expect(procs).toHaveLength(MAX_PER_COLUMN);
    expect(procs.map((p) => p.label)).toContain('proc19.exe');
    expect(g.overflow).toEqual([{ column: 1, noun: 'processes', hidden: 12 }]);
    expect(overflowSentence(g.overflow)).toBe('and 12 more processes not drawn');
    expect(g.edges.every((e) => g.nodes.some((n) => n.id === e.from) && g.nodes.some((n) => n.id === e.to))).toBe(true);
  });

  it('builds a picture from the captured incident payloads', () => {
    const rows = [...incidentEvents.items, { ...incidentEvents.items[0]!, id: 'second', ts: '2026-12-17T19:09:00Z' }];
    const g = buildStory(rows, incidentDetections.items.slice(0, 2), evidenceWindow(rows));
    expect(g === null || g.nodes.every((n) => n.label.length > 0)).toBe(true);
  });
});

describe('buildProcessTree', () => {
  it('shows parent → child → child with the detected process highlighted and the command line truncated', () => {
    const long = `powershell ${'x'.repeat(300)}`;
    const a = ev({ process: { pid: 4242, ppid: 100, name: 'powershell.exe', parent_name: 'winword.exe', cmdline: long } });
    const b = ev({ process: { pid: 5000, ppid: 4242, name: 'whoami.exe', parent_name: 'powershell.exe', cmdline: 'whoami /all' } });
    const t = buildProcessTree([a, b], [det('r1', [a])])!;
    expect(t.roots).toHaveLength(1);
    const winword = t.roots[0]!;
    expect(winword.label).toBe('winword.exe');
    expect(winword.meta).toBe('pid 100');
    const pwsh = winword.children![0]!;
    expect(pwsh.highlight).toBe(true);
    expect(pwsh.badge).toBe('first detection');
    expect(pwsh.meta!.length).toBeLessThan(140);
    expect(pwsh.meta).toMatch(/…$/);
    expect(pwsh.children![0]!.label).toBe('whoami.exe');
    expect(pwsh.children![0]!.highlight).toBeUndefined();
    expect(t.shown).toBe(3);
  });

  it('highlights one process, the first a rule fired on; the other detected ones only carry a badge', () => {
    const a = ev({ process: { pid: 10, ppid: 1, name: 'a.exe', parent_name: 'p.exe' } });
    const b = ev({ process: { pid: 11, ppid: 10, name: 'b.exe', parent_name: 'a.exe' } });
    const c = ev({ process: { pid: 12, ppid: 10, name: 'c.exe', parent_name: 'a.exe' } });
    const t = buildProcessTree([a, b, c], [det('r1', [c]), det('r2', [b, a])])!;
    const all: ProcTreeNode[] = [];
    const walk = (n: ProcTreeNode) => (all.push(n), n.children?.forEach(walk));
    t.roots.forEach(walk);
    expect(all.filter((n) => n.highlight)).toHaveLength(1);
    expect(all.filter((n) => n.badge === 'detected')).toHaveLength(2);
  });

  it('does not draw an empty column and says what the evidence does not record', () => {
    const g = buildStory([ps, ev({ process: { pid: 7, name: 'x.exe' } })], [det('r1', [ps])])!;
    expect(g.columns).toEqual(['Where and who', 'What ran', 'What noticed it']);
    expect(g.omitted).toEqual(['files, connections or registry keys']);
    expect(Math.max(...g.nodes.map((n) => n.column))).toBe(2);
  });

  it('is null when no event says who started whom', () => {
    expect(buildProcessTree([ev({ process: { pid: 1, name: 'a.exe' } }), ev({ process: { pid: 2, name: 'b.exe' } })], [])).toBeNull();
    expect(buildProcessTree([wr, net].map((e) => ({ ...e, data: { ...e.data, process: undefined } })), [])).toBeNull();
  });

  it('survives a pid that is its own ancestor (pid reuse) and caps the roots', () => {
    const a = ev({ process: { pid: 10, ppid: 20, name: 'a.exe', parent_name: 'b.exe' } });
    const b = ev({ process: { pid: 20, ppid: 10, name: 'b.exe', parent_name: 'a.exe' } });
    expect(() => buildProcessTree([a, b], [])).not.toThrow();
    const many = Array.from({ length: 12 }, (_, i) => ev({ process: { pid: 100 + i, ppid: 1, name: `c${i}.exe`, parent_name: `p${i}.exe` } }));
    // 12 parents with one child each: only the first 6 trees are drawn
    const parentsDistinct = many.map((e, i) => ({ ...e, data: { ...e.data, process: { ...e.data.process!, ppid: 1000 + i } } }));
    const t = buildProcessTree(parentsDistinct, [])!;
    expect(t.roots).toHaveLength(6);
    expect(t.hidden).toBe(12);
  });
});

describe('helpers', () => {
  it('basename and truncate', () => {
    expect(basename('C:\\a\\b\\c.txt')).toBe('c.txt');
    expect(basename('/etc/passwd')).toBe('passwd');
    expect(basename('/var/log/')).toBe('log');
    expect(truncate('a   b', 10)).toBe('a b');
    expect(truncate('abcdef', 4)).toBe('abc…');
  });
});

describe('storyIntro', () => {
  it('follows the columns that are drawn', async () => {
    const { storyIntro } = await import('./storyModel');
    expect(storyIntro(['Where and who', 'What ran', 'What it touched', 'What noticed it'])).toMatch(/^Read it from left to right: where it happened, what ran, what that touched and which rule noticed it\./);
    const s = storyIntro(['Where and who', 'What ran', 'What noticed it']);
    expect(s).toMatch(/where it happened, what ran and which rule noticed it\./);
    expect(s).not.toMatch(/touched/);
  });
});
