import { describe, expect, it } from 'vitest';
import type { EventRow } from '../../api/types';
import { ancestryOf, ancestryTreeNodes, buildProcessGraph, findProcNode, hostTreeNodes } from './processTree';

let seq = 0;
function start(p: { host?: string; pid: number; ppid?: number; name: string; parent?: string; ts: string; start?: string; action?: string; noData?: boolean }): EventRow {
  const id = `ev-${++seq}`;
  return {
    id,
    ts: p.ts,
    agent_id: 'a',
    system_id: 's',
    os: 'linux',
    host: p.host ?? 'web-01',
    module: 'linux.process',
    category: 'process',
    action: p.action ?? 'process_start',
    outcome: 'success',
    severity: 'info',
    message: `${p.name} started`,
    process_name: p.name,
    process_pid: p.pid,
    data: p.noData
      ? undefined
      : {
          id,
          ts: p.ts,
          observed_at: p.ts,
          os: 'linux',
          host: p.host ?? 'web-01',
          module: 'linux.process',
          category: 'process',
          action: p.action ?? 'process_start',
          outcome: 'success',
          severity: 'info',
          message: '',
          process: { pid: p.pid, ppid: p.ppid, name: p.name, parent_name: p.parent, start_time: p.start },
        },
  };
}

const T = (s: string) => `2026-12-17T10:${s}Z`;

describe('buildProcessGraph', () => {
  it('nests children under their parent, per host, and hangs orphans under a "parent not in view" node', () => {
    const sshd = start({ pid: 100, ppid: 1, name: 'sshd', parent: 'systemd', ts: T('00:00') });
    const bash = start({ pid: 200, ppid: 100, name: 'bash', parent: 'sshd', ts: T('00:10') });
    const curl = start({ pid: 300, ppid: 200, name: 'curl', parent: 'bash', ts: T('00:20') });
    const other = start({ host: 'db-01', pid: 100, ppid: 1, name: 'cron', parent: 'systemd', ts: T('00:05') });
    const g = buildProcessGraph([curl, bash, sshd, other]); // list order is newest first: order must not matter
    expect(g.hosts.map((h) => [h.host, h.count, h.orphans])).toEqual([
      ['web-01', 3, 1],
      ['db-01', 1, 1],
    ]);
    const web = g.hosts[0]!;
    const nodes = hostTreeNodes(g, web);
    expect(nodes).toHaveLength(1);
    expect(nodes[0]!.label).toBe('parent not in view (systemd)');
    expect(nodes[0]!.children?.[0]?.label).toBe('sshd');
    expect(nodes[0]!.tone).toBeUndefined(); // a placeholder carries no state: screen readers would read "State: Off."
    expect(nodes[0]!.children?.[0]?.children?.[0]?.label).toBe('bash');
    expect(nodes[0]!.children?.[0]?.children?.[0]?.children?.[0]?.label).toBe('curl');
    // the same pid on another host is another process
    expect(hostTreeNodes(g, g.hosts[1]!)[0]!.children?.[0]?.label).toBe('cron');
  });

  it('does not let a reused pid steal the children of its earlier owner', () => {
    const first = start({ pid: 500, ppid: 1, name: 'worker-a', parent: 'init', ts: T('00:00') });
    const childOfFirst = start({ pid: 501, ppid: 500, name: 'child-a', parent: 'worker-a', ts: T('00:30') });
    const reused = start({ pid: 500, ppid: 1, name: 'worker-b', parent: 'init', ts: T('10:00') }); // same pid, much later
    const childOfReused = start({ pid: 502, ppid: 500, name: 'child-b', parent: 'worker-b', ts: T('10:30') });
    const g = buildProcessGraph([childOfReused, reused, childOfFirst, first]);
    const a = g.nodes.get(first.id)!;
    const b = g.nodes.get(reused.id)!;
    expect(a.children).toEqual([childOfFirst.id]);
    expect(b.children).toEqual([childOfReused.id]);
  });

  it('uses process.start_time rather than the event time when it is present', () => {
    // the parent event arrived late (ts after the child's) but the process started first
    const parent = start({ pid: 10, ppid: 1, name: 'p', ts: T('05:00'), start: T('00:00') });
    const child = start({ pid: 11, ppid: 10, name: 'c', ts: T('01:00') });
    const g = buildProcessGraph([child, parent]);
    expect(g.nodes.get(child.id)?.parent).toBe(parent.id);
  });

  it('breaks cycles in bad data instead of looping', () => {
    const a = start({ pid: 1000, ppid: 2000, name: 'a', ts: T('00:00') });
    const b = start({ pid: 2000, ppid: 1000, name: 'b', ts: T('00:00') }); // same instant: each could be the other's parent
    const self = start({ pid: 3000, ppid: 3000, name: 'self', ts: T('00:00') });
    const g = buildProcessGraph([a, b, self]);
    const web = g.hosts[0]!;
    const nodes = hostTreeNodes(g, web); // terminates
    const flat: string[] = [];
    const walk = (ns: typeof nodes) => ns.forEach((n) => (flat.push(n.id), walk([...(n.children ?? [])])));
    walk(nodes);
    expect(new Set(flat).size).toBe(flat.length); // no node appears twice
    expect(flat).toEqual(expect.arrayContaining([a.id, b.id, self.id]));
    expect([...g.nodes.values()].some((n) => n.cycleCut)).toBe(true);
  });

  it('cuts the link that closes the loop, not the branch that leads into it', () => {
    const a = start({ pid: 1, ppid: 2, name: 'a', ts: T('00:00') });
    const b = start({ pid: 2, ppid: 1, name: 'b', ts: T('00:00') });
    const tail = start({ pid: 9, ppid: 1, name: 'tail', ts: T('00:05') }); // child of the loop
    const g = buildProcessGraph([tail, a, b]);
    expect(g.nodes.get(tail.id)?.parent).not.toBeNull();
    expect(g.nodes.get(tail.id)?.cycleCut).toBe(false);
  });

  it('counts process starts without a pid and ignores other actions', () => {
    const noPid = start({ pid: 1, name: 'x', ts: T('00:00') });
    noPid.process_pid = null;
    noPid.data = undefined;
    const stop = start({ pid: 2, name: 'y', ts: T('00:01'), action: 'process_stop' });
    const g = buildProcessGraph([noPid, stop]);
    expect(g.skipped).toBe(1);
    expect(g.nodes.size).toBe(0);
  });

  it('puts a process without a ppid (list rows without `data`) at the root, not under an invented parent', () => {
    const r = start({ pid: 7, name: 'lone', ts: T('00:00'), noData: true });
    const g = buildProcessGraph([r]);
    const n = g.nodes.get(r.id)!;
    expect(n.parent).toBeNull();
    expect(g.hosts[0]!.orphans).toBe(0);
  });

  it('marks a process that has a detection (badge + tone) and links real nodes only', () => {
    const p = start({ pid: 20, ppid: 1, name: 'powershell.exe', parent: 'winword.exe', ts: T('00:00') });
    const g = buildProcessGraph([p]);
    const nodes = hostTreeNodes(g, g.hosts[0]!, { detections: new Map([[p.id, 2]]), href: (id) => `/processes?event=${id}` });
    const virt = nodes[0]!;
    expect(virt.to).toBeUndefined();
    const real = virt.children![0]!;
    expect(real.badge).toBe('2 detections');
    expect(real.tone).toBe('warn');
    expect(real.to).toBe(`/processes?event=${p.id}`);
  });
});

describe('ancestry', () => {
  it('gives parent chain, the process and its direct children', () => {
    const root = start({ pid: 1, ppid: 0, name: 'init', ts: T('00:00') });
    const sh = start({ pid: 20, ppid: 1, name: 'sh', ts: T('00:10') });
    const py = start({ pid: 30, ppid: 20, name: 'python', ts: T('00:20') });
    const c1 = start({ pid: 40, ppid: 30, name: 'curl', ts: T('00:30') });
    const c2 = start({ pid: 41, ppid: 30, name: 'wget', ts: T('00:31') });
    const gc = start({ pid: 50, ppid: 40, name: 'grandchild', ts: T('00:40') });
    const g = buildProcessGraph([root, sh, py, c1, c2, gc]);
    const a = ancestryOf(g, findProcNode(g, py)!);
    expect(a.chain.map((n) => n.name)).toEqual(['pid 0', 'init', 'sh']);
    expect(a.chain[0]!.virtual).toBe(true);
    expect(a.children.map((n) => n.name)).toEqual(['curl', 'wget']);
    const tree = ancestryTreeNodes(a);
    let n = tree[0]!;
    const labels: string[] = [];
    while (n) {
      labels.push(n.label);
      if (n.highlight) break;
      n = n.children![0]!;
    }
    expect(labels.slice(-3)).toEqual(['init', 'sh', 'python']);
    expect(n.children?.map((c) => c.label)).toEqual(['curl', 'wget']); // no grandchildren
  });

  it('finds the process of a stop event through its pid', () => {
    const p = start({ pid: 77, ppid: 1, name: 'job', ts: T('00:00') });
    const stop = start({ pid: 77, name: 'job', ts: T('00:05'), action: 'process_stop' });
    const g = buildProcessGraph([p]);
    expect(findProcNode(g, stop)?.id).toBe(p.id);
  });
});
