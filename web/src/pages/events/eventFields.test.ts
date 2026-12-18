import { describe, expect, it } from 'vitest';
import type { EventRow } from '../../api/types';
import {
  appCheckState,
  basename,
  dbStatementClass,
  fieldValue,
  fileChange,
  fullEvent,
  mergeNewRows,
  newestTs,
  rangeMs,
  rowFile,
  rowNetwork,
  rowProcess,
  rowSeverity,
  rowUser,
  sourceLabel,
  VIEW_CATEGORIES,
} from './eventFields';

function row(over: Partial<EventRow> = {}): EventRow {
  return {
    id: 'e1',
    ts: '2026-12-01T10:00:00Z',
    agent_id: 'a1',
    system_id: 's1',
    os: 'linux',
    host: 'web-01',
    module: 'linux.procfs',
    category: 'process',
    action: 'process_start',
    outcome: 'success',
    severity: 'info',
    message: 'bash started',
    ...over,
  };
}

describe('eventFields', () => {
  it('maps views to category lists without metric/inventory', () => {
    expect(VIEW_CATEGORIES.processes).toBe('process');
    expect(VIEW_CATEGORIES.logs.split(',')).toContain('kernel');
    expect(VIEW_CATEGORIES.logs).not.toMatch(/metric|inventory/);
  });

  it('prefers the full event over projected columns', () => {
    const r = row({
      process_name: 'proj',
      process_pid: 1,
      data: {
        ...fullEvent(row()),
        process: { name: 'bash', pid: 42, ppid: 7, parent_name: 'sshd', cmdline: 'bash -c id', user: 'root' },
      },
    });
    expect(rowProcess(r)).toEqual({ name: 'bash', pid: 42, parent: 'sshd', ppid: 7, cmdline: 'bash -c id', user: 'root' });
  });

  it('falls back to projected columns when data is missing', () => {
    const r = row({ process_name: 'nginx', process_pid: 99, actor_user: 'www', src_ip: '10.0.0.1', dst_ip: '1.1.1.1', dst_port: 443, file_path: '/etc/passwd' });
    expect(rowProcess(r).name).toBe('nginx');
    expect(rowProcess(r).pid).toBe(99);
    expect(rowUser(r)).toBe('www');
    expect(rowNetwork(r)).toMatchObject({ src: '10.0.0.1', dst: '1.1.1.1', dstPort: 443 });
    expect(rowFile(r).path).toBe('/etc/passwd');
    const ev = fullEvent(r);
    expect(ev.process?.name).toBe('nginx');
    expect(ev.network?.dst_port).toBe(443);
  });

  it('derives process name from exe path', () => {
    const r = row({ data: { ...fullEvent(row()), process: { exe: 'C:\\Windows\\System32\\cmd.exe' } } });
    expect(rowProcess(r).name).toBe('cmd.exe');
    expect(basename('/usr/bin/ssh')).toBe('ssh');
  });

  it('normalizes numeric severity', () => {
    expect(rowSeverity(row({ severity: 3 }))).toBe('high');
    expect(rowSeverity(row({ severity: 'critical' }))).toBe('critical');
  });

  it('classifies file, database and application events', () => {
    expect(fileChange('file_permission_change')).toBe('permission change');
    expect(dbStatementClass(row({ action: 'db_schema_change' }))).toBe('schema change');
    const withField = row({ action: 'db_query', data: { ...fullEvent(row()), action: 'db_query', fields: { Statement_Class: 'SELECT' } } });
    expect(dbStatementClass(withField)).toBe('SELECT');
    expect(fieldValue(withField, 'statement_class')).toBe('SELECT');
    expect(appCheckState(row({ action: 'health_failed' }))).toBe('failed');
    expect(appCheckState(row({ action: 'health_ok' }))).toBe('ok');
    expect(appCheckState(row({ action: 'other', outcome: 'failure' }))).toBe('failed');
  });

  it('formats the native source', () => {
    const r = row({ data: { ...fullEvent(row()), source: { kind: 'eventlog', name: 'Security', code: '4625' } } });
    expect(sourceLabel(r)).toBe('eventlog/Security#4625');
    expect(sourceLabel(row())).toBeNull();
  });

  it('parses ranges', () => {
    expect(rangeMs('15m')).toBe(900_000);
    expect(rangeMs('24h')).toBe(86_400_000);
    expect(rangeMs('7d')).toBe(604_800_000);
    expect(rangeMs('bogus')).toBeNull();
  });

  it('merges live rows without duplicates and caps the buffer', () => {
    const existing = [row({ id: 'b' }), row({ id: 'a' })];
    const incoming = [row({ id: 'c' }), row({ id: 'c' }), row({ id: 'b' })];
    const { rows, added } = mergeNewRows(incoming, existing, 3);
    expect(rows.map((r) => r.id)).toEqual(['c', 'b', 'a']);
    expect(added).toEqual(['c']);
    expect(mergeNewRows(incoming, existing, 2).rows.map((r) => r.id)).toEqual(['c', 'b']);
  });

  it('finds the newest timestamp', () => {
    expect(newestTs([row({ ts: '2026-01-01T00:00:00Z' }), row({ ts: '2026-02-01T00:00:00Z' })])).toBe('2026-02-01T00:00:00Z');
    expect(newestTs([])).toBeNull();
  });
});
