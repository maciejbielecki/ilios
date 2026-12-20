import { describe, expect, it } from 'vitest';
import { fx } from '../../test/fixtures/events';
import type { IliosEvent } from '../../api/types';
import { ruleYamlFromEvent, yamlScalar } from './ruleFromEvent';
import { REQUIRED_RULE_KEYS, topLevelKeys } from './ruleTemplates';
import { yamlStructureProblems } from './ruleYamlCheck';

function check(yaml: string) {
  expect(yamlStructureProblems(yaml)).toEqual([]);
  const keys = topLevelKeys(yaml);
  for (const k of [...REQUIRED_RULE_KEYS, 'tests']) expect(keys).toContain(k);
}

describe('ruleYamlFromEvent', () => {
  it('drafts a match rule from a process event with its stable fields and a test case', () => {
    const y = ruleYamlFromEvent(fx.eventProcess);
    check(y);
    expect(y.split('\n')[0]).toMatch(/^# Drafted from an event\. Adjust it/);
    expect(y).toContain('category: process\n    action: process_start');
    expect(y).toContain('process.name|basename: powershell.exe');
    expect(y).toContain('os: windows');
    expect(y).toMatch(/^id: custom-process-process-start-powershell-exe$/m);
    expect(y).toContain('# process.parent_name|basename: winword.exe');
    // test events: the original matches, a variation does not
    expect(y).toContain('expect: 1');
    expect(y).toContain('{category: process, action: process_start, process: {name: powershell.exe}}');
    expect(y).toContain('expect: 0');
    expect(y).toContain('process: {name: other-powershell.exe}');
  });

  it('never uses volatile fields', () => {
    const y = ruleYamlFromEvent(fx.eventProcess);
    for (const volatile of ['4812', '3320', '2026-12-17', '0194b0a1', '00000000-0000-4000', 'pid', 'observed_at', 'agent_id', 'CORP']) {
      expect(y, volatile).not.toContain(volatile);
    }
    expect(y).not.toMatch(/^\s*ts:/m);
  });

  it('uses the file path for file events', () => {
    const y = ruleYamlFromEvent(fx.eventFile);
    check(y);
    expect(y).toContain('file.path: /etc/sudoers.d/99-backdoor');
    expect(y).toContain('os: linux');
    expect(y).toContain('severity: high');
    expect(y).not.toContain('120');
  });

  it('uses the destination, never the source port, for network events', () => {
    const ev: IliosEvent = {
      ...fx.eventFile,
      category: 'network',
      action: 'connection_open',
      file: undefined,
      network: { direction: 'outbound', protocol: 'tcp', src_ip: '10.0.0.5', src_port: 51234, dst_ip: '203.0.113.9', dst_port: 4444 },
    };
    const y = ruleYamlFromEvent(ev);
    check(y);
    expect(y).toContain('network.dst_ip: 203.0.113.9');
    expect(y).toContain('network.dst_port: 4444');
    expect(y).not.toContain('51234');
    expect(y).not.toContain('10.0.0.5');
    expect(y).toContain('network: {dst_ip: other-203.0.113.9, dst_port: 4444}');
  });

  it('falls back to category and action when nothing identifying is available', () => {
    const y = ruleYamlFromEvent(fx.eventMinimal);
    check(y);
    expect(y).toContain('category: agent\n    action: agent_stop');
    expect(y).toContain('action: agent_stop_other');
    expect(y).toContain('severity: info');
  });

  it('quotes values that are not safe as plain YAML', () => {
    const ev: IliosEvent = { ...fx.eventProcess, process: { name: 'my tool: v2.exe' } };
    const y = ruleYamlFromEvent(ev);
    check(y);
    expect(y).toContain('process.name|basename: "my tool: v2.exe"');
    expect(yamlScalar('true')).toBe('"true"');
    expect(yamlScalar('123')).toBe('"123"');
    expect(yamlScalar('/etc/passwd')).toBe('/etc/passwd');
    expect(yamlScalar(443)).toBe('443');
  });

  it('keeps a failure outcome as a condition', () => {
    const y = ruleYamlFromEvent({ ...fx.eventMinimal, category: 'authentication', action: 'login_failed', outcome: 'failure', auth: { service: 'sshd', user: 'root' } });
    check(y);
    expect(y).toContain('    outcome: failure');
    expect(y).toContain('auth.service: sshd');
    expect(y).not.toContain('root');
  });
});
