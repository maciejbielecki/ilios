// Draft a match rule from one event ("Create rule from this event"). Pure: the
// editor shows the result and the user adjusts it. Only stable, identifying
// fields are used (category, action, process name, file path, destination ...);
// volatile ones (pid, timestamps, ids, ports of the source) never are.

import type { IliosEvent } from '../../api/types';

/** YAML scalar: plain when it is obviously safe, otherwise a double-quoted (JSON-compatible) string. */
export function yamlScalar(v: string | number | boolean): string {
  if (typeof v !== 'string') return String(v);
  const plain = /^[A-Za-z0-9_./][A-Za-z0-9_./-]*$/.test(v) && !/^(true|false|null|yes|no|on|off|~)$/i.test(v) && !/^[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)(e[-+]?[0-9]+)?$/i.test(v);
  return plain ? v : JSON.stringify(v);
}

/** Incident category (ATT&CK-style tactic) suggested for an event category; the user can change it. */
const RULE_CATEGORY: Record<string, string> = {
  process: 'execution',
  authentication: 'credential_access',
  account: 'persistence',
  service: 'persistence',
  scheduled_task: 'persistence',
  registry: 'persistence',
  file: 'persistence',
  network: 'command_and_control',
  malware: 'execution',
  configuration: 'defense_evasion',
  log: 'defense_evasion',
  kernel: 'defense_evasion',
};

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

interface Cond {
  /** Rule key, e.g. `process.name|basename`. */
  key: string;
  value: string | number;
  /** Where the value lives in an event (for the test events). */
  section: string;
  field: string;
}

function slug(s: string, max: number): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, max)
    .replace(/-+$/g, '');
}

function basename(p: string): string {
  const parts = p.split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

/** Stable conditions per event category, most specific first (`primary` is the one the negative test changes). */
function stableConditions(ev: IliosEvent): { conds: Cond[]; optional: string[] } {
  const conds: Cond[] = [];
  const optional: string[] = [];
  const p = ev.process;
  const f = ev.file;
  const n = ev.network;
  const a = ev.auth;
  const add = (key: string, value: string | number | undefined, section: string, field: string) => {
    if (value !== undefined && value !== null && value !== '') conds.push({ key, value, section, field });
  };
  switch (ev.category) {
    case 'process': {
      const name = p?.name ?? (p?.exe ? basename(p.exe) : undefined);
      add('process.name|basename', name, 'process', 'name');
      const parent = p?.parent_name ?? (p?.parent_exe ? basename(p.parent_exe) : undefined);
      if (parent) optional.push(`process.parent_name|basename: ${yamlScalar(parent)}`);
      if (p?.cmdline) optional.push(`process.cmdline|contains: ${yamlScalar(p.cmdline.slice(0, 80))}`);
      break;
    }
    case 'file':
      add('file.path', f?.path, 'file', 'path');
      break;
    case 'network':
      if (n?.dns_query) add('network.dns_query', n.dns_query, 'network', 'dns_query');
      else if (n?.dst_host) add('network.dst_host', n.dst_host, 'network', 'dst_host');
      else add('network.dst_ip', n?.dst_ip, 'network', 'dst_ip');
      add('network.dst_port', n?.dst_port, 'network', 'dst_port');
      break;
    case 'authentication':
    case 'account':
      add('auth.service', a?.service, 'auth', 'service');
      add('auth.method', a?.method, 'auth', 'method');
      break;
    case 'service':
      add('service.name', ev.service?.name, 'service', 'name');
      break;
    case 'registry':
      add('registry.key', ev.registry?.key, 'registry', 'key');
      break;
    default:
      break;
  }
  return { conds, optional };
}

function flowEvent(ev: IliosEvent, conds: readonly Cond[], overridePrimary?: string | number): string {
  const parts: string[] = [`category: ${yamlScalar(ev.category)}`, `action: ${yamlScalar(ev.action)}`];
  if (ev.outcome === 'failure') parts.push('outcome: failure');
  const sections = new Map<string, string[]>();
  conds.forEach((c, i) => {
    const v = i === 0 && overridePrimary !== undefined ? overridePrimary : c.value;
    const list = sections.get(c.section) ?? [];
    list.push(`${c.field}: ${yamlScalar(v)}`);
    sections.set(c.section, list);
  });
  for (const [section, list] of sections) parts.push(`${section}: {${list.join(', ')}}`);
  return `{${parts.join(', ')}}`;
}

function differentValue(v: string | number): string | number {
  return typeof v === 'number' ? (v > 1 ? v - 1 : 2) : `other-${v}`.slice(0, 120);
}

/**
 * A complete rule (YAML) that matches `ev`: its category and action plus the
 * most specific stable fields, and two embedded tests (the event matches, a
 * variation does not). Starts with a comment asking the user to adjust it.
 */
export function ruleYamlFromEvent(ev: IliosEvent): string {
  const { conds, optional } = stableConditions(ev);
  const severity = SEVERITIES.includes(ev.severity) ? ev.severity : 'medium';
  const primary = conds[0];
  const idBase = ['custom', ev.category, ev.action, primary ? String(primary.value) : ''].filter(Boolean).join('-');
  const id = slug(idBase, 80) || 'custom-from-event';
  const actionText = ev.action.replace(/_/g, ' ');
  const name = `${actionText.charAt(0).toUpperCase()}${actionText.slice(1)}${primary ? `: ${primary.value}` : ''}`.slice(0, 120);
  const titleValue = primary ? `{{${primary.section}.${primary.field}}}` : '{{message}}';
  const lines: string[] = [
    '# Drafted from an event. Adjust it before you save: keep only the conditions that',
    '# identify what you want to catch, and check the tests at the bottom still make sense.',
    `id: ${id}`,
    `name: ${yamlScalar(name)}`,
    `description: ${yamlScalar(`Matches ${ev.category} events with the action ${ev.action}${primary ? ` and ${primary.field} ${primary.value}` : ''}.`)}`,
    `severity: ${severity}`,
    `category: ${RULE_CATEGORY[ev.category] ?? (slug(ev.category, 40).replace(/-/g, '_') || 'custom')}`,
    `os: ${ev.os}`,
    `title: ${JSON.stringify(`${actionText.charAt(0).toUpperCase()}${actionText.slice(1)}: ${titleValue} on {{host}}`)}`,
    'summary: "{{message}}"',
    'mitre: []',
    'tags: []',
    'enabled: true',
    'detect:',
    '  match:',
    `    category: ${yamlScalar(ev.category)}`,
    `    action: ${yamlScalar(ev.action)}`,
  ];
  if (ev.outcome === 'failure') lines.push('    outcome: failure');
  for (const c of conds) lines.push(`    ${c.key}: ${yamlScalar(c.value)}`);
  if (optional.length) {
    lines.push('    # Narrow the rule further, if it is too broad:');
    for (const o of optional) lines.push(`    # ${o}`);
  }
  lines.push('tests:', '  - name: matches the original event', '    expect: 1', '    events:', `      - ${flowEvent(ev, conds)}`);
  lines.push('  - name: ignores a different event', '    expect: 0', '    events:');
  if (primary) lines.push(`      - ${flowEvent(ev, conds, differentValue(primary.value))}`);
  else lines.push(`      - {category: ${yamlScalar(ev.category)}, action: ${yamlScalar(`${ev.action}_other`)}}`);
  return `${lines.join('\n')}\n`;
}
