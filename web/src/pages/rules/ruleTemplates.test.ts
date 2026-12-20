import { describe, expect, it } from 'vitest';
import { RULE_FIELD_GROUPS, RULE_OPERATOR_GROUPS } from './ruleFieldReference';
import { REQUIRED_RULE_KEYS, RULE_TEMPLATE, RULE_TEMPLATES, topLevelKeys } from './ruleTemplates';
import { yamlStructureProblems } from './ruleYamlCheck';

/** `KNOWN_PATHS` of crates/ilios-detect/src/field.rs. */
const KNOWN_FIELDS: Record<string, string[]> = {
  '': ['id', 'ts', 'observed_at', 'agent_id', 'system_id', 'os', 'host', 'module', 'category', 'action', 'outcome', 'severity', 'message', 'tags', 'raw'],
  actor: ['user', 'domain', 'id', 'effective_id', 'session'],
  process: ['pid', 'ppid', 'name', 'exe', 'cmdline', 'cwd', 'user', 'parent_name', 'parent_exe', 'parent_cmdline', 'sha256', 'integrity', 'elevated', 'start_time', 'exit_code', 'container_id'],
  file: ['path', 'old_path', 'size', 'sha256', 'old_sha256', 'owner', 'mode', 'old_mode', 'executable', 'mtime'],
  network: ['direction', 'protocol', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'dst_host', 'bytes_sent', 'bytes_received', 'dns_query', 'dns_answers', 'state', 'interface'],
  auth: ['user', 'domain', 'method', 'service', 'logon_type', 'src_ip', 'src_port', 'src_host', 'reason', 'target_user', 'command'],
  service: ['name', 'display_name', 'state', 'previous_state', 'start_type', 'exe', 'account', 'pid'],
  registry: ['key', 'value_name', 'value_type', 'value_data', 'old_value_data'],
  source: ['kind', 'name', 'provider', 'code', 'record_id'],
};
/** `Op::ALL` + aliases, transforms and the `cs` flag (cond.rs, rule.rs `parse_field_key`). */
const MODIFIERS = new Set([
  'equals', 'in', 'contains', 'contains_any', 'contains_all', 'startswith', 'endswith', 'regex', 'glob', 'cidr', 'gt', 'gte', 'lt', 'lte', 'exists',
  'len', 'entropy', 'basename', 'cs',
]);
const STRUCTURE_KEYS = new Set(['detect', 'match', 'threshold', 'sequence', 'absence', 'where', 'group_by', 'count', 'window', 'distinct', 'cooldown', 'across_hosts', 'by', 'steps', 'name', 'trigger', 'expected', 'within', 'any', 'all', 'not']);

function isKnownField(path: string): boolean {
  if (path.startsWith('fields.')) return true;
  const [section, name] = path.includes('.') ? [path.slice(0, path.indexOf('.')), path.slice(path.indexOf('.') + 1)] : ['', path];
  return (KNOWN_FIELDS[section] ?? []).includes(name);
}

function detectBlock(yaml: string): string {
  const a = yaml.indexOf('\ndetect:\n');
  const b = yaml.indexOf('\ntests:\n');
  return yaml.slice(a, b);
}

describe('rule templates', () => {
  it('offers six templates, the first one is the starting point of a new rule', () => {
    expect(RULE_TEMPLATES).toHaveLength(6);
    expect(RULE_TEMPLATE).toBe(RULE_TEMPLATES[0]?.yaml);
    expect(new Set(RULE_TEMPLATES.map((t) => t.id)).size).toBe(6);
    expect(new Set(RULE_TEMPLATES.map((t) => /^ {2}(match|threshold|sequence|absence):/m.exec(t.yaml)?.[1]))).toEqual(new Set(['match', 'threshold', 'sequence', 'absence']));
  });

  for (const t of RULE_TEMPLATES) {
    describe(t.name, () => {
      it('has a name and a one-sentence hint', () => {
        expect(t.name.length).toBeGreaterThan(5);
        expect(t.when).toMatch(/\.$/);
        expect(t.when.split('. ').length).toBe(1);
      });

      it('is well-formed YAML with the required top-level keys, exactly one detect kind and tests', () => {
        expect(yamlStructureProblems(t.yaml)).toEqual([]);
        const keys = topLevelKeys(t.yaml);
        for (const k of REQUIRED_RULE_KEYS) expect(keys).toContain(k);
        expect(keys).toContain('tests');
        expect(new Set(keys).size).toBe(keys.length);
        const kinds = [...detectBlock(t.yaml).matchAll(/^ {2}(match|threshold|sequence|absence):/gm)];
        expect(kinds).toHaveLength(1);
        expect(t.yaml).toMatch(/^id: [a-z0-9][a-z0-9._-]*$/m);
        expect(t.yaml).toMatch(/^severity: (info|low|medium|high|critical)$/m);
        expect(t.yaml).toMatch(/^category: [a-z_]+$/m);
        expect(/^ {4}expect: \d+$/m.test(t.yaml)).toBe(true);
      });

      it('has a passing and a failing embedded test case', () => {
        const expects = [...t.yaml.matchAll(/^ {4}expect: (\d+)$/gm)].map((m) => Number(m[1]));
        expect(expects.some((n) => n >= 1)).toBe(true);
        expect(expects).toContain(0);
      });

      it('uses only known fields, operators and keys in the detect block', () => {
        const block = detectBlock(t.yaml);
        const re = /^\s*(?:- )?([a-z][a-z_.]*)((?:\|[a-z_]+)*):/gm;
        for (const m of block.matchAll(re)) {
          const base = m[1] as string;
          const mods = (m[2] ?? '').split('|').filter(Boolean);
          if (!STRUCTURE_KEYS.has(base)) expect(isKnownField(base), `unknown field ${base}`).toBe(true);
          for (const mod of mods) expect(MODIFIERS.has(mod), `unknown modifier ${mod}`).toBe(true);
        }
        for (const m of t.yaml.matchAll(/(?:group_by|by|distinct): \[?([a-z_.,\s]+)\]?$/gm)) {
          for (const f of (m[1] as string).split(',').map((x) => x.trim()).filter(Boolean)) expect(isKnownField(f), `unknown field ${f}`).toBe(true);
        }
        for (const m of t.yaml.matchAll(/\{\{\s*([a-z_.]+)\s*\}\}/g)) {
          const name = m[1] as string;
          const ctx = ['count', 'threshold', 'window', 'distinct_field', 'distinct_count', 'distinct_sample', 'group', 'first_ts', 'last_ts', 'steps', 'within', 'rule.id', 'rule.name'];
          expect(ctx.includes(name) || isKnownField(name), `unknown placeholder ${name}`).toBe(true);
        }
      });

      it('does not mention internal source paths', () => {
        expect(t.yaml).not.toMatch(/crates\/|ilios-detect/);
      });
    });
  }
});

describe('field reference', () => {
  it('lists only fields that exist in the rule language', () => {
    for (const g of RULE_FIELD_GROUPS) {
      for (const f of g.fields) {
        expect(isKnownField(f.path.replace('<key>', 'x')), `unknown field ${f.path}`).toBe(true);
        expect(f.help.length).toBeGreaterThan(5);
      }
    }
  });

  it('lists every operator, the transforms and the case flag of the language', () => {
    const tokens = RULE_OPERATOR_GROUPS.flatMap((g) => g.items.map((i) => i.token));
    for (const m of MODIFIERS) expect(tokens).toContain(`|${m}`);
    for (const c of ['any:', 'all:', 'not:']) expect(tokens).toContain(c);
  });
});
