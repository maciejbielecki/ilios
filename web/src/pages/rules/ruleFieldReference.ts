// Reference data for the rule editor side panel. The field paths come from
// `KNOWN_PATHS` in crates/ilios-detect/src/field.rs, the operators, transforms
// and flag from `Op`/`Transform`/`parse_field_key` in cond.rs and rule.rs.

import { t } from '../../i18n';

export interface RuleFieldInfo {
  path: string;
  help: string;
}

export interface RuleFieldGroup {
  title: string;
  fields: RuleFieldInfo[];
}

export const RULE_FIELD_GROUPS: readonly RuleFieldGroup[] = [
  {
    title: t('Every event'),
    fields: [
      { path: 'category', help: t('Kind of event: process, file, network, authentication, service, registry, database ...') },
      { path: 'action', help: t('What happened, e.g. process_start, file_modify, login_failed') },
      { path: 'outcome', help: t('success, failure or unknown') },
      { path: 'severity', help: t('Severity the collector assigned to the event') },
      { path: 'message', help: t('One-line human-readable summary') },
      { path: 'host', help: t('Name of the host the event came from') },
      { path: 'os', help: t('windows or linux') },
      { path: 'module', help: t('Collector module that produced the event, e.g. agent.fim') },
      { path: 'tags', help: t('Labels added by collectors, e.g. powershell or encoded_command') },
    ],
  },
  {
    title: t('Who did it (actor)'),
    fields: [
      { path: 'actor.user', help: t('User that performed the action') },
      { path: 'actor.domain', help: t('Domain of that user') },
    ],
  },
  {
    title: t('Process'),
    fields: [
      { path: 'process.name', help: t('Program name, e.g. powershell.exe (use |basename for a full path)') },
      { path: 'process.cmdline', help: t('Full command line') },
      { path: 'process.exe', help: t('Path of the executable') },
      { path: 'process.user', help: t('User the process runs as') },
      { path: 'process.parent_name', help: t('Name of the parent process') },
      { path: 'process.parent_cmdline', help: t('Command line of the parent process') },
      { path: 'process.sha256', help: t('SHA-256 of the executable') },
      { path: 'process.integrity', help: t('Windows integrity level') },
      { path: 'process.elevated', help: t('true when started with elevated rights') },
    ],
  },
  {
    title: t('File'),
    fields: [
      { path: 'file.path', help: t('Path of the file') },
      { path: 'file.old_path', help: t('Previous path (renames)') },
      { path: 'file.sha256', help: t('SHA-256 of the file content') },
      { path: 'file.owner', help: t('Owner of the file') },
      { path: 'file.mode', help: t('Permission bits, e.g. 0755') },
    ],
  },
  {
    title: t('Network'),
    fields: [
      { path: 'network.direction', help: t('inbound, outbound or listen') },
      { path: 'network.protocol', help: t('tcp, udp, icmp ...') },
      { path: 'network.src_ip', help: t('Source IP address') },
      { path: 'network.dst_ip', help: t('Destination IP address') },
      { path: 'network.dst_port', help: t('Destination port') },
      { path: 'network.dst_host', help: t('Destination host name') },
      { path: 'network.dns_query', help: t('Name that was looked up') },
    ],
  },
  {
    title: t('Authentication'),
    fields: [
      { path: 'auth.user', help: t('Account that tried to log in') },
      { path: 'auth.src_ip', help: t('Address the login came from') },
      { path: 'auth.service', help: t('Service used, e.g. sshd, sudo') },
      { path: 'auth.method', help: t('Method, e.g. password or publickey') },
      { path: 'auth.logon_type', help: t('Windows logon type (2 console, 3 network, 10 remote desktop ...)') },
      { path: 'auth.reason', help: t('Why a login failed') },
      { path: 'auth.target_user', help: t('Account that was switched to') },
    ],
  },
  {
    title: t('Services, registry and source'),
    fields: [
      { path: 'service.name', help: t('Service or unit name') },
      { path: 'service.state', help: t('Current state of the service') },
      { path: 'service.exe', help: t('Executable the service runs') },
      { path: 'registry.key', help: t('Registry key path (Windows)') },
      { path: 'registry.value_name', help: t('Registry value name') },
      { path: 'registry.value_data', help: t('Registry value data') },
      { path: 'source.kind', help: t('Where the record was read from, e.g. eventlog, journald') },
      { path: 'source.code', help: t('Native event code, e.g. 4625') },
    ],
  },
  {
    title: t('Collector specifics'),
    fields: [{ path: 'fields.<key>', help: t('Extra values a collector adds, e.g. fields.app or fields.EventID') }],
  },
];

export interface RuleOperatorInfo {
  /** Text copied to the clipboard / shown as the key suffix, e.g. `|contains`. */
  token: string;
  help: string;
}

export interface RuleOperatorGroup {
  title: string;
  items: RuleOperatorInfo[];
}

export const RULE_OPERATOR_GROUPS: readonly RuleOperatorGroup[] = [
  {
    title: t('Compare (write after the field, e.g. process.cmdline|contains: text)'),
    items: [
      { token: '|equals', help: t('Equal to the value. This is the default; a list means "any of these values" (|in)') },
      { token: '|in', help: t('Equal to any value of the list') },
      { token: '|contains', help: t('Contains the text') },
      { token: '|contains_any', help: t('Contains at least one of the listed texts') },
      { token: '|contains_all', help: t('Contains every listed text') },
      { token: '|startswith', help: t('Begins with the text') },
      { token: '|endswith', help: t('Ends with the text') },
      { token: '|regex', help: t('Matches a regular expression') },
      { token: '|glob', help: t('Matches a pattern where * is any text and ? one character') },
      { token: '|cidr', help: t('IP address lies in a network such as 10.0.0.0/8') },
      { token: '|gt', help: t('Greater than (numbers)') },
      { token: '|gte', help: t('Greater than or equal to') },
      { token: '|lt', help: t('Less than') },
      { token: '|lte', help: t('Less than or equal to') },
      { token: '|exists', help: t('The field is present (true) or absent (false)') },
    ],
  },
  {
    title: t('Transform the value first'),
    items: [
      { token: '|basename', help: t('Last part of a path: C:\\Windows\\cmd.exe becomes cmd.exe') },
      { token: '|len', help: t('Length of the text or list; compare with gt, lt, equals') },
      { token: '|entropy', help: t('How random the text looks (bits per character); compare with gt, lt') },
    ],
  },
  {
    title: t('Flag'),
    items: [{ token: '|cs', help: t('Case-sensitive. Without it text comparisons ignore upper and lower case') }],
  },
  {
    title: t('Combine conditions'),
    items: [
      { token: 'any:', help: t('A list of conditions where at least one must hold') },
      { token: 'all:', help: t('A list of conditions where every one must hold (several keys side by side already mean "all")') },
      { token: 'not:', help: t('The condition must not hold') },
    ],
  },
];
