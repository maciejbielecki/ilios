// Reference data for the rule editor side panel. The field paths come from
// `KNOWN_PATHS` in crates/ilios-detect/src/field.rs, the operators, transforms
// and flag from `Op`/`Transform`/`parse_field_key` in cond.rs and rule.rs.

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
    title: 'Every event',
    fields: [
      { path: 'category', help: 'Kind of event: process, file, network, authentication, service, registry, database ...' },
      { path: 'action', help: 'What happened, e.g. process_start, file_modify, login_failed' },
      { path: 'outcome', help: 'success, failure or unknown' },
      { path: 'severity', help: 'Severity the collector assigned to the event' },
      { path: 'message', help: 'One-line human-readable summary' },
      { path: 'host', help: 'Name of the host the event came from' },
      { path: 'os', help: 'windows or linux' },
      { path: 'module', help: 'Collector module that produced the event, e.g. agent.fim' },
      { path: 'tags', help: 'Labels added by collectors, e.g. powershell or encoded_command' },
    ],
  },
  {
    title: 'Who did it (actor)',
    fields: [
      { path: 'actor.user', help: 'User that performed the action' },
      { path: 'actor.domain', help: 'Domain of that user' },
    ],
  },
  {
    title: 'Process',
    fields: [
      { path: 'process.name', help: 'Program name, e.g. powershell.exe (use |basename for a full path)' },
      { path: 'process.cmdline', help: 'Full command line' },
      { path: 'process.exe', help: 'Path of the executable' },
      { path: 'process.user', help: 'User the process runs as' },
      { path: 'process.parent_name', help: 'Name of the parent process' },
      { path: 'process.parent_cmdline', help: 'Command line of the parent process' },
      { path: 'process.sha256', help: 'SHA-256 of the executable' },
      { path: 'process.integrity', help: 'Windows integrity level' },
      { path: 'process.elevated', help: 'true when started with elevated rights' },
    ],
  },
  {
    title: 'File',
    fields: [
      { path: 'file.path', help: 'Path of the file' },
      { path: 'file.old_path', help: 'Previous path (renames)' },
      { path: 'file.sha256', help: 'SHA-256 of the file content' },
      { path: 'file.owner', help: 'Owner of the file' },
      { path: 'file.mode', help: 'Permission bits, e.g. 0755' },
    ],
  },
  {
    title: 'Network',
    fields: [
      { path: 'network.direction', help: 'inbound, outbound or listen' },
      { path: 'network.protocol', help: 'tcp, udp, icmp ...' },
      { path: 'network.src_ip', help: 'Source IP address' },
      { path: 'network.dst_ip', help: 'Destination IP address' },
      { path: 'network.dst_port', help: 'Destination port' },
      { path: 'network.dst_host', help: 'Destination host name' },
      { path: 'network.dns_query', help: 'Name that was looked up' },
    ],
  },
  {
    title: 'Authentication',
    fields: [
      { path: 'auth.user', help: 'Account that tried to log in' },
      { path: 'auth.src_ip', help: 'Address the login came from' },
      { path: 'auth.service', help: 'Service used, e.g. sshd, sudo' },
      { path: 'auth.method', help: 'Method, e.g. password or publickey' },
      { path: 'auth.logon_type', help: 'Windows logon type (2 console, 3 network, 10 remote desktop ...)' },
      { path: 'auth.reason', help: 'Why a login failed' },
      { path: 'auth.target_user', help: 'Account that was switched to' },
    ],
  },
  {
    title: 'Services, registry and source',
    fields: [
      { path: 'service.name', help: 'Service or unit name' },
      { path: 'service.state', help: 'Current state of the service' },
      { path: 'service.exe', help: 'Executable the service runs' },
      { path: 'registry.key', help: 'Registry key path (Windows)' },
      { path: 'registry.value_name', help: 'Registry value name' },
      { path: 'registry.value_data', help: 'Registry value data' },
      { path: 'source.kind', help: 'Where the record was read from, e.g. eventlog, journald' },
      { path: 'source.code', help: 'Native event code, e.g. 4625' },
    ],
  },
  {
    title: 'Collector specifics',
    fields: [{ path: 'fields.<key>', help: 'Extra values a collector adds, e.g. fields.app or fields.EventID' }],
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
    title: 'Compare (write after the field, e.g. process.cmdline|contains: text)',
    items: [
      { token: '|equals', help: 'Equal to the value. This is the default; a list means "any of these values" (|in)' },
      { token: '|in', help: 'Equal to any value of the list' },
      { token: '|contains', help: 'Contains the text' },
      { token: '|contains_any', help: 'Contains at least one of the listed texts' },
      { token: '|contains_all', help: 'Contains every listed text' },
      { token: '|startswith', help: 'Begins with the text' },
      { token: '|endswith', help: 'Ends with the text' },
      { token: '|regex', help: 'Matches a regular expression' },
      { token: '|glob', help: 'Matches a pattern where * is any text and ? one character' },
      { token: '|cidr', help: 'IP address lies in a network such as 10.0.0.0/8' },
      { token: '|gt', help: 'Greater than (numbers)' },
      { token: '|gte', help: 'Greater than or equal to' },
      { token: '|lt', help: 'Less than' },
      { token: '|lte', help: 'Less than or equal to' },
      { token: '|exists', help: 'The field is present (true) or absent (false)' },
    ],
  },
  {
    title: 'Transform the value first',
    items: [
      { token: '|basename', help: 'Last part of a path: C:\\Windows\\cmd.exe becomes cmd.exe' },
      { token: '|len', help: 'Length of the text or list; compare with gt, lt, equals' },
      { token: '|entropy', help: 'How random the text looks (bits per character); compare with gt, lt' },
    ],
  },
  {
    title: 'Flag',
    items: [{ token: '|cs', help: 'Case-sensitive. Without it text comparisons ignore upper and lower case' }],
  },
  {
    title: 'Combine conditions',
    items: [
      { token: 'any:', help: 'A list of conditions where at least one must hold' },
      { token: 'all:', help: 'A list of conditions where every one must hold (several keys side by side already mean "all")' },
      { token: 'not:', help: 'The condition must not hold' },
    ],
  },
];
