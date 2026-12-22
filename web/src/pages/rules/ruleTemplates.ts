// Starting points for a new detection rule. Each template is complete YAML in
// the rule language of crates/ilios-detect (keys, operators and test syntax as
// in the built-in rules); the server still validates it (`POST /rules/validate`).
// Not data: these are authoring skeletons.

import { t } from '../../i18n';

export interface RuleTemplate {
  id: string;
  name: string;
  /** One sentence on when to use it. */
  when: string;
  yaml: string;
}

const PROCESS_STARTED = `# Starting point: a process started by name.
# Change the id, name and the program names, then press Validate.
# Run test (below the editor) tries the rule against your stored events.
id: custom-process-started
name: Process started by name
description: A program you want to watch was started. Replace example.exe with its file name.
severity: medium
category: execution
# os: windows        # or linux; leave out to evaluate events from both
title: "{{process.name}} started on {{host}}"
summary: "{{process.user}} ran: {{process.cmdline}}"
mitre: []
tags: []
enabled: true
detect:
  match:
    category: process
    action: process_start
    process.name|basename: [example.exe]
tests:
  - name: matches example.exe
    expect: 1
    events:
      - {category: process, action: process_start, process: {name: example.exe}}
  - name: ignores other processes
    expect: 0
    events:
      - {category: process, action: process_start, process: {name: other.exe}}
`;

const COMMAND_LINE = `# Starting point: a process whose command line contains a pattern.
# contains_any matches plain text, case-insensitively. For real patterns use
# process.cmdline|regex: 'curl .* \\| sh' instead.
id: custom-suspicious-command-line
name: Command line contains a pattern
description: A process was started with a command line that contains text you consider suspicious.
severity: high
category: execution
title: "Suspicious command line on {{host}}"
summary: "{{process.user}} ran: {{process.cmdline}} (parent {{process.parent_name}})"
mitre: []
tags: []
enabled: true
false_positives:
  - Administrators or scripts that use the same options legitimately.
detect:
  match:
    category: process
    action: process_start
    process.cmdline|contains_any: ["--insecure", "| sh"]
tests:
  - name: matches a risky command line
    expect: 1
    events:
      - {category: process, action: process_start, process: {name: curl, cmdline: "curl --insecure https://example.org/install.sh"}}
  - name: ignores an ordinary command line
    expect: 0
    events:
      - {category: process, action: process_start, process: {name: curl, cmdline: "curl https://example.org/status"}}
`;

const REPEATED_FAILED_LOGINS = `# Starting point: a threshold. The rule fires when the same source causes
# "count" matching events within "window". Modelled on auth-bruteforce-source.
id: custom-repeated-failed-logins
name: Repeated failed logins from one source
description: Several failed logins from the same source address within a few minutes.
severity: high
category: credential_access
mitre: [T1110]
tags: [authentication]
title: "{{count}} failed logins from {{auth.src_ip}} on {{host}}"
summary: "{{count}} failed logins from {{auth.src_ip}} within {{window}}; last account {{auth.user}} via {{auth.service}}."
enabled: true
false_positives:
  - A service or scheduled job retrying with an expired password.
detect:
  threshold:
    where:
      category: authentication
      action: login_failed
    group_by: [auth.src_ip]
    count: 5
    window: 5m
tests:
  - name: six failures from one address fire once
    expect: 1
    events:
      - category: authentication
        action: login_failed
        outcome: failure
        auth: {user: root, service: sshd, src_ip: 203.0.113.50}
        repeat: 6
  - name: below the threshold
    expect: 0
    events:
      - category: authentication
        action: login_failed
        outcome: failure
        auth: {user: bob, service: sshd, src_ip: 203.0.113.51}
        repeat: 4
`;

const FILE_CHANGED = `# Starting point: a file was created or changed under a path.
# Needs a file collector on the host (File integrity or the file system module).
# On Windows write the path with backslashes, e.g. 'C:\\Program Files\\Example\\'.
id: custom-file-changed-in-path
name: File changed under a path
description: A file under a directory you want to protect was created, changed or renamed.
severity: medium
category: persistence
title: "{{file.path}} changed on {{host}}"
summary: "{{action}} {{file.path}} {{process.cmdline}}"
mitre: []
tags: [fim]
enabled: true
group_by: [file.path]
detect:
  match:
    category: file
    action: [file_create, file_modify, file_rename, file_permission_change, integrity_violation]
    file.path|startswith: [/etc/example.d/]
tests:
  - name: a file under the watched path changes
    expect: 1
    events:
      - {category: file, action: file_modify, file: {path: /etc/example.d/app.conf}}
  - name: other paths and deletions are ignored
    expect: 0
    events:
      - {category: file, action: file_modify, file: {path: /etc/hosts}}
      - {category: file, action: file_delete, file: {path: /etc/example.d/app.conf}}
`;

const SUCCESS_AFTER_FAILURES = `# Starting point: a sequence. The steps must happen in order, for the same
# account and source, within "window". Modelled on auth-success-after-failures.
id: custom-success-after-failures
name: Successful login after repeated failures
description: Five failed logins followed by a successful login for the same account and source address.
severity: high
category: credential_access
mitre: [T1110, T1078]
tags: [authentication]
title: "Login for {{auth.user}} from {{auth.src_ip}} succeeded after repeated failures"
summary: "{{count}} authentication events for {{auth.user}} from {{auth.src_ip}} on {{host}} ended with a successful login."
enabled: true
false_positives:
  - A user who mistyped the password several times before succeeding.
detect:
  sequence:
    window: 15m
    by: [auth.user, auth.src_ip]
    steps:
      - name: failures
        where: {category: authentication, action: login_failed}
        count: 5
      - name: success
        where: {category: authentication, action: login_success}
tests:
  - name: six failures then a success
    expect: 1
    events:
      - category: authentication
        action: login_failed
        auth: {user: alice, service: sshd, src_ip: 203.0.113.9}
        repeat: 6
      - category: authentication
        action: login_success
        auth: {user: alice, service: sshd, src_ip: 203.0.113.9}
  - name: too few failures
    expect: 0
    events:
      - category: authentication
        action: login_failed
        auth: {user: bob, service: sshd, src_ip: 203.0.113.9}
        repeat: 3
      - category: authentication
        action: login_success
        auth: {user: bob, service: sshd, src_ip: 203.0.113.9}
`;

const NOTHING_FOLLOWED = `# Starting point: an absence rule. It fires when the trigger happened and the
# expected event did NOT follow within "within". "by" says which events belong together.
id: custom-app-not-recovered
name: Application restarted but did not recover
description: An application was restarted and no successful health check followed within five minutes.
severity: medium
category: impact
title: "{{fields.app}} restarted on {{host}} and did not recover"
summary: "Restart at {{first_ts}}; no healthy check within {{within}}."
enabled: true
detect:
  absence:
    trigger: {category: application, action: app_restart}
    expected: {category: application, action: health_ok}
    within: 5m
    by: [fields.app]
tests:
  - name: restart without a healthy check
    expect: 1
    events:
      - {category: application, action: app_restart, fields: {app: web}}
  - name: restart followed by a healthy check
    expect: 0
    events:
      - {category: application, action: app_restart, fields: {app: web}}
      - {category: application, action: health_ok, fields: {app: web}, at: 2m}
`;

export const RULE_TEMPLATES: readonly RuleTemplate[] = [
  { id: 'process-started', name: t('Process started by name'), when: t('Alert whenever a specific program is started.'), yaml: PROCESS_STARTED },
  {
    id: 'command-line',
    name: t('Command line contains a pattern'),
    when: t('Alert when a process is started with suspicious options or text in its command line.'),
    yaml: COMMAND_LINE,
  },
  {
    id: 'threshold',
    name: t('Repeated failed logins (threshold)'),
    when: t('Alert when the same thing happens many times in a short time, such as a brute-force attempt.'),
    yaml: REPEATED_FAILED_LOGINS,
  },
  { id: 'file-change', name: t('File changed under a path'), when: t('Alert when files in a protected directory are created or changed.'), yaml: FILE_CHANGED },
  {
    id: 'sequence',
    name: t('Login after failures (sequence)'),
    when: t('Alert when events happen in a specific order for the same account, host or address.'),
    yaml: SUCCESS_AFTER_FAILURES,
  },
  {
    id: 'absence',
    name: t('Expected event is missing (absence)'),
    when: t('Alert when something that should follow an event does not happen in time.'),
    yaml: NOTHING_FOLLOWED,
  },
];

/** The template a new rule starts from. */
export const RULE_TEMPLATE = (RULE_TEMPLATES[0] as RuleTemplate).yaml;

/** Top-level keys a rule needs (`rule.rs`: the keys read with `req`). */
export const REQUIRED_RULE_KEYS = ['id', 'name', 'severity', 'category', 'title', 'detect'] as const;

/** Top-level keys of a YAML document (lines starting in column 0 with `key:`); comments and nested keys are ignored. */
export function topLevelKeys(yaml: string): string[] {
  const keys: string[] = [];
  for (const line of yaml.split('\n')) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*):(\s|$)/.exec(line);
    if (m) keys.push(m[1] as string);
  }
  return keys;
}
