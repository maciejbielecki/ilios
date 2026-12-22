// Words for the Settings pages, as pure functions: the sentence that opens each section ("Events are kept for 30
// days ..."), the explanation that sits in the aside, and the picture of what happens to a remediation proposal.

import { ApiError, errorMessage } from '../../api/client';
import type { RemediationCatalogEntry, RemediationPolicy, RemediationSettings } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { durationWords } from '../integrations/notify';

/** Why the server refused a value, for the person who typed it. */
export function settingError(e: unknown): string {
  const raw = errorMessage(e);
  if (!(e instanceof ApiError) || e.status !== 422) {
    return e instanceof ApiError && e.code === 'forbidden' ? 'Your account may not change this setting.' : raw;
  }
  const between = /^must be between (-?\d+) and (-?\d+)$/.exec(raw);
  if (between) return `Enter a number from ${between[1]} to ${between[2]}.`;
  const atMost = /^must be at most (\d+) characters$/.exec(raw);
  if (atMost) return `Use at most ${atMost[1]} characters.`;
  if (/expected an integer/.test(raw)) return 'Enter a whole number.';
  if (/not a valid URL|only http and https|URL has no host/.test(raw)) return 'Enter a complete web address that starts with https:// or http://.';
  if (/credentials in the URL/.test(raw)) return 'The address must not contain a user name or a password.';
  if (/fragment/.test(raw)) return 'Remove the # and everything after it from the address.';
  return raw;
}

type Get = (key: string) => unknown;

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
/** 262144 -> "256 KiB" (no needless decimals). */
export function bytesWords(n: number): string {
  const units = ['bytes', 'KiB', 'MiB', 'GiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${Number.isInteger(v) ? v : v.toFixed(1)} ${units[i]}`;
}
const days = (n: number) => `${n} ${n === 1 ? 'day' : 'days'}`;
const hours = (n: number) => `${n} ${n === 1 ? 'hour' : 'hours'}`;

/** One sentence saying what a section is set to now, or null when the server reports none of its keys. */
export function sectionState(id: string, get: Get): string | null {
  const parts: string[] = [];
  switch (id) {
    case 'agents': {
      const off = num(get('agents.offline_after_secs'));
      const cert = num(get('agents.certificate_days'));
      if (off !== null) parts.push(off === 0 ? 'An agent is shown as offline after missing three of its own check-ins.' : `An agent is shown as offline after ${durationWords(off)} of silence.`);
      if (cert !== null) parts.push(`Agent certificates are valid for ${days(cert)}.`);
      break;
    }
    case 'enrollment': {
      const h = num(get('enrollment.default_expiry_hours'));
      if (h !== null) parts.push(`A new install code works for ${hours(h)} unless you choose another lifetime.`);
      break;
    }
    case 'retention': {
      const e = num(get('retention.events_days'));
      const m = num(get('retention.metrics_days'));
      if (e !== null && m !== null) parts.push(`Events are kept for ${days(e)} and metrics for ${days(m)}; older data is deleted automatically.`);
      else if (e !== null) parts.push(`Events are kept for ${days(e)}; older events are deleted automatically.`);
      const closed = num(get('retention.closed_incidents_days'));
      if (closed !== null) parts.push(closed === 0 ? 'Closed incidents are kept for good.' : `Closed incidents are deleted after ${days(closed)}.`);
      break;
    }
    case 'signin': {
      const mfa = get('security.require_mfa_for_admins');
      if (typeof mfa === 'boolean') parts.push(mfa ? 'Administrators must set up two-step sign-in (MFA).' : 'Two-step sign-in (MFA) is optional, also for administrators.');
      break;
    }
    case 'notifications': {
      const url = get('notifications.public_base_url');
      const retry = num(get('notifications.retry_hours'));
      if (typeof url === 'string') parts.push(url ? `Notifications link to incidents at ${url}.` : 'Notifications carry no links, because no web address is set.');
      if (retry !== null && retry > 0) parts.push(`A message that a channel does not accept is tried again for ${hours(retry)}.`);
      break;
    }
    case 'remediation': {
      const h = num(get('remediation.proposal_expiry_hours'));
      if (h !== null) parts.push(`A remediation proposal that nobody decides expires after ${hours(h)}.`);
      break;
    }
    case 'ingest': {
      const b = num(get('ingest.max_event_bytes'));
      const n = num(get('ingest.max_batch_events'));
      const r = num(get('events.default_range_hours'));
      if (b !== null) parts.push(`Events larger than ${bytesWords(b)} are rejected.`);
      if (n !== null) parts.push(`One delivery from an agent may hold up to ${n} events.`);
      if (r !== null) parts.push(`The event list looks back ${hours(r)} by default.`);
      break;
    }
    case 'detection': {
      const beh = get('pipeline.behavior_enabled');
      if (typeof beh === 'boolean') parts.push(beh ? 'Behaviour analytics is on: after learning a system for 7 days, ILIOS flags what differs from it, such as a new process, login source, open port, outgoing destination or an unusual login hour.' : 'Behaviour analytics is off: nothing is compared with what is normal for a system.');
      break;
    }
    case 'interface': {
      const n = get('ui.instance_name');
      if (typeof n === 'string' && n) parts.push(`This installation is called “${n}”.`);
      break;
    }
    default:
  }
  return parts.length ? parts.join(' ') : null;
}

export interface AsideText {
  title: string;
  what: string;
  change: string;
  safe: string;
}

const ASIDE: Record<string, AsideText> = {
  agents: {
    title: 'Agents',
    what: 'When an agent is considered offline, and how long the certificate that lets it talk to this server stays valid.',
    change: 'A short offline time raises “agent offline” alerts sooner but also on a flaky network. Shorter certificates are renewed more often.',
    safe: 'Leave the defaults: 0 means three of the agent’s own check-ins, certificates last 90 days.',
  },
  enrollment: {
    title: 'Install codes',
    what: 'How long the command that joins a new host can be used when you do not pick a lifetime.',
    change: 'Only commands created afterwards are affected; existing ones keep their expiry.',
    safe: 'A day is enough to install an agent; keep it short, because the command is a key.',
  },
  retention: {
    title: 'Retention',
    what: 'How long events, performance measurements and, if you want, closed incidents and logs are kept before they are deleted.',
    change: 'Shortening it deletes the older data at the next clean-up and it cannot be recovered. Lengthening it uses more disk.',
    safe: 'Keep at least as long as you need to investigate an incident after it is noticed; 30 days for events is the default.',
  },
  signin: {
    title: 'Sign-in & sessions',
    what: 'Rules for how people sign in to this console.',
    change: 'Requiring MFA for administrators locks an administrator without it into setting it up on their next sign-in.',
    safe: 'Require MFA for administrators once everyone who needs it has a phone or app ready.',
  },
  notifications: {
    title: 'Notifications',
    what: 'The web address used to make links to incidents inside notification messages, how long a message is tried again, and which addresses channels may use.',
    change: 'Messages sent after the change use the new address; old messages keep the old links.',
    safe: 'Set it to the address people really open this console at; empty means messages without links.',
  },
  remediation: {
    title: 'Remediation timing',
    what: 'How long a proposed action may wait for a decision before it expires.',
    change: 'Proposals already waiting are not extended; expired ones have to be proposed again.',
    safe: 'The default is long enough to cover a night and a weekend shift change; the policies themselves are on the Remediation tab.',
  },
  ingest: {
    title: 'Events & ingestion',
    what: 'Size limits for events and deliveries coming in, and the default time window when you search events.',
    change: 'Lower limits protect the server but reject unusual events; they are dropped, not truncated.',
    safe: 'Leave the defaults unless an agent reports rejected events.',
  },
  detection: {
    title: 'Detection pipeline',
    what: 'Tuning of the engine that checks every event against the rules.',
    change: 'When more events arrive than can be checked, they wait in the database and are checked later; the limits say how many and for how long. Some changes apply after a restart.',
    safe: 'Leave the defaults unless support asks you to change them.',
  },
  interface: {
    title: 'Interface',
    what: 'How this installation presents itself, for example its name.',
    change: 'Only appearance changes; nothing is detected or sent differently.',
    safe: 'Any name that helps people tell installations apart.',
  },
  ai: { title: 'AI', what: 'Extra AI settings that have no place on the AI page.', change: 'See the AI page for the main controls.', safe: 'Leave the defaults.' },
  other: { title: 'Other', what: 'Settings the server reports that this console has no dedicated group for.', change: 'Each shows its own description.', safe: 'Leave the default unless the description tells you otherwise.' },
};

export function sectionAside(id: string): AsideText {
  return ASIDE[id] ?? ASIDE.other!;
}

const TAB_ASIDE: Record<string, AsideText> = {
  users: {
    title: 'Users',
    what: 'Who can sign in to this console and what their role allows: viewers look, analysts work on incidents, operators change configuration, administrators approve actions and manage settings.',
    change: 'A role change applies at the person’s next request. Disabling an account ends their sessions.',
    safe: 'Give people the lowest role that lets them do their job; keep at least two administrators.',
  },
  remediation: {
    title: 'Remediation',
    what: 'Which response actions may be proposed at all, who may approve them and how they are carried out. Nothing runs without a person approving it.',
    change: 'Turning an action off makes new proposals for it “blocked by policy”. The four-eyes rule makes approval a second person’s job.',
    safe: 'Keep the four-eyes rule on. Enable server-executed actions only when you want ILIOS itself to run them after approval.',
  },
  updates: {
    title: 'Agent updates',
    what: 'The agent builds this server can hand out, and which agents have updated.',
    change: 'Publishing a build makes it available to agents; the table shows who is on which version.',
    safe: 'Update a few agents first, then the rest.',
  },
  status: {
    title: 'System status',
    what: 'Whether ILIOS itself works: its database, the detection of threats, notifications, disk space and certificates.',
    change: 'The state is only shown here; what you can set is who notices when ILIOS stops, and when it warns about a full disk.',
    safe: 'Add a notification policy for “ILIOS itself has a problem”, and an external monitor for the case that the whole server stops.',
  },
};

export function tabAside(tab: string): AsideText | null {
  return TAB_ASIDE[tab] ?? null;
}

// ---------------------------------------------------------------------------
// What happens to a proposed action
// ---------------------------------------------------------------------------

export function riskWord(risk: string | null | undefined): string {
  const r = (risk ?? '').toLowerCase();
  return r === 'low' || r === 'medium' || r === 'high' ? r : r || 'unknown';
}


export interface RemediationFlow {
  nodes: FlowNode[];
  edges: FlowEdge[];
  /** The path in words, for the line under the picture. */
  sentence: string;
}

export function remediationFlow(entry: RemediationCatalogEntry, policy: RemediationPolicy | undefined, settings: RemediationSettings | undefined): RemediationFlow {
  const label = entry.label || entry.action_type;
  const risk = riskWord(entry.risk);
  const enabled = !!policy?.enabled;
  const manual = entry.executor === 'manual';
  const fourEyes = settings?.require_distinct_approver;
  const aiMay = !!policy?.allow_ai_proposal && enabled;
  const off: Tone | undefined = enabled ? undefined : 'off';

  const nodes: FlowNode[] = [
    {
      id: 'propose',
      label: 'Proposed',
      value: label,
      sublabel: `by a rule, a user${aiMay ? ' or the AI' : ''}`,
      title: `Proposed by a rule, a user${aiMay ? ' or the AI' : ''}${!policy ? '' : !aiMay && enabled ? ' (the AI may not propose this one)' : ''}.`,
    },
    {
      id: 'risk',
      label: 'Risk level',
      value: `${risk.charAt(0).toUpperCase()}${risk.slice(1)} risk`,
      sublabel: 'shown to the approver',
      title: 'The risk level is shown to the approver next to the proposal.',
    },
    {
      id: 'policy',
      label: 'Your policy',
      value: !policy ? 'No policy' : enabled ? 'Ask for approval' : 'Never',
      tone: enabled ? undefined : 'off',
      sublabel: !policy ? 'not allowed' : enabled ? 'waits for a person' : 'blocked, never runs',
      title: !policy
        ? 'No policy is stored for this action, so it is not allowed. Running without approval does not exist in this version.'
        : enabled
          ? 'The proposal waits for a person. Running automatically is not available in this version.'
          : 'A proposal is recorded as blocked by policy and never runs.',
    },
    {
      id: 'approve',
      label: 'Who approves',
      value: 'An administrator',
      tone: off,
      sublabel: fourEyes === undefined ? 'only administrators' : fourEyes ? 'not the proposer' : 'the proposer may too',
      title: `Only administrators can approve. ${fourEyes === undefined ? '' : fourEyes ? 'Not the person who proposed it (four-eyes rule).' : 'The proposer may approve it too (four-eyes rule is off).'}${settings ? ` Expires after ${hours(settings.proposal_expiry_hours)} without a decision.` : ''}`.trim(),
    },
    {
      id: 'execute',
      label: 'Carried out by',
      value: manual ? 'An operator' : 'The ILIOS server',
      tone: off,
      sublabel: manual ? 'follows instructions' : 'right after approval',
      title: manual ? 'ILIOS creates a task with instructions for each operating system. Nothing is sent to the agent.' : 'It runs right after approval.',
    },
    {
      id: 'result',
      label: 'Result',
      value: 'Recorded',
      tone: off,
      sublabel: manual ? 'operator reports' : 'success or failure',
      title: manual ? 'The operator reports whether it worked.' : 'ILIOS records success or failure.',
    },
  ];
  const edges: FlowEdge[] = nodes.slice(0, -1).map((n, i) => ({
    from: n.id,
    to: nodes[i + 1]!.id,
    dashed: !enabled && i >= 2,
    muted: !enabled && i >= 2,
  }));
  const sentence = !enabled
    ? `A proposal to ${label.toLowerCase()} is blocked by policy: nothing happens.`
    : `A proposal to ${label.toLowerCase()} (${risk} risk) waits for an administrator${fourEyes ? ' other than the proposer' : ''}; then ${manual ? 'an operator carries it out following the instructions' : 'the ILIOS server runs it'} and the result is recorded.`;
  return { nodes, edges, sentence };
}

/** A catalog description without the wording the page already explains once ("(manual task)") and without protocol names. */
export function catalogHint(description: string | undefined | null): string {
  return (description ?? '')
    .replace(/\s*\(manual task\)/gi, '')
    .replace(/\bgRPC call\b/gi, 'request')
    .trim();
}
