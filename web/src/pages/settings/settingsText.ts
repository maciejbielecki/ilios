// Words for the Settings pages, as pure functions: the sentence that opens each section ("Events are kept for 30
// days ..."), the explanation that sits in the aside, and the picture of what happens to a remediation proposal.

import { ApiError, errorMessage } from '../../api/client';
import type { RemediationCatalogEntry, RemediationPolicy, RemediationSettings } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { formatNumber } from '../../lib/format';
import { durationWords } from '../integrations/notify';
import { t, tid, tn, tServer } from '../../i18n';

/** Why the server refused a value, for the person who typed it. */
export function settingError(e: unknown): string {
  const raw = errorMessage(e);
  if (!(e instanceof ApiError) || e.status !== 422) {
    return e instanceof ApiError && e.code === 'forbidden' ? t('Your account may not change this setting.') : raw;
  }
  const between = /^must be between (-?\d+) and (-?\d+)$/.exec(raw);
  if (between) return t('Enter a number from {min} to {max}.', { min: between[1]!, max: between[2]! });
  const atMost = /^must be at most (\d+) characters$/.exec(raw);
  if (atMost) return t('Use at most {max} characters.', { max: atMost[1]! });
  if (/expected an integer/.test(raw)) return t('Enter a whole number.');
  if (/not a valid URL|only http and https|URL has no host/.test(raw)) return t('Enter a complete web address that starts with https:// or http://.');
  if (/credentials in the URL/.test(raw)) return t('The address must not contain a user name or a password.');
  if (/fragment/.test(raw)) return t('Remove the # and everything after it from the address.');
  return raw;
}

type Get = (key: string) => unknown;

const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
/** 262144 -> "256 KiB" (no needless decimals). */
export function bytesWords(n: number): string {
  const units = [t('bytes'), 'KiB', 'MiB', 'GiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${formatNumber(Number.isInteger(v) ? v : Number(v.toFixed(1)))} ${units[i]}`;
}
const days = (n: number) => tn(n, '{n} day', '{n} days');
const hours = (n: number) => tn(n, '{n} hour', '{n} hours');

/** One sentence saying what a section is set to now, or null when the server reports none of its keys. */
export function sectionState(id: string, get: Get): string | null {
  const parts: string[] = [];
  switch (id) {
    case 'agents': {
      const off = num(get('agents.offline_after_secs'));
      const cert = num(get('agents.certificate_days'));
      if (off !== null) parts.push(off === 0 ? t('An agent is shown as offline after missing three of its own check-ins.') : t('An agent is shown as offline after {time} of silence.', { time: durationWords(off) }));
      if (cert !== null) parts.push(t('Agent certificates are valid for {days}.', { days: days(cert) }));
      break;
    }
    case 'enrollment': {
      const h = num(get('enrollment.default_expiry_hours'));
      if (h !== null) parts.push(t('A new install code works for {hours} unless you choose another lifetime.', { hours: hours(h) }));
      break;
    }
    case 'retention': {
      const e = num(get('retention.events_days'));
      const m = num(get('retention.metrics_days'));
      if (e !== null && m !== null) parts.push(t('Events are kept for {events} and metrics for {metrics}; older data is deleted automatically.', { events: days(e), metrics: days(m) }));
      else if (e !== null) parts.push(t('Events are kept for {days}; older events are deleted automatically.', { days: days(e) }));
      const closed = num(get('retention.closed_incidents_days'));
      if (closed !== null) parts.push(closed === 0 ? t('Closed incidents are kept for good.') : t('Closed incidents are deleted after {days}.', { days: days(closed) }));
      break;
    }
    case 'signin': {
      const mfa = get('security.require_mfa_for_admins');
      if (typeof mfa === 'boolean') parts.push(mfa ? t('Administrators must set up two-step sign-in (MFA).') : t('Two-step sign-in (MFA) is optional, also for administrators.'));
      break;
    }
    case 'notifications': {
      const url = get('notifications.public_base_url');
      const retry = num(get('notifications.retry_hours'));
      if (typeof url === 'string') parts.push(url ? t('Notifications link to incidents at {url}.', { url }) : t('Notifications carry no links, because no web address is set.'));
      if (retry !== null && retry > 0) parts.push(t('A message that a channel does not accept is tried again for {hours}.', { hours: hours(retry) }));
      break;
    }
    case 'remediation': {
      const h = num(get('remediation.proposal_expiry_hours'));
      if (h !== null) parts.push(t('A remediation proposal that nobody decides expires after {hours}.', { hours: hours(h) }));
      break;
    }
    case 'ingest': {
      const b = num(get('ingest.max_event_bytes'));
      const n = num(get('ingest.max_batch_events'));
      const r = num(get('events.default_range_hours'));
      if (b !== null) parts.push(t('Events larger than {size} are rejected.', { size: bytesWords(b) }));
      if (n !== null) parts.push(t('One delivery from an agent may hold up to {n} events.', { n }));
      if (r !== null) parts.push(t('The event list looks back {hours} by default.', { hours: hours(r) }));
      break;
    }
    case 'detection': {
      const beh = get('pipeline.behavior_enabled');
      if (typeof beh === 'boolean') parts.push(beh ? t('Behaviour analytics is on: after learning a system for 7 days, ILIOS flags what differs from it, such as a new process, login source, open port, outgoing destination or an unusual login hour.') : t('Behaviour analytics is off: nothing is compared with what is normal for a system.'));
      break;
    }
    case 'interface': {
      const n = get('ui.instance_name');
      if (typeof n === 'string' && n) parts.push(t('This installation is called “{name}”.', { name: n }));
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
    title: t('Agents'),
    what: t('When an agent is considered offline, and how long the certificate that lets it talk to this server stays valid.'),
    change: t('A short offline time raises “agent offline” alerts sooner but also on a flaky network. Shorter certificates are renewed more often.'),
    safe: t('Leave the defaults: 0 means three of the agent’s own check-ins, certificates last 90 days.'),
  },
  enrollment: {
    title: t('Install codes'),
    what: t('How long the command that joins a new host can be used when you do not pick a lifetime.'),
    change: t('Only commands created afterwards are affected; existing ones keep their expiry.'),
    safe: t('A day is enough to install an agent; keep it short, because the command is a key.'),
  },
  retention: {
    title: t('Retention'),
    what: t('How long events, performance measurements and, if you want, closed incidents and logs are kept before they are deleted.'),
    change: t('Shortening it deletes the older data at the next clean-up and it cannot be recovered. Lengthening it uses more disk.'),
    safe: t('Keep at least as long as you need to investigate an incident after it is noticed; 30 days for events is the default.'),
  },
  signin: {
    title: t('Sign-in & sessions'),
    what: t('Rules for how people sign in to this console.'),
    change: t('Requiring MFA for administrators locks an administrator without it into setting it up on their next sign-in.'),
    safe: t('Require MFA for administrators once everyone who needs it has a phone or app ready.'),
  },
  notifications: {
    title: t('Notifications'),
    what: t('The web address used to make links to incidents inside notification messages, how long a message is tried again, and which addresses channels may use.'),
    change: t('Messages sent after the change use the new address; old messages keep the old links.'),
    safe: t('Set it to the address people really open this console at; empty means messages without links.'),
  },
  remediation: {
    title: t('Remediation timing'),
    what: t('How long a proposed action may wait for a decision before it expires.'),
    change: t('Proposals already waiting are not extended; expired ones have to be proposed again.'),
    safe: t('The default is long enough to cover a night and a weekend shift change; the policies themselves are on the Remediation tab.'),
  },
  ingest: {
    title: t('Events & ingestion'),
    what: t('Size limits for events and deliveries coming in, and the default time window when you search events.'),
    change: t('Lower limits protect the server but reject unusual events; they are dropped, not truncated.'),
    safe: t('Leave the defaults unless an agent reports rejected events.'),
  },
  detection: {
    title: t('Detection pipeline'),
    what: t('Tuning of the engine that checks every event against the rules.'),
    change: t('When more events arrive than can be checked, they wait in the database and are checked later; the limits say how many and for how long. Some changes apply after a restart.'),
    safe: t('Leave the defaults unless support asks you to change them.'),
  },
  interface: {
    title: t('Interface'),
    what: t('How this installation presents itself, for example its name.'),
    change: t('Only appearance changes; nothing is detected or sent differently.'),
    safe: t('Any name that helps people tell installations apart.'),
  },
  ai: { title: t('AI'), what: t('Extra AI settings that have no place on the AI page.'), change: t('See the AI page for the main controls.'), safe: t('Leave the defaults.') },
  other: { title: t('Other'), what: t('Settings the server reports that this console has no dedicated group for.'), change: t('Each shows its own description.'), safe: t('Leave the default unless the description tells you otherwise.') },
};

export function sectionAside(id: string): AsideText {
  return ASIDE[id] ?? ASIDE.other!;
}

const TAB_ASIDE: Record<string, AsideText> = {
  users: {
    title: t('Users'),
    what: t('Who can sign in to this console and what their role allows: viewers look, analysts work on incidents, operators change configuration, administrators approve actions and manage settings.'),
    change: t('A role change applies at the person’s next request. Disabling an account ends their sessions.'),
    safe: t('Give people the lowest role that lets them do their job; keep at least two administrators.'),
  },
  login: {
    title: t('Login provider'),
    what: t('Whether people can sign in with an account they already have, for example at Microsoft Entra ID, Keycloak or Google, and which role they get.'),
    change: t('Passwords and passkeys keep working next to it. Existing users link their account themselves; ILIOS never links by name or e-mail address.'),
    safe: t('Let nobody get an account by themselves, and keep one administrator with a password and a second step who can get in when the provider is down.'),
  },
  remediation: {
    title: t('Remediation'),
    what: t('Which response actions may be proposed at all, who may approve them and how they are carried out. Nothing runs without a person approving it.'),
    change: t('Turning an action off makes new proposals for it “blocked by policy”. The four-eyes rule makes approval a second person’s job.'),
    safe: t('Keep the four-eyes rule on. Enable server-executed actions only when you want ILIOS itself to run them after approval.'),
  },
  updates: {
    title: t('Agent updates'),
    what: t('The agent builds this server can hand out, and which agents have updated.'),
    change: t('Publishing a build makes it available to agents; the table shows who is on which version.'),
    safe: t('Update a few agents first, then the rest.'),
  },
  status: {
    title: t('System status'),
    what: t('Whether ILIOS itself works: its database, the detection of threats, notifications, disk space and certificates.'),
    change: t('The state is only shown here; what you can set is who notices when ILIOS stops, and when it warns about a full disk.'),
    safe: t('Add a notification policy for “ILIOS itself has a problem”, and an external monitor for the case that the whole server stops.'),
  },
};

export function tabAside(tab: string): AsideText | null {
  return TAB_ASIDE[tab] ?? null;
}

// ---------------------------------------------------------------------------
// What happens to a proposed action
// ---------------------------------------------------------------------------

/** The name of an action from the catalog. */
export function actionName(entry: Pick<RemediationCatalogEntry, 'action_type' | 'label'>): string {
  return tid(`action.${entry.action_type}`, entry.label || entry.action_type);
}

export function riskWord(risk: string | null | undefined): string {
  const r = (risk ?? '').toLowerCase();
  return tid(`risk.${r || 'unknown'}`, r || 'unknown');
}


export interface RemediationFlow {
  nodes: FlowNode[];
  edges: FlowEdge[];
  /** The path in words, for the line under the picture. */
  sentence: string;
}

export function remediationFlow(entry: RemediationCatalogEntry, policy: RemediationPolicy | undefined, settings: RemediationSettings | undefined): RemediationFlow {
  const label = actionName(entry);
  const risk = riskWord(entry.risk);
  const enabled = !!policy?.enabled;
  const manual = entry.executor === 'manual';
  const agent = entry.executor === 'agent';
  const fourEyes = settings?.require_distinct_approver;
  const aiMay = !!policy?.allow_ai_proposal && enabled && !agent;
  const off: Tone | undefined = enabled ? undefined : 'off';

  const nodes: FlowNode[] = [
    {
      id: 'propose',
      label: t('Proposed'),
      value: label,
      sublabel: agent ? t('by a signed-in user') : aiMay ? t('by a rule, a user or the AI') : t('by a rule, a user'),
      title: agent ? t('Proposed by a signed-in user, never by a rule or the AI.') : aiMay ? t('Proposed by a rule, a user or the AI.') : enabled ? t('Proposed by a rule, a user (the AI may not propose this one).') : t('Proposed by a rule, a user.'),
    },
    {
      id: 'risk',
      label: t('Risk level'),
      value: t('{level} risk', { level: risk.charAt(0).toUpperCase() + risk.slice(1) }),
      sublabel: t('shown to the approver'),
      title: t('The risk level is shown to the approver next to the proposal.'),
    },
    {
      id: 'policy',
      label: t('Your policy'),
      value: !policy ? t('No policy') : enabled ? t('Ask for approval') : t('Never'),
      tone: enabled ? undefined : 'off',
      sublabel: !policy ? t('not allowed') : enabled ? t('waits for a person') : t('blocked, never runs'),
      title: !policy
        ? t('No policy is stored for this action, so it is not allowed. Running without approval does not exist in this version.')
        : enabled
          ? t('The proposal waits for a person. Running automatically is not available in this version.')
          : t('A proposal is recorded as blocked by policy and never runs.'),
    },
    {
      id: 'approve',
      label: t('Who approves'),
      value: t('An administrator'),
      tone: off,
      sublabel: fourEyes === undefined ? t('only administrators') : fourEyes ? t('not the proposer') : t('the proposer may too'),
      title: [
        t('Only administrators can approve.'),
        fourEyes === undefined ? '' : fourEyes ? t('Not the person who proposed it (four-eyes rule).') : t('The proposer may approve it too (four-eyes rule is off).'),
        settings ? t('Expires after {hours} without a decision.', { hours: hours(settings.proposal_expiry_hours) }) : '',
      ]
        .filter(Boolean)
        .join(' '),
    },
    {
      id: 'execute',
      label: t('Carried out by'),
      value: manual ? t('An operator') : agent ? t('The agent') : t('The ILIOS server'),
      tone: off,
      sublabel: manual ? t('follows instructions') : agent ? t('if the computer allows it') : t('right after approval'),
      title: manual ? t('ILIOS creates a task with instructions for each operating system. Nothing is sent to the agent.') : agent
          ? t('The agent on the computer gets a signed order after the approval. The server and the computer both have to allow such orders.')
          : t('It runs right after approval.'),
    },
    {
      id: 'result',
      label: t('Result'),
      value: t('Recorded'),
      tone: off,
      sublabel: manual ? t('operator reports') : t('success or failure'),
      title: manual ? t('The operator reports whether it worked.') : t('ILIOS records success or failure.'),
    },
  ];
  const edges: FlowEdge[] = nodes.slice(0, -1).map((n, i) => ({
    from: n.id,
    to: nodes[i + 1]!.id,
    dashed: !enabled && i >= 2,
    muted: !enabled && i >= 2,
  }));
  const values = { action: label.toLowerCase(), risk: risk.toLowerCase() };
  const sentence = !enabled
    ? t('A proposal to {action} is blocked by policy: nothing happens.', values)
    : manual
      ? fourEyes
        ? t('A proposal to {action} ({risk} risk) waits for an administrator other than the proposer; then an operator carries it out following the instructions and the result is recorded.', values)
        : t('A proposal to {action} ({risk} risk) waits for an administrator; then an operator carries it out following the instructions and the result is recorded.', values)
      : agent
        ? fourEyes
          ? t('A proposal to {action} ({risk} risk) waits for an administrator other than the proposer; then the agent on the computer carries it out, if the computer allows it, and reports the result.', values)
          : t('A proposal to {action} ({risk} risk) waits for an administrator; then the agent on the computer carries it out, if the computer allows it, and reports the result.', values)
      : fourEyes
        ? t('A proposal to {action} ({risk} risk) waits for an administrator other than the proposer; then the ILIOS server runs it and the result is recorded.', values)
        : t('A proposal to {action} ({risk} risk) waits for an administrator; then the ILIOS server runs it and the result is recorded.', values);
  return { nodes, edges, sentence };
}

/** A catalog description without the wording the page already explains once ("(manual task)") and without protocol names. */
export function catalogHint(description: string | undefined | null): string {
  return tServer(description ?? '')
    .replace(/\s*\((manual task|zadanie ręczne)\)/gi, '')
    .replace(/\bgRPC call\b/gi, 'request')
    .trim();
}
