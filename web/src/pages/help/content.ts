// Content of "How ILIOS works": the words, the three stories and the dependency graph. Written against
// docs/architecture/ARCHITECTURE.md (sections 1, 3, 4, 6 "Event-to-incident pipeline") and docs/admin/ADMIN_GUIDE.md
// (sections 6 to 9); where those say "there is no automatic remediation" the text says so too.

import { Bell, Bot, ClipboardCheck, Cpu, Mail, Puzzle, Radio, ScrollText, ShieldAlert, Siren, Target, UserCheck, type LucideIcon } from 'lucide-react';
import type { Permission } from '../../api/types';
import type { FlowEdge, FlowNode } from '../../components/FlowDiagram';
import { formatCompact } from '../../lib/format';
import { buildPipeline, hostCounts, type Access, type OverviewFacts, type StageId } from '../overview/model';

/** Two plain sentences per stage: what it is, what you do there. */
export const STAGE_COPY: Record<StageId, { what: string; todo: string }> = {
  hosts: {
    what: 'Hosts are the computers you watch. Each one runs an ILIOS agent that collects events and reports to the server over a mutually authenticated TLS link.',
    todo: 'You add a computer once with an install code, then keep an eye on whether it is still reporting.',
  },
  events: {
    what: 'An event is one normalised record of something that happened on a host: a process started, a login failed, a file changed. Every collector writes the same shape, so rules and people read them the same way.',
    todo: 'You search and filter events when you investigate; most of the time you will not need to look at them one by one.',
  },
  rules: {
    what: 'Detection rules read the stream of events and decide what is suspicious. A hit of a rule is called a detection; ILIOS ships a built-in pack and also checks counts, sequences, silence, behaviour baselines and threat-intelligence indicators.',
    todo: 'You switch rules on or off, write your own, and test them against stored events before you trust them.',
  },
  incidents: {
    what: 'Related detections are grouped into one incident, so a burst of alerts becomes one thing to deal with. An incident has a severity, a status, a timeline and the evidence behind it.',
    todo: 'You take ownership, work out what happened, record your decision and set the status until it is resolved.',
  },
  ai: {
    what: 'Optionally, a language model that you configure explains an incident and suggests next steps. It never changes a status, closes an incident or approves anything.',
    todo: 'You choose the providers and what data may leave the server, then read its explanation as a second opinion.',
  },
  response: {
    what: 'A response action (disable an agent, block an address, kill a process…) is proposed by you or by the AI, and nothing runs until an administrator approves it. There is no automatic remediation.',
    todo: 'You approve or reject proposals; for a manual action you carry out the task yourself and record how it went.',
  },
  notify: {
    what: 'Notification policies decide which incidents are sent to which channels (e-mail, chat, webhook and others), with throttling and de-duplication so you are not flooded.',
    todo: 'You set up a channel and a policy once, so that you do not have to watch this screen.',
  },
};

export interface StoryStep {
  id: string;
  label: string;
  sublabel: string;
  icon: LucideIcon;
  to: string;
  perm?: Permission;
}

export interface Story {
  id: string;
  title: string;
  caption: string;
  steps: StoryStep[];
}

export const STORIES: Story[] = [
  {
    id: 'suspicious',
    title: 'Something suspicious happens',
    caption: 'From a thing that happens on a computer to something you can work on. This takes seconds and needs nobody.',
    steps: [
      { id: 'module', label: 'A module on a host', sublabel: 'watches processes, logins, files…', icon: Puzzle, to: '/modules', perm: 'modules:read' },
      { id: 'agent', label: 'The agent', sublabel: 'sends it to the server', icon: Radio, to: '/agents', perm: 'agents:read' },
      { id: 'event', label: 'An event', sublabel: 'stored in a common shape', icon: ScrollText, to: '/logs', perm: 'events:read' },
      { id: 'rule', label: 'A rule matches', sublabel: 'it looks suspicious', icon: ShieldAlert, to: '/rules', perm: 'rules:read' },
      { id: 'detection', label: 'A detection', sublabel: 'one stored hit', icon: Target, to: '/rules', perm: 'rules:read' },
      { id: 'incident', label: 'An incident', sublabel: 'related hits grouped', icon: Siren, to: '/incidents', perm: 'incidents:read' },
    ],
  },
  {
    id: 'deal',
    title: 'You deal with it',
    caption:
      'AI is optional. A server action runs when it is approved; a manual action becomes a task you carry out and report back. Nothing is done to a host behind your back.',
    steps: [
      { id: 'open', label: 'Incident opens', sublabel: 'you see it here', icon: Siren, to: '/incidents', perm: 'incidents:read' },
      { id: 'ai', label: 'AI explains', sublabel: 'if you turned it on', icon: Bot, to: '/ai', perm: 'ai:read' },
      { id: 'decide', label: 'You decide', sublabel: 'real, false alarm, benign…', icon: UserCheck, to: '/incidents', perm: 'incidents:read' },
      { id: 'propose', label: 'Action proposed', sublabel: 'by you or the AI', icon: ClipboardCheck, to: '/approvals', perm: 'remediation:read' },
      { id: 'approve', label: 'An admin approves', sublabel: 'no approval, no action', icon: ClipboardCheck, to: '/approvals', perm: 'remediation:read' },
      { id: 'done', label: 'Carried out', sublabel: 'result recorded, you resolve', icon: Cpu, to: '/approvals', perm: 'remediation:read' },
    ],
  },
  {
    id: 'told',
    title: 'You are told',
    caption: 'A policy is a rule about who hears about what. A channel with no policy sends nothing, and a policy with no channel reaches nobody.',
    steps: [
      { id: 'created', label: 'Incident created', sublabel: 'or escalated', icon: Siren, to: '/incidents', perm: 'incidents:read' },
      { id: 'policy', label: 'A policy matches', sublabel: 'severity, system, category', icon: Bell, to: '/notifications', perm: 'integrations:read' },
      { id: 'channel', label: 'A channel delivers', sublabel: 'e-mail, chat, webhook…', icon: Mail, to: '/notifications', perm: 'integrations:read' },
      { id: 'you', label: 'You are told', sublabel: 'the delivery log shows it', icon: UserCheck, to: '/notifications?tab=deliveries', perm: 'integrations:read' },
    ],
  },
];

export interface GlossaryEntry {
  term: string;
  text: string;
  to: string;
  label: string;
  perm: Permission;
}

export const GLOSSARY: GlossaryEntry[] = [
  { term: 'System', text: 'A group of computers you look after together, such as a site or an application. Agents belong to a system, and you can filter most pages by it.', to: '/systems', label: 'Open Systems', perm: 'systems:read' },
  { term: 'Agent', text: 'The small program installed on a host. It collects events and sends them to the server over a mutually authenticated TLS connection.', to: '/agents', label: 'Open Agents', perm: 'agents:read' },
  { term: 'Module', text: 'One data source or feature. On a host a module collects one kind of event (processes, logins, files); on the server a module does a job such as detection. Each can be switched on or off.', to: '/modules', label: 'Open Modules', perm: 'modules:read' },
  { term: 'Event', text: 'One normalised record of something that happened on a host, such as a process starting or a failed login.', to: '/logs', label: 'Open Events', perm: 'events:read' },
  { term: 'Detection', text: 'One hit of a rule on the events. Detections are stored; a suppressed one is kept but goes no further.', to: '/rules', label: 'Open Detection Rules', perm: 'rules:read' },
  { term: 'Rule', text: 'A condition on events, or on counts, sequences or silence, that says what is suspicious. A built-in pack ships with ILIOS and you can add your own.', to: '/rules', label: 'Open Detection Rules', perm: 'rules:read' },
  { term: 'Incident', text: 'What you work on: related detections grouped together, with a severity, a status, a timeline and an owner.', to: '/incidents', label: 'Open Incidents', perm: 'incidents:read' },
  { term: 'Approval', text: 'A person’s decision that lets a proposed response action run. Only administrators approve, and by default nobody approves an action they proposed themselves.', to: '/approvals', label: 'Open Approvals', perm: 'remediation:read' },
  { term: 'Remediation', text: 'A response action for an incident. It is proposed, approved, then carried out by the server or by you as a manual task; there is no automatic remediation.', to: '/approvals', label: 'Open Approvals', perm: 'remediation:read' },
  { term: 'Policy', text: 'A notification policy: which incidents (by severity, system and category) go to which channels, with throttling and de-duplication.', to: '/notifications', label: 'Open Notifications', perm: 'integrations:read' },
  { term: 'Channel', text: 'Where a notification goes: e-mail, chat, a webhook and other kinds. A channel sends nothing until a policy points at it.', to: '/notifications', label: 'Open Notifications', perm: 'integrations:read' },
  { term: 'Provider', text: 'A language-model service (or a local model) that AI analysis can use. Optional: you choose which providers to add and what data may be sent to them.', to: '/ai/providers', label: 'Open AI providers', perm: 'ai:read' },
];

/** "Where to go next": a task, the page, and who may do it. */
export const NEXT_STEPS: { text: string; to: string; perm: Permission }[] = [
  { text: 'Add your first computer', to: '/agents/enroll', perm: 'agents:enroll' },
  { text: 'See what is open right now', to: '/incidents', perm: 'incidents:read' },
  { text: 'Decide what is waiting for approval', to: '/approvals', perm: 'remediation:read' },
  { text: 'Set up who is told', to: '/notifications', perm: 'integrations:write' },
  { text: 'Turn on AI analysis', to: '/ai', perm: 'ai:write' },
  { text: 'Look at the detection rules', to: '/rules', perm: 'rules:read' },
];

export const DEPENDENCY_COLUMNS = ['Data sources', 'Events', 'Detection rules', 'Incidents', 'What follows'];

/**
 * What depends on what, as a layered graph: modules produce events, rules read events, incidents come from rules,
 * and AI, notifications and response all start from incidents. The sources that have no agent behind them are
 * marked off with dashed edges: nothing flows from them, so every rule that reads only them stays silent.
 */
export function buildDependencyGraph(f: OverviewFacts): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const o = f.overview;
  const a: Access = f.access;
  const link = (to: string, ok: boolean) => (ok ? to : undefined);
  const pipe = new Map(buildPipeline(f).nodes.map((n) => [n.id, n]));
  const hc = hostCounts(f);
  const osTotal = (os: 'windows' | 'linux'): number | null => (hc ? hc[os] : null);
  const agentsTotal = hc ? hc.total : null;
  const source = (id: string, label: string, sublabel: string, has: number | null, noneText: string): FlowNode => ({
    id,
    label,
    sublabel: has === 0 ? noneText : sublabel,
    tone: has === null ? 'neutral' : has > 0 ? 'ok' : 'off',
    column: 0,
    to: link('/modules', a.agents),
  });
  const evTotal = o?.events?.total;
  const nodes: FlowNode[] = [
    source('win', 'Windows modules', 'windows.* on Windows agents', osTotal('windows'), 'no Windows agent enrolled'),
    source('lin', 'Linux modules', 'linux.* on Linux agents', osTotal('linux'), 'no Linux agent enrolled'),
    source('any', 'Cross-platform modules', 'agent.* on every agent', agentsTotal, 'no agent enrolled'),
    {
      id: 'events',
      label: 'Events',
      column: 1,
      value: evTotal === undefined ? undefined : formatCompact(evTotal),
      sublabel: evTotal === undefined ? 'one common shape' : `in ${f.range}`,
      tone: evTotal === undefined ? 'neutral' : evTotal > 0 ? 'ok' : 'off',
      to: link('/logs', a.events),
    },
    { id: 'match', label: 'Match rules', sublabel: 'one event matches', column: 2, to: link('/rules', a.rules) },
    { id: 'count', label: 'Threshold, sequence, absence', sublabel: 'counts, order, silence', column: 2, to: link('/rules', a.rules) },
    { id: 'behaviour', label: 'Behaviour baselines', sublabel: 'unusual for this host', column: 2, to: link('/rules', a.rules) },
    { id: 'intel', label: 'Threat intelligence', sublabel: 'known-bad indicators', column: 2, to: link('/rules', a.rules) },
    { ...pipe.get('incidents')!, id: 'incidents', column: 3 },
    { ...pipe.get('ai')!, id: 'ai', column: 4 },
    { ...pipe.get('notify')!, id: 'notify', column: 4 },
    { ...pipe.get('response')!, id: 'response', column: 4 },
  ];
  const off = (id: string) => nodes.find((n) => n.id === id)?.tone === 'off';
  const edges: FlowEdge[] = [];
  for (const s of ['win', 'lin', 'any']) edges.push({ from: s, to: 'events', dashed: off(s) || undefined, muted: off(s) || undefined });
  for (const r of ['match', 'count', 'behaviour', 'intel']) {
    edges.push({ from: 'events', to: r });
    edges.push({ from: r, to: 'incidents' });
  }
  for (const t of ['ai', 'notify', 'response']) edges.push({ from: 'incidents', to: t, dashed: off(t) || undefined, muted: off(t) || undefined });
  return { nodes, edges };
}
