// Content of "How ILIOS works": the words, the three stories and the dependency graph. Written against
// docs/architecture/ARCHITECTURE.md (sections 1, 3, 4, 6 "Event-to-incident pipeline") and docs/admin/ADMIN_GUIDE.md
// (sections 6 to 9); where those say "there is no automatic remediation" the text says so too.

import { Bell, Bot, ClipboardCheck, Cpu, Mail, Puzzle, Radio, ScrollText, ShieldAlert, Siren, Target, UserCheck, type LucideIcon } from 'lucide-react';
import type { Permission } from '../../api/types';
import type { FlowEdge, FlowNode } from '../../components/FlowDiagram';
import { formatCompact } from '../../lib/format';
import { buildPipeline, hostCounts, inRange, type Access, type OverviewFacts, type StageId } from '../overview/model';
import { t, tc } from '../../i18n';

/** Two plain sentences per stage: what it is, what you do there. */
export const STAGE_COPY: Record<StageId, { what: string; todo: string }> = {
  hosts: {
    what: t('Hosts are the computers you watch. Each one runs an ILIOS agent that collects events and reports to the server over a mutually authenticated TLS link.'),
    todo: t('You add a computer once with an install code, then keep an eye on whether it is still reporting.'),
  },
  events: {
    what: t('An event is one normalised record of something that happened on a host: a process started, a login failed, a file changed. Every collector writes the same shape, so rules and people read them the same way.'),
    todo: t('You search and filter events when you investigate; most of the time you will not need to look at them one by one.'),
  },
  rules: {
    what: t('Detection rules read the stream of events and decide what is suspicious. A hit of a rule is called a detection; ILIOS ships a built-in pack and also checks counts, sequences, silence, behaviour baselines and threat-intelligence indicators.'),
    todo: t('You switch rules on or off, write your own, and test them against stored events before you trust them.'),
  },
  incidents: {
    what: t('Related detections are grouped into one incident, so a burst of alerts becomes one thing to deal with. An incident has a severity, a status, a timeline and the evidence behind it.'),
    todo: t('You take ownership, work out what happened, record your decision and set the status until it is resolved.'),
  },
  ai: {
    what: t('Optionally, a language model that you configure explains an incident and suggests next steps. It never changes a status, closes an incident or approves anything.'),
    todo: t('You choose the providers and what data may leave the server, then read its explanation as a second opinion.'),
  },
  response: {
    what: t('A response action (disable an agent, block an address, kill a process…) is proposed by you or by the AI, and nothing runs until an administrator approves it. There is no automatic remediation.'),
    todo: t('You approve or reject proposals; for a manual action you carry out the task yourself and record how it went.'),
  },
  notify: {
    what: t('Notification policies decide which incidents are sent to which channels (e-mail, chat, webhook and others), with throttling and de-duplication so you are not flooded.'),
    todo: t('You set up a channel and a policy once, so that you do not have to watch this screen.'),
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
    title: t('Something suspicious happens'),
    caption: t('From a thing that happens on a computer to something you can work on. This takes seconds and needs nobody.'),
    steps: [
      { id: 'module', label: t('A module on a host'), sublabel: t('watches processes, logins, files…'), icon: Puzzle, to: '/modules', perm: 'modules:read' },
      { id: 'agent', label: t('The agent'), sublabel: t('sends it to the server'), icon: Radio, to: '/agents', perm: 'agents:read' },
      { id: 'event', label: t('An event'), sublabel: t('stored in a common shape'), icon: ScrollText, to: '/logs', perm: 'events:read' },
      { id: 'rule', label: t('A rule matches'), sublabel: t('it looks suspicious'), icon: ShieldAlert, to: '/rules', perm: 'rules:read' },
      { id: 'detection', label: t('A detection'), sublabel: t('one stored hit'), icon: Target, to: '/rules', perm: 'rules:read' },
      { id: 'incident', label: t('An incident'), sublabel: t('related hits grouped'), icon: Siren, to: '/incidents', perm: 'incidents:read' },
    ],
  },
  {
    id: 'deal',
    title: t('You deal with it'),
    caption:
      t('AI is optional. A server action runs when it is approved; a manual action becomes a task you carry out and report back. Nothing is done to a host behind your back.'),
    steps: [
      { id: 'open', label: t('Incident opens'), sublabel: t('you see it here'), icon: Siren, to: '/incidents', perm: 'incidents:read' },
      { id: 'ai', label: t('AI explains'), sublabel: t('if you turned it on'), icon: Bot, to: '/ai', perm: 'ai:read' },
      { id: 'decide', label: t('You decide'), sublabel: t('real, false alarm, benign…'), icon: UserCheck, to: '/incidents', perm: 'incidents:read' },
      { id: 'propose', label: t('Action proposed'), sublabel: t('by you or the AI'), icon: ClipboardCheck, to: '/approvals', perm: 'remediation:read' },
      { id: 'approve', label: t('An admin approves'), sublabel: t('no approval, no action'), icon: ClipboardCheck, to: '/approvals', perm: 'remediation:read' },
      { id: 'done', label: t('Carried out'), sublabel: t('result recorded, you resolve'), icon: Cpu, to: '/approvals', perm: 'remediation:read' },
    ],
  },
  {
    id: 'told',
    title: t('You are told'),
    caption: t('A policy is a rule about who hears about what. A channel with no policy sends nothing, and a policy with no channel reaches nobody.'),
    steps: [
      { id: 'created', label: t('Incident created'), sublabel: t('or escalated'), icon: Siren, to: '/incidents', perm: 'incidents:read' },
      { id: 'policy', label: t('A policy matches'), sublabel: t('severity, system, category'), icon: Bell, to: '/notifications', perm: 'integrations:read' },
      { id: 'channel', label: t('A channel delivers'), sublabel: t('e-mail, chat, webhook…'), icon: Mail, to: '/notifications', perm: 'integrations:read' },
      { id: 'you', label: t('You are told'), sublabel: t('the delivery log shows it'), icon: UserCheck, to: '/notifications?tab=deliveries', perm: 'integrations:read' },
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
  { term: t('System'), text: t('A group of computers you look after together, such as a site or an application. Agents belong to a system, and you can filter most pages by it.'), to: '/systems', label: t('Open Systems'), perm: 'systems:read' },
  { term: t('Agent'), text: t('The small program installed on a host. It collects events and sends them to the server over a mutually authenticated TLS connection.'), to: '/agents', label: t('Open Agents'), perm: 'agents:read' },
  { term: t('Module'), text: t('One data source or feature. On a host a module collects one kind of event (processes, logins, files); on the server a module does a job such as detection. Each can be switched on or off.'), to: '/modules', label: t('Open Modules'), perm: 'modules:read' },
  { term: t('Event'), text: t('One normalised record of something that happened on a host, such as a process starting or a failed login.'), to: '/logs', label: t('Open Events'), perm: 'events:read' },
  { term: tc('one hit of a rule', 'Detection'), text: t('One hit of a rule on the events. Detections are stored; a suppressed one is kept but goes no further.'), to: '/rules', label: t('Open Detection Rules'), perm: 'rules:read' },
  { term: t('Rule'), text: t('A condition on events, or on counts, sequences or silence, that says what is suspicious. A built-in pack ships with ILIOS and you can add your own.'), to: '/rules', label: t('Open Detection Rules'), perm: 'rules:read' },
  { term: t('Incident'), text: t('What you work on: related detections grouped together, with a severity, a status, a timeline and an owner.'), to: '/incidents', label: t('Open Incidents'), perm: 'incidents:read' },
  { term: t('Approval'), text: t('A person’s decision that lets a proposed response action run. Only administrators approve, and by default nobody approves an action they proposed themselves.'), to: '/approvals', label: t('Open Approvals'), perm: 'remediation:read' },
  { term: t('Remediation'), text: t('A response action for an incident. It is proposed, approved, then carried out by the server, by the agent on the computer or by you as a manual task; there is no automatic remediation.'), to: '/approvals', label: t('Open Approvals'), perm: 'remediation:read' },
  { term: t('Policy'), text: t('A notification policy: which incidents (by severity, system and category) go to which channels, with throttling and de-duplication.'), to: '/notifications', label: t('Open Notifications'), perm: 'integrations:read' },
  { term: t('Channel'), text: t('Where a notification goes: e-mail, chat, a webhook and other kinds. A channel sends nothing until a policy points at it.'), to: '/notifications', label: t('Open Notifications'), perm: 'integrations:read' },
  { term: t('Provider'), text: t('A language-model service (or a local model) that AI analysis can use. Optional: you choose which providers to add and what data may be sent to them.'), to: '/ai/providers', label: t('Open AI providers'), perm: 'ai:read' },
];

/** "Where to go next": a task, the page, and who may do it. */
export const NEXT_STEPS: { text: string; to: string; perm: Permission }[] = [
  { text: t('Add your first computer'), to: '/agents/enroll', perm: 'agents:enroll' },
  { text: t('See what is open right now'), to: '/incidents', perm: 'incidents:read' },
  { text: t('Decide what is waiting for approval'), to: '/approvals', perm: 'remediation:read' },
  { text: t('Set up who is told'), to: '/notifications', perm: 'integrations:write' },
  { text: t('Turn on AI analysis'), to: '/ai', perm: 'ai:write' },
  { text: t('Look at the detection rules'), to: '/rules', perm: 'rules:read' },
];

export const DEPENDENCY_COLUMNS = [t('Data sources'), t('Events'), t('Detection rules'), t('Incidents'), t('What follows')];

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
    source('win', t('Windows modules'), t('windows.* on Windows agents'), osTotal('windows'), t('no Windows agent enrolled')),
    source('lin', t('Linux modules'), t('linux.* on Linux agents'), osTotal('linux'), t('no Linux agent enrolled')),
    source('any', t('Cross-platform modules'), t('agent.* on every agent'), agentsTotal, t('no agent enrolled')),
    {
      id: 'events',
      label: t('Events'),
      column: 1,
      value: evTotal === undefined ? undefined : formatCompact(evTotal),
      sublabel: evTotal === undefined ? t('one common shape') : inRange(f.range),
      tone: evTotal === undefined ? 'neutral' : evTotal > 0 ? 'ok' : 'off',
      to: link('/logs', a.events),
    },
    { id: 'match', label: t('Match rules'), sublabel: t('one event matches'), column: 2, to: link('/rules', a.rules) },
    { id: 'count', label: t('Threshold, sequence, absence'), sublabel: t('counts, order, silence'), column: 2, to: link('/rules', a.rules) },
    { id: 'behaviour', label: t('Behaviour baselines'), sublabel: t('unusual for this host'), column: 2, to: link('/rules', a.rules) },
    { id: 'intel', label: t('Threat intelligence'), sublabel: t('known-bad indicators'), column: 2, to: link('/rules', a.rules) },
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
  for (const txt of ['ai', 'notify', 'response']) edges.push({ from: 'incidents', to: txt, dashed: off(txt) || undefined, muted: off(txt) || undefined });
  return { nodes, edges };
}
