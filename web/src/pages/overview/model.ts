// Pure logic of the Overview: facts about this installation -> the living pipeline (nodes and edges for
// FlowDiagram) and the one-sentence summary. No React, no fetching: `useOverviewFacts` gathers the facts.
// "unknown" (no permission, query failed) is `null` everywhere and shows as a neutral node without a number.

import { Bell, Bot, ClipboardCheck, Radio, ScrollText, ShieldAlert, Siren, type LucideIcon } from 'lucide-react';
import { SEVERITIES, type Agent, type AiStatusResponse, type DashboardOverview, type NotificationChannel, type NotificationPolicy, type PipelineStats, type Severity } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { formatCompact, formatCount, formatNumber, humanize } from '../../lib/format';
import { SEVERITY_LABEL } from '../../lib/severity';
import { computerCounts, hostAgents } from '../agents/agentGroups';
import { aiProblem, buildAttentionRows, type AttentionRow } from './NeedsAttention';
import { notificationsConfigured } from './GetStarted';

/** What the signed-in user may do (derived from `useAuth().can`). */
export interface Access {
  agents: boolean;
  enroll: boolean;
  events: boolean;
  rules: boolean;
  incidents: boolean;
  ai: boolean;
  aiWrite: boolean;
  integrations: boolean;
  integrationsWrite: boolean;
  remediation: boolean;
}

export const NO_ACCESS: Access = {
  agents: false,
  enroll: false,
  events: false,
  rules: false,
  incidents: false,
  ai: false,
  aiWrite: false,
  integrations: false,
  integrationsWrite: false,
  remediation: false,
};

export interface OverviewFacts {
  /** `undefined` until loaded (or not permitted). */
  overview: DashboardOverview | undefined;
  range: string;
  systemId?: string;
  /** Agent identities (`/agents`), for counting computers; `null` = not readable. */
  agents: Agent[] | null;
  /** `null` = unknown. */
  stats: PipelineStats | null;
  ai: AiStatusResponse | null;
  channels: NotificationChannel[] | null;
  policies: NotificationPolicy[] | null;
  failedDeliveries: number | null;
  unassignedSevere: number | null;
  approvals: { proposed: number; tasks: number } | null;
  /** Remediation actions that finished successfully (all time). */
  actionsDone: number | null;
  access: Access;
}

export type StageId = 'hosts' | 'events' | 'rules' | 'incidents' | 'ai' | 'response' | 'notify';

export interface PipelineModel {
  nodes: FlowNode[];
  edges: FlowEdge[];
}

const ICONS: Record<StageId, LucideIcon> = {
  hosts: Radio,
  events: ScrollText,
  rules: ShieldAlert,
  incidents: Siren,
  ai: Bot,
  response: ClipboardCheck,
  notify: Bell,
};

export const STAGE_LABEL: Record<StageId, string> = {
  hosts: 'Hosts',
  events: 'Events',
  rules: 'Detection rules',
  incidents: 'Incidents',
  ai: 'AI analysis',
  response: 'Response',
  notify: 'Notifications',
};

export interface HostCounts {
  total: number;
  online: number;
  offline: number;
  /** How many of the offline ones are marked as often switched off: they need nobody's attention. */
  away: number;
  windows: number;
  linux: number;
}

/**
 * The one definition of "hosts" on the Overview: computers (one per machine id, see agents/agentGroups) when the
 * agent list is readable, otherwise the server's aggregate, which counts agent identities.
 */
export function hostCounts(f: Pick<OverviewFacts, 'agents' | 'overview' | 'systemId'>): HostCounts | null {
  if (f.agents) {
    const list = f.systemId ? f.agents.filter((a) => a.system_id === f.systemId) : f.agents;
    const c = computerCounts(list);
    const cur = hostAgents(list);
    return { total: c.total, online: c.reporting, offline: c.total - c.reporting, away: c.away, windows: cur.filter((a) => a.os_family === 'windows').length, linux: cur.filter((a) => a.os_family === 'linux').length };
  }
  const a = f.overview?.agents;
  if (!a) return null;
  const os = (v: unknown) => (typeof v === 'number' ? v : ((v as { total?: number } | undefined)?.total ?? 0));
  return { total: a.total ?? 0, online: a.online ?? 0, offline: a.offline ?? 0, away: 0, windows: os(a.by_os?.windows), linux: os(a.by_os?.linux) };
}

/** The most severe level with a non-zero count, or null. */
export function highestSeverity(by: Partial<Record<string, number>> | undefined): Severity | null {
  for (const s of [...SEVERITIES].reverse()) if ((by?.[s] ?? 0) > 0) return s;
  return null;
}

function topCategory(by: Record<string, number> | undefined): string | null {
  const top = Object.entries(by ?? {}).sort((a, b) => b[1] - a[1])[0];
  return top && top[1] > 0 ? top[0] : null;
}

function aiShortProblem(s: AiStatusResponse): string | null {
  if (!aiProblem(s)) return null;
  if (!s.service_running) return 'service not running';
  if (Object.values(s.breakers ?? {}).some((b) => b?.open)) return 'a provider is failing';
  if ((s.routes_configured ?? 0) === 0) return 'no model ready';
  return `${formatNumber(s.analyses_24h?.error ?? 0)} failed in 24h`;
}

function stage(id: StageId, node: Omit<FlowNode, 'id' | 'label' | 'icon'>): FlowNode {
  return { id, label: STAGE_LABEL[id], icon: ICONS[id], ...node };
}

/** The seven stages of the living pipeline, with the state of this installation. */
export function buildPipeline(f: OverviewFacts): PipelineModel {
  const o = f.overview;
  const a = f.access;
  const range = f.range;

  // Hosts ---------------------------------------------------------------
  const hc = hostCounts(f);
  let hosts: FlowNode;
  if (!o || !hc) hosts = stage('hosts', { tone: 'neutral', sublabel: 'No data yet', to: a.agents ? '/agents' : undefined });
  else if (hc.total === 0) {
    hosts = stage('hosts', {
      tone: 'off',
      value: '0',
      sublabel: 'No agents enrolled yet',
      to: a.agents ? '/agents' : undefined,
      action: a.enroll ? { label: 'Add computer', to: '/agents/enroll' } : undefined,
    });
  } else {
    const off = hc.offline;
    hosts = stage('hosts', {
      tone: off === hc.away ? 'ok' : hc.online === 0 ? 'bad' : 'warn',
      value: `${formatNumber(hc.online)} / ${formatNumber(hc.total)}`,
      sublabel: off === 0 ? 'all agents reporting' : off === hc.away ? 'the others are often switched off' : `${formatNumber(off - hc.away)} not reporting`,
      to: a.agents ? (off > 0 ? `/agents?online=false${f.systemId ? `&system_id=${encodeURIComponent(f.systemId)}` : ''}` : '/agents') : undefined,
    });
  }

  // Events --------------------------------------------------------------
  const evTotal = o?.events?.total ?? 0;
  const evTop = topCategory(o?.events?.by_category);
  let events: FlowNode;
  if (!o) events = stage('events', { tone: 'neutral', sublabel: 'No data yet', to: a.events ? '/logs' : undefined });
  else if (evTotal === 0) {
    events = stage('events', {
      tone: (hc?.online ?? 0) > 0 ? 'warn' : 'off',
      value: '0',
      sublabel: (hc?.online ?? 0) > 0 ? `nothing collected in ${range}` : 'nothing is collected yet',
      to: a.events ? '/logs' : undefined,
    });
  } else {
    events = stage('events', {
      tone: 'ok',
      value: formatCompact(evTotal),
      sublabel: `in ${range}${evTop ? `, mostly ${humanize(evTop).toLowerCase()}` : ''}`,
      to: a.events ? '/logs' : undefined,
    });
  }

  // Detection rules -----------------------------------------------------
  const detections = o?.detections?.total;
  const detText = detections === undefined ? undefined : `${formatCount(detections, 'detection')} in ${range}`;
  let rules: FlowNode;
  if (!f.stats) {
    rules = stage('rules', { tone: 'neutral', sublabel: detText, to: a.rules ? '/rules' : undefined });
  } else {
    const loaded = f.stats.rules?.loaded ?? 0;
    const rejected = Array.isArray(f.stats.rules?.rejected) ? f.stats.rules.rejected.length : 0;
    if (loaded === 0) {
      rules = stage('rules', { tone: 'bad', value: '0', sublabel: 'no rules on: nothing can be detected', to: '/rules' });
    } else {
      rules = stage('rules', {
        tone: rejected > 0 ? 'warn' : 'ok',
        value: formatNumber(loaded),
        sublabel: `rules on${detText ? `, ${detText}` : ''}${rejected > 0 ? `, ${formatCount(rejected, 'rule')} rejected` : ''}`,
        to: '/rules',
      });
    }
  }

  // Incidents -----------------------------------------------------------
  let incidents: FlowNode;
  if (!o) incidents = stage('incidents', { tone: 'neutral', sublabel: 'No data yet', to: a.incidents ? '/incidents' : undefined });
  else {
    const open = o.incidents?.open ?? 0;
    const top = highestSeverity(o.incidents?.by_severity);
    const u = f.unassignedSevere ?? 0;
    incidents = stage('incidents', {
      tone: top === 'critical' || top === 'high' ? 'bad' : open > 0 ? 'warn' : 'ok',
      value: formatNumber(open),
      sublabel: open === 0 ? 'none open' : `highest: ${top ? SEVERITY_LABEL[top] : 'unknown'}${u > 0 ? `, ${u} without an owner` : ''}`,
      to: a.incidents ? '/incidents' : undefined,
    });
  }

  // AI analysis ---------------------------------------------------------
  let ai: FlowNode;
  if (!f.ai) ai = stage('ai', { tone: 'neutral', sublabel: a.ai ? 'status unknown' : undefined, to: a.ai ? '/ai' : undefined });
  else if (!f.ai.enabled) {
    ai = stage('ai', {
      tone: 'off',
      value: 'Off',
      sublabel: 'incidents are not explained by an LLM',
      to: '/ai',
      action: a.aiWrite ? { label: 'Turn on AI analysis', to: '/ai' } : undefined,
    });
  } else {
    const problem = aiShortProblem(f.ai);
    ai = stage('ai', {
      tone: problem ? 'warn' : 'ok',
      value: 'On',
      sublabel: problem ?? `${formatNumber(f.ai.analyses_24h?.ok ?? 0)} analysed in 24h`,
      to: '/ai',
    });
  }

  // Response ------------------------------------------------------------
  let response: FlowNode;
  if (!f.approvals) response = stage('response', { tone: 'neutral', to: a.remediation ? '/approvals' : undefined });
  else {
    const waiting = f.approvals.proposed + f.approvals.tasks;
    const done = f.actionsDone === null ? '' : `, ${formatNumber(f.actionsDone)} done`;
    response = stage('response', {
      tone: waiting > 0 ? 'warn' : 'ok',
      value: formatNumber(waiting),
      sublabel: waiting > 0 ? `waiting for you${done}` : `nothing waiting${done}`,
      to: '/approvals',
    });
  }

  // Notifications -------------------------------------------------------
  let notify: FlowNode;
  if (!f.channels || !f.policies) notify = stage('notify', { tone: 'neutral', to: a.integrations ? '/notifications' : undefined });
  else if (!notificationsConfigured(f.channels, f.policies)) {
    notify = stage('notify', {
      tone: 'off',
      value: 'Off',
      sublabel: f.channels.some((c) => c.enabled) ? 'no policy sends to a channel' : 'nobody is told about incidents',
      to: '/notifications',
      action: a.integrationsWrite ? { label: 'Set up notifications', to: '/notifications' } : undefined,
    });
  } else {
    const ch = f.channels.filter((c) => c.enabled).length;
    const pol = f.policies.filter((p) => p.enabled).length;
    const failed = f.failedDeliveries ?? 0;
    notify = stage('notify', {
      tone: failed > 0 ? 'warn' : 'ok',
      value: formatNumber(ch),
      sublabel: `${ch === 1 ? 'channel' : 'channels'}, ${formatCount(pol, 'policy', 'policies')}${failed > 0 ? `; ${failed} failed in 24h` : ''}`,
      to: failed > 0 ? '/notifications?tab=deliveries' : '/notifications',
    });
  }

  const nodes = [hosts, events, rules, incidents, ai, response, notify];
  const edges: FlowEdge[] = nodes.slice(0, -1).map((n, i) => {
    const next = nodes[i + 1]!;
    // an edge into a stage that is off is drawn as a dashed, muted line: nothing flows there
    const quiet = next.tone === 'off' || (i === 0 && evTotal === 0 && !!o);
    const label =
      i === 0 && evTotal > 0 ? `${formatCompact(evTotal)} events` : i === 1 && (detections ?? 0) > 0 ? `${formatCompact(detections)} detections` : undefined;
    return { from: n.id, to: next.id, label, dashed: quiet || undefined, muted: quiet || undefined };
  });
  return { nodes, edges };
}

// ---------------------------------------------------------------------------
// The one sentence
// ---------------------------------------------------------------------------

export interface SummaryAction {
  label: string;
  to: string;
}

export interface SummaryModel {
  tone: Tone;
  /** The whole sentence (one or two sentences, plain words). */
  text: string;
  /** At most two links: where to go to deal with what the sentence says. */
  actions: SummaryAction[];
  /** Attention-row keys the sentence already says: the list below leaves them out. */
  covered: string[];
}

interface Clause {
  key: string;
  text: string;
  tone: 'bad' | 'warn';
  action?: SummaryAction;
}

const MAX_PROBLEMS = 2;

/**
 * Builds the lead sentence from the same data as the pipeline and the attention rows. At most two problems are
 * spoken (the worst first); the others stay in the "Needs attention" list.
 */
export function buildSummary(f: OverviewFacts): SummaryModel | null {
  const o = f.overview;
  if (!o) return null;
  const hc = hostCounts(f) ?? { total: 0, online: 0, offline: 0, away: 0, windows: 0, linux: 0 };
  const { total, online } = hc;
  const offline = hc.offline - hc.away;
  const open = o.incidents?.open ?? 0;
  const u = f.unassignedSevere;

  const rows = buildAttentionRows({
    agentsOffline: offline,
    systemId: f.systemId,
    unassignedSevere: f.unassignedSevere ?? undefined,
    approvals: f.approvals ?? undefined,
    failedDeliveries: f.failedDeliveries ?? undefined,
    ai: f.ai ?? undefined,
  });
  const row = (key: string): AttentionRow | undefined => rows.find((r) => r.key === key);

  const problems: Clause[] = [];
  let incidentClause: string | null = null;

  if (total === 0) {
    problems.push({
      key: 'noagents',
      text: 'No agents are enrolled yet, so ILIOS has nothing to watch.',
      tone: 'warn',
      action: f.access.enroll ? { label: 'Add computer', to: '/agents/enroll' } : undefined,
    });
  }

  const incidentsRow = row('incidents');
  if (open > 0) {
    const n = formatCount(open, 'incident');
    const be = open === 1 ? 'is' : 'are';
    if (u !== null && u > 0 && incidentsRow) {
      problems.push({
        key: 'incidents',
        text: `${n} ${be} open; ${formatCount(u, 'high or critical incident')} ${u === 1 ? 'has' : 'have'} no owner.`,
        tone: 'bad',
        action: { label: 'Review incidents', to: incidentsRow.to },
      });
    } else {
      const severe = (o.incidents?.by_severity?.high ?? 0) + (o.incidents?.by_severity?.critical ?? 0);
      incidentClause =
        u === 0 && severe > 0 ? `${n} ${be} open and every high or critical one has an owner.` : `${n} ${be} open.`;
    }
  }

  const agentsRow = row('agents');
  if (agentsRow && total > 0) {
    problems.push({
      key: 'agents',
      text: online === 0 ? (total === 1 ? 'Your only agent is not reporting.' : `None of your ${total} agents is reporting.`) : `${offline} of ${formatCount(total, 'agent')} ${offline === 1 ? 'is' : 'are'} not reporting.`,
      tone: online === 0 ? 'bad' : 'warn',
      action: { label: 'Review agents', to: agentsRow.to },
    });
  }
  for (const key of ['approvals', 'deliveries', 'ai'] as const) {
    const r = row(key);
    if (r) problems.push({ key, text: r.text, tone: r.tone === 'bad' ? 'bad' : 'warn', action: { label: r.action, to: r.to } });
  }

  // worst first; the order above is already the priority order, a "bad" clause moves ahead of a "warn" one
  const spoken = [...problems].sort((x, y) => Number(y.tone === 'bad') - Number(x.tone === 'bad')).slice(0, MAX_PROBLEMS);

  if (spoken.length === 0) {
    const reporting = `${formatCount(online, 'agent')} reporting`;
    if (open === 0) return { tone: 'ok', text: `Nothing needs you right now: ${reporting}, no open incidents.`, actions: [], covered: [] };
    return {
      tone: 'neutral',
      text: `${incidentClause} Nothing else needs you right now: ${reporting}.`,
      actions: [{ label: 'Open incidents', to: '/incidents' }],
      covered: [],
    };
  }

  const parts = spoken.map((c) => c.text);
  // the incident count leads, even when the incidents clause is informational and not itself a problem
  if (incidentClause) parts.unshift(incidentClause);
  return {
    tone: spoken.some((c) => c.tone === 'bad') ? 'bad' : 'warn',
    text: parts.join(' '),
    actions: spoken.flatMap((c) => (c.action ? [c.action] : [])),
    covered: spoken.map((c) => c.key),
  };
}

function unexpectedlyOffline(f: OverviewFacts): number {
  const hc = hostCounts(f);
  return hc ? hc.offline - hc.away : 0;
}

/** Attention rows the sentence does not already say. */
export function remainingAttention(f: OverviewFacts, covered: readonly string[]): AttentionRow[] {
  return buildAttentionRows({
    agentsOffline: unexpectedlyOffline(f),
    systemId: f.systemId,
    unassignedSevere: f.unassignedSevere ?? undefined,
    approvals: f.approvals ?? undefined,
    failedDeliveries: f.failedDeliveries ?? undefined,
    ai: f.ai ?? undefined,
  }).filter((r) => !covered.includes(r.key));
}
