// The picture of Notifications: when something happens (trigger) -> which policy listens -> which channel
// delivers. Built from the policies and channels the page already loads; nothing is invented. Pure functions so
// the nodes, the edges and the lead sentence are testable without a DOM.

import { Bell, BellRing, Mail, MessageSquare, Webhook, type LucideIcon } from 'lucide-react';
import { NOTIFICATION_TRIGGERS, type NotificationChannel, type NotificationPolicy } from '../../api/types';
import type { FlowEdge, FlowNode, Tone } from '../../components/FlowDiagram';
import { normalizeSeverity, severityRank, SEVERITY_LABEL } from '../../lib/severity';
import { describeThrottle, neverSent, policyScope, triggerLabel } from './notify';
import { listAnd, t, tc, tn } from '../../i18n';

/** How many policies / channels are drawn; the rest is said in words ("and 37 more"). */
export const MAX_POLICIES = 14;
export const MAX_CHANNELS = 14;

export const FLOW_COLUMNS = [t('When this happens'), t('Policy'), t('Channel')] as const;

const KIND_ICON: Record<string, LucideIcon> = {
  email: Mail,
  smtp: Mail,
  webhook: Webhook,
  telegram: MessageSquare,
  discord: MessageSquare,
  slack: MessageSquare,
  matrix: MessageSquare,
  ntfy: BellRing,
  gotify: BellRing,
};

export function kindIcon(kind: string): LucideIcon {
  return KIND_ICON[kind] ?? Bell;
}

/** "Low and above", "Critical only", "Every severity". */
export function severityWords(min: unknown): string {
  const s = normalizeSeverity(min);
  if (s === 'info') return t('Every severity');
  if (s === 'critical') return t('Critical only');
  return t('{severity} and above', { severity: SEVERITY_LABEL[s] });
}

/** The channel's own health, from what the API stores: its newest delivery and its newest test. */
export type ChannelState = 'ok' | 'failed' | 'never' | 'off';

export function channelState(c: NotificationChannel): ChannelState {
  if (!c.enabled) return 'off';
  if (c.last_delivery_status === 'failed' || (c.last_delivery_status !== 'sent' && c.last_test_ok === false)) return 'failed';
  if (c.last_delivery_status === 'sent') return 'ok';
  return 'never';
}

/** One short line saying how the channel is doing. */
export function channelStateWords(c: NotificationChannel): string {
  switch (channelState(c)) {
    case 'off':
      return t('turned off');
    case 'failed':
      return c.last_delivery_status === 'failed' ? t('last delivery failed') : t('last test failed');
    case 'ok':
      return t('last delivery ok');
    default:
      return c.last_test_ok === true ? t('tested ok, nothing sent yet') : t('never used');
  }
}

const STATE_TONE: Record<ChannelState, Tone> = { ok: 'ok', failed: 'bad', never: 'neutral', off: 'off' };


const LOWEST = ['info', 'low', 'medium', 'high', 'critical'];

/**
 * What a trigger node says about severity. The server (ilios-notify policy.rs, notify_service/mod.rs) compares a
 * policy's minimum with the incident's severity for incident triggers and remediation proposals, and with Low for
 * "agent came back online". It does not apply to "agent went offline" and to the state of ILIOS itself. `neverSent`
 * says which policies name a trigger in vain.
 */
export function triggerCaption(
  trigger: string,
  listening: readonly NotificationPolicy[],
  active: readonly NotificationPolicy[],
): { sublabel: string; tone: Tone | undefined; blocked: NotificationPolicy[] } {
  if (active.length === 0) {
    return { sublabel: listening.length ? t('only turned-off policies listen') : t('nobody is told'), tone: listening.length ? 'off' : undefined, blocked: [] };
  }
  if (trigger === 'agent_online' || trigger === 'agent_offline' || trigger === 'system_health') {
    const blocked = active.filter((p) => neverSent(trigger, p) !== null);
    const fires = active.filter((p) => !blocked.includes(p));
    if (fires.length === 0) return { sublabel: active.every((p) => severityRank(p.min_severity) > 1) && trigger === 'agent_online' ? t('never sent: it is always Low and every policy needs more') : t('never sent: the policy is limited to something else'), tone: 'warn', blocked };
    if (trigger === 'system_health') return { sublabel: t('or works again'), tone: undefined, blocked };
    return { sublabel: fires.some((p) => (p.system_ids ?? []).length === 0) ? t('all systems') : t('some systems only'), tone: undefined, blocked };
  }
  const everywhere = active.some((p) => (p.system_ids ?? []).length === 0 && (p.categories ?? []).length === 0);
  const where = everywhere ? t('all systems') : t('some systems only');
  const lowest = active.reduce((m, p) => Math.min(m, severityRank(p.min_severity)), 4);
  return { sublabel: `${severityWords(LOWEST[lowest])}, ${where}`, tone: undefined, blocked: [] };
}

export interface RoutingGraph {
  nodes: FlowNode[];
  edges: FlowEdge[];
  /** Policies / channels that exist but are not drawn (capped). */
  hidden: { policies: number; channels: number };
}

export interface GraphOptions {
  sysName: (id: string) => string;
  kindLabel: (kind: string) => string;
  /** Link for a node (`policy` / `channel` + id); the page decides what opening means. */
  href?: (kind: 'policy' | 'channel', id: string) => string;
}

const byName = <T extends { name: string }>(a: T, b: T) => a.name.localeCompare(b.name);

/** Enabled policies first (they are the ones that matter), then by name. */
function orderPolicies(policies: readonly NotificationPolicy[]): NotificationPolicy[] {
  return [...policies].sort((a, b) => Number(b.enabled) - Number(a.enabled) || byName(a, b));
}

export function buildRoutingGraph(policies: readonly NotificationPolicy[], channels: readonly NotificationChannel[], opts: GraphOptions): RoutingGraph {
  const orderedPolicies = orderPolicies(policies);
  const shownPolicies = orderedPolicies.slice(0, MAX_POLICIES);
  const channelById = new Map(channels.map((c) => [c.id, c]));

  // channels the drawn policies point to come first, then the rest by name; so a cap never cuts a drawn edge
  const wanted = new Set(shownPolicies.flatMap((p) => p.channel_ids ?? []));
  const orderedChannels = [...channels].sort((a, b) => Number(wanted.has(b.id)) - Number(wanted.has(a.id)) || Number(b.enabled) - Number(a.enabled) || byName(a, b));
  const shownChannels = orderedChannels.slice(0, Math.max(MAX_CHANNELS, wanted.size));
  const drawnChannelIds = new Set(shownChannels.map((c) => c.id));

  const nodes: FlowNode[] = [];
  const edges: FlowEdge[] = [];

  // --- column 0: every trigger ILIOS can send, plus any unknown one a policy uses -----------------------------
  const neverMatch = new Set<string>();
  const triggers: string[] = [...NOTIFICATION_TRIGGERS];
  for (const p of shownPolicies) for (const txt of p.triggers ?? []) if (!triggers.includes(txt)) triggers.push(txt);
  for (const txt of triggers) {
    const listening = shownPolicies.filter((p) => (p.triggers ?? []).includes(txt));
    const active = listening.filter((p) => p.enabled);
    const { sublabel, tone, blocked } = triggerCaption(txt, listening, active);
    for (const p of blocked) neverMatch.add(`${txt}|${p.id}`);
    nodes.push({ id: `t:${txt}`, label: triggerLabel(txt), sublabel, tone, column: 0 });
  }

  // --- column 1: the policies --------------------------------------------------------------------------------
  for (const p of shownPolicies) {
    const chans = (p.channel_ids ?? []).map((id) => channelById.get(id)).filter((c): c is NotificationChannel => !!c);
    const sc = policyScope(p, opts.sysName);
    const th = describeThrottle(p.throttle_max, p.throttle_window_secs, p.dedup_window_secs);
    const noChannel = (p.channel_ids ?? []).length === 0;
    const onlyOff = !noChannel && chans.length > 0 && chans.every((c) => !c.enabled);
    const gaps = !p.enabled ? '' : noChannel ? t('Sends nowhere: no channel chosen.') : onlyOff ? t('Sends nowhere: its channels are turned off.') : '';
    nodes.push({
      id: `p:${p.id}`,
      label: p.name || t('Unnamed policy'),
      sublabel: `${gaps && `${gaps} `}${severityWords(p.min_severity)} · ${sc.text} · ${th.limit}`,
      value: p.enabled ? undefined : tc('policy', 'Off'),
      tone: !p.enabled ? 'off' : noChannel || onlyOff ? 'warn' : undefined,
      title: `${p.name}\n${sc.title}\n${th.text}`,
      to: opts.href?.('policy', p.id),
      column: 1,
    });
    for (const txt of p.triggers ?? []) {
      const dead = !p.enabled || neverMatch.has(`${txt}|${p.id}`);
      edges.push({ from: `t:${txt}`, to: `p:${p.id}`, dashed: dead, muted: dead });
    }
    for (const id of p.channel_ids ?? []) {
      const c = channelById.get(id);
      if (!c || !drawnChannelIds.has(id)) continue;
      const off = !p.enabled || !c.enabled;
      edges.push({ from: `p:${p.id}`, to: `c:${id}`, dashed: off, muted: off, tone: !off && channelState(c) === 'failed' ? 'bad' : undefined });
    }
  }

  // --- column 2: the channels --------------------------------------------------------------------------------
  for (const c of shownChannels) {
    const st = channelState(c);
    const used = policies.some((p) => (p.channel_ids ?? []).includes(c.id));
    const unusedNote = c.enabled && !policies.some((p) => p.enabled && (p.channel_ids ?? []).includes(c.id)) ? t('no active policy sends here') : '';
    nodes.push({
      id: `c:${c.id}`,
      label: c.name,
      icon: kindIcon(c.kind),
      sublabel: `${opts.kindLabel(c.kind)} · ${channelStateWords(c)}${unusedNote && ` · ${unusedNote}`}`,
      tone: STATE_TONE[st],
      title: used ? undefined : t('No policy points at this channel'),
      to: opts.href?.('channel', c.id),
      column: 2,
    });
  }

  return {
    nodes,
    edges,
    hidden: { policies: Math.max(0, policies.length - shownPolicies.length), channels: Math.max(0, channels.length - shownChannels.length) },
  };
}

// ---------------------------------------------------------------------------
// The lead sentence
// ---------------------------------------------------------------------------

export interface RoutingSummary {
  tone: Tone;
  text: string;
  /** Set when messages go out but none about ILIOS itself: the policy that could send them too, null = a new one. */
  addHealth?: NotificationPolicy | null;
}

/** What is sent, as the subject of "... go to 'mail'". */
const EVENT_WORDS: Record<string, string> = {
  incident_created: t('new incidents'),
  incident_escalated: t('incidents that become more severe'),
  incident_status_changed: t('incidents whose status changes'),
  incident_ai_analyzed: t('incidents analysed by AI'),
  agent_offline: t('computers that stop reporting'),
  agent_online: t('computers that report again'),
  remediation_pending: t('proposed actions that wait for approval'),
  system_health: t('problems of ILIOS itself'),
};

/** Triggers whose messages the minimum severity of a policy holds back (ilios-notify policy.rs). */
const BY_SEVERITY = new Set(['incident_created', 'incident_escalated', 'incident_status_changed', 'incident_ai_analyzed', 'remediation_pending']);

const quoted = (name: string) => t("'{name}'", { name });

function sentenceFor(p: NotificationPolicy, names: string[]): string {
  const triggers = (p.triggers ?? []).filter((x) => neverSent(x, p) === null);
  const values = { policy: p.name || t('without a name'), channels: listAnd(names.map(quoted)) };
  const sev = normalizeSeverity(p.min_severity);
  const severity = SEVERITY_LABEL[sev];
  const limited = sev === 'info' ? [] : triggers.filter((x) => BY_SEVERITY.has(x));
  const only = limited.length > 1 || (limited.length === 1 && triggers.length > 3);
  const limit = !only ? '' : sev === 'critical' ? t('Of the incidents, only those of Critical severity count.') : t('Incidents count from {severity} severity up.', { severity });
  const what = (x: string): string => {
    const events = EVENT_WORDS[x] ?? triggerLabel(x);
    if (only || !limited.includes(x)) return events;
    return sev === 'critical' ? t('{events} of Critical severity', { events }) : t('{events} from {severity} severity up', { events, severity });
  };
  const sentence =
    triggers.length >= NOTIFICATION_TRIGGERS.length
      ? t("Policy '{policy}': everything ILIOS can report goes to {channels}.", values)
      : triggers.length > 3
        ? tn(triggers.length, "Policy '{policy}': {n} kind of events goes to {channels}.", "Policy '{policy}': {n} kinds of events go to {channels}.", values)
        : t("Policy '{policy}': {events} go to {channels}.", { ...values, events: listAnd(triggers.map(what)) });
  return limit ? `${sentence} ${limit}` : sentence;
}

/** The sentence at the top of Notifications: what is routed where, then what is wrong. */
export function routingSummary(policies: readonly NotificationPolicy[], channels: readonly NotificationChannel[]): RoutingSummary {
  if (policies.length === 0 && channels.length === 0) {
    return { tone: 'warn', text: t('Nobody is told about anything yet. Add a channel (where messages go), then a policy (what is sent there).') };
  }
  const channelById = new Map(channels.map((c) => [c.id, c]));
  const active = policies.filter((p) => p.enabled);
  const parts: string[] = [];
  let tone: Tone = 'ok';

  const delivering = active.filter((p) => (p.triggers ?? []).some((x) => neverSent(x, p) === null) && (p.channel_ids ?? []).some((id) => channelById.get(id)?.enabled));
  if (active.length === 0) {
    parts.push(t('No notification will be sent: no policy is turned on.'));
    tone = 'warn';
  } else {
    for (const p of delivering.slice(0, 2)) {
      const names = (p.channel_ids ?? []).map((id) => channelById.get(id)).filter((c): c is NotificationChannel => !!c && c.enabled).map((c) => c.name);
      parts.push(sentenceFor(p, names));
    }
    if (delivering.length > 2) parts.push(tn(delivering.length - 2, '{n} other policy also delivers.', '{n} other policies also deliver.'));
  }

  const noChannel = active.filter((p) => !(p.channel_ids ?? []).some((id) => channelById.get(id)?.enabled));
  if (noChannel.length > 0 && active.length > 0) {
    parts.push(tn(noChannel.length, '{n} active policy has no working channel, so it sends nothing.', '{n} active policies have no working channel, so they send nothing.'));
    tone = 'warn';
  }

  const usedByActive = new Set(active.flatMap((p) => p.channel_ids ?? []));
  const unused = channels.filter((c) => c.enabled && !usedByActive.has(c.id));
  if (unused.length > 0) {
    parts.push(tn(unused.length, '{n} channel is not used by any active policy.', '{n} channels are not used by any active policy.'));
    if (tone === 'ok') tone = 'warn';
  }

  const failing = channels.filter((c) => channelState(c) === 'failed');
  if (failing.length === 1) {
    const c = failing[0]!;
    parts.push(c.last_delivery_status === 'failed' ? t("The last delivery to '{channel}' failed.", { channel: c.name }) : t("The last test to '{channel}' failed.", { channel: c.name }));
  } else if (failing.length > 1) {
    const names = listAnd(failing.slice(0, 3).map((c) => `'${c.name}'`));
    parts.push(
      failing.length > 3
        ? tn(failing.length, 'The last delivery to {n} channel failed ({names} and more).', 'The last delivery to {n} channels failed ({names} and more).', { names })
        : tn(failing.length, 'The last delivery to {n} channel failed ({names}).', 'The last delivery to {n} channels failed ({names}).', { names }),
    );
  }
  if (failing.length > 0) tone = 'bad';

  const health = delivering.some((p) => (p.triggers ?? []).includes('system_health') && neverSent('system_health', p) === null);
  if (delivering.length === 0 || health) return { tone, text: parts.join(' ') };
  parts.push(t('Nobody is told when ILIOS itself has a problem.'));
  return { tone: tone === 'ok' ? 'neutral' : tone, text: parts.join(' '), addHealth: delivering.find((p) => neverSent('system_health', p) === null) ?? null };
}
