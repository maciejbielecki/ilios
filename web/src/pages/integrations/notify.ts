import { useMemo } from 'react';
import { useApiQuery } from '../../api/hooks';
import type { NotificationChannel, NotificationDelivery, NotificationPolicy, Page } from '../../api/types';
import { humanize } from '../../lib/format';
import { severityRank } from '../../lib/severity';

const TRIGGER_LABEL: Record<string, string> = {
  incident_created: 'Incident created',
  incident_escalated: 'Incident escalated',
  incident_status_changed: 'Incident status changed',
  incident_ai_analyzed: 'Incident analysed by AI',
  agent_offline: 'Agent went offline',
  agent_online: 'Agent came back online',
  remediation_pending: 'Remediation awaiting approval',
  system_health: 'ILIOS itself has a problem',
  test: 'Test message',
  throttle_digest: 'Summary of held-back alerts',
};

/** Plain-words name of a notification trigger (falls back to a humanised id). */
export function triggerLabel(t: string): string {
  return TRIGGER_LABEL[t] ?? humanize(t);
}

const DELIVERY_LABEL: Record<string, string> = { queued: 'Being sent', deduplicated: 'Skipped as a repeat', throttled: 'Held back by the limit' };

/** The state of a delivery in words. A message its channel has refused so far is still on its way. */
export function deliveryWord(d: Pick<NotificationDelivery, 'status' | 'attempts'>): string {
  if (d.status === 'queued' && d.attempts > 0) return 'Will be tried again';
  return DELIVERY_LABEL[d.status] ?? humanize(d.status);
}

/** Filter choice for a status: it covers both kinds of `queued`. */
export function deliveryStatusLabel(status: string): string {
  return status === 'queued' ? 'Not sent yet' : (DELIVERY_LABEL[status] ?? humanize(status));
}

export function deliveryTone(d: Pick<NotificationDelivery, 'status' | 'attempts'>): 'good' | 'bad' | 'warn' | 'neutral' | 'info' | 'muted' {
  switch (d.status) {
    case 'sent':
      return 'good';
    case 'failed':
      return 'bad';
    case 'throttled':
      return 'warn';
    case 'queued':
      return d.attempts > 0 ? 'warn' : 'info';
    case 'deduplicated':
      return 'muted';
    default:
      return 'neutral';
  }
}

/**
 * Why a policy never sends a trigger although it names it (ilios-notify policy.rs `matches`), as a sentence; null
 * when it does. Messages about computers belong to no incident category, those about ILIOS itself to no system
 * either; "came back online" has the severity Low. The minimum severity does not apply to offline computers and
 * to ILIOS itself.
 */
export function neverSent(trigger: string, p: Pick<NotificationPolicy, 'system_ids' | 'categories'> & { min_severity: unknown }): string | null {
  const [systems, categories] = [(p.system_ids ?? []).length > 0, (p.categories ?? []).length > 0];
  if (trigger === 'system_health' && (systems || categories)) return 'Messages about ILIOS itself are not sent by a policy that is limited to systems or incident categories. Make a separate policy for them.';
  if (trigger === 'agent_offline' && categories) return 'Messages about offline computers are not sent by a policy that is limited to incident categories. Make a separate policy for them.';
  if (trigger === 'agent_online' && categories) return 'Messages about computers that came back are not sent by a policy that is limited to incident categories.';
  if (trigger === 'agent_online' && severityRank(p.min_severity) > 1) return '“Agent came back online” counts as Low, so it is not sent with this minimum severity.';
  return null;
}

/** "5 min", "1 h 30 min", "2 days": whole units, at most two of them. */
export function durationWords(secs: number): string {
  const s = Math.max(0, Math.round(secs));
  const join = (a: number, au: string, b: number, bu: string) => (b ? `${a} ${au} ${b} ${bu}` : `${a} ${au}`);
  if (s < 60) return `${s} s`;
  if (s < 3600) return join(Math.floor(s / 60), 'min', s % 60, 's');
  if (s < 86400) return join(Math.floor(s / 3600), 'h', Math.floor((s % 3600) / 60), 'min');
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  return join(d, d === 1 ? 'day' : 'days', h, 'h');
}

/**
 * How a policy limits notifications, in words. Semantics (ilios-notify
 * throttle.rs / policy.rs): per channel at most `max` notifications per
 * sliding `windowSecs`, the rest is summarised in one digest; `max = 0` or a
 * zero window means no limit. Repeats for the same incident are held back for
 * `dedupSecs`; 0 means they are not suppressed.
 */
export function describeThrottle(max: number, windowSecs: number, dedupSecs: number): { limit: string; repeats: string; text: string } {
  const limit = max > 0 && windowSecs > 0 ? `At most ${max} per ${durationWords(windowSecs)}` : 'No limit';
  const repeats = dedupSecs > 0 ? `repeats suppressed for ${durationWords(dedupSecs)}` : 'repeats not suppressed';
  return { limit, repeats, text: `${limit} · ${repeats}` };
}

/** Enabled policies that send to a channel, by channel id. */
export function activePoliciesByChannel(policies: NotificationPolicy[]): Map<string, NotificationPolicy[]> {
  const out = new Map<string, NotificationPolicy[]>();
  for (const p of policies) {
    if (!p.enabled) continue;
    for (const id of p.channel_ids ?? []) out.set(id, [...(out.get(id) ?? []), p]);
  }
  return out;
}

/** An enabled channel that no enabled policy sends to never receives anything. */
export function isUnusedChannel(c: NotificationChannel, byChannel: Map<string, NotificationPolicy[]>): boolean {
  return c.enabled && !(byChannel.get(c.id)?.length ?? 0);
}

/**
 * What a policy covers, compact: "All systems · all categories", "2 systems · Credential access +1".
 * `title` lists every system and category.
 */
export function policyScope(
  p: Pick<NotificationPolicy, 'system_ids' | 'categories'>,
  sysName: (id: string) => string,
): { text: string; title: string } {
  const sys = p.system_ids ?? [];
  const cats = p.categories ?? [];
  const systems = sys.length === 0 ? 'All systems' : sys.length === 1 ? sysName(sys[0]!) : `${sys.length} systems`;
  const categories = cats.length === 0 ? 'all categories' : cats.length === 1 ? humanize(cats[0]!) : `${humanize(cats[0]!)} +${cats.length - 1}`;
  // same wording as `text`, with every system and category listed
  const title = `${sys.length ? sys.map(sysName).join(', ') : 'All systems'} · ${cats.length ? cats.map(humanize).join(', ') : 'all categories'}`;
  return { text: `${systems} · ${categories}`, title };
}

const KIND_AUDIENCE: Record<string, string> = {
  email: 'to people, by e-mail',
  smtp: 'to people, by e-mail',
  webhook: 'to another system',
  telegram: 'to a chat',
  discord: 'to a chat',
  slack: 'to a chat',
  matrix: 'to a chat',
  ntfy: 'a push message to phones',
  gotify: 'a push message to phones',
};

/** One line saying who a channel type reaches ("to people, by e-mail"); falls back to the server's description. */
export function kindAudience(kind: string, description = ''): string {
  const known = KIND_AUDIENCE[kind];
  if (known) return known;
  const first = description.split(/(?<=[.!?])\s/)[0] ?? '';
  return first.replace(/\.$/, '');
}

/** Newest failed delivery per channel id, from the newest 100 failures (the channel row itself only knows the last success). */
export function lastFailures(items: readonly Pick<NotificationDelivery, 'channel_id' | 'ts'>[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const d of items) {
    if (!d.channel_id) continue;
    const prev = out.get(d.channel_id);
    if (!prev || d.ts > prev) out.set(d.channel_id, d.ts);
  }
  return out;
}

export function useLastFailures(enabled = true): Map<string, string> {
  const q = useApiQuery<Page<NotificationDelivery>>(enabled ? '/notifications/deliveries' : null, { status: 'failed', limit: 100 });
  return useMemo(() => lastFailures(q.data?.items ?? []), [q.data]);
}
