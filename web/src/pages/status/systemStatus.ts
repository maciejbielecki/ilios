// The state of ILIOS itself (`GET /system/status`): the words for its components and what to do about them.

import { useApiQuery } from '../../api/hooks';
import type { Permission, SystemComponent, SystemLevel, SystemStatus } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import type { Tone } from '../../components/diagramShared';
import { t, tn } from '../../i18n';

export const STATUS_PATH = '/settings?tab=status';

/** The server looks at itself every 15 s; twice a minute is enough for a person. Paused while the page is hidden. */
export function useSystemStatus(everyMs = 30_000) {
  const { can } = useAuth();
  return useApiQuery<SystemStatus>(can('dashboard:read') ? '/system/status' : null, undefined, { refetchInterval: everyMs, staleTime: 10_000 });
}

/** In words and with a sign, never by colour alone. */
export const LEVEL: Record<SystemLevel, { tone: Tone; word: string }> = {
  ok: { tone: 'ok', word: 'OK' },
  warning: { tone: 'warn', word: t('Needs attention') },
  failed: { tone: 'bad', word: t('Problem') },
  unknown: { tone: 'neutral', word: t('Not known yet') },
};

export function levelOf(state: string): { tone: Tone; word: string } {
  return LEVEL[state as SystemLevel] ?? LEVEL.unknown;
}

export interface Advice {
  text: string;
  link?: { label: string; to: string; perm: Permission };
}

const COMPONENT: Record<string, { name: string; advice: Advice }> = {
  database: {
    name: t('Database'),
    advice: { text: t('Check that the PostgreSQL service is running and that its disk is not full. If it is running, start the ILIOS server again: it brings the database up to date when it starts. The server log says what went wrong.') },
  },
  detection: {
    name: t('Detection'),
    advice: {
      text: t('Waiting events are not lost: they are stored and checked later. If the delay stays for hours, the server gets more events than it can check: give it a faster computer or collect less. A message about events that were not evaluated goes away one day after the last such loss.'),
      link: { label: t('Choose what is collected'), to: '/modules', perm: 'modules:read' },
    },
  },
  notifications: {
    name: t('Notifications'),
    advice: { text: t('The delivery log says which channel does not accept messages and why. Correct that channel and send a test message.'), link: { label: t('Open the delivery log'), to: '/notifications?tab=deliveries', perm: 'integrations:read' } },
  },
  retention: {
    name: t('Data retention'),
    advice: { text: t('ILIOS tries again by itself. If the message stays for a day, check that the disk of the database is not full and look into the server log.') },
  },
  disk: {
    name: t('Disk space'),
    advice: { text: t('Free some space on this disk or make it larger, because ILIOS cannot store anything on a full disk. You can also keep events for a shorter time.'), link: { label: t('Change how long events are kept'), to: '/settings?tab=general', perm: 'settings:read' } },
  },
  certificate: {
    name: t('Certificates'),
    advice: { text: t('The certificate that ILIOS makes itself is renewed once a day when it is due; starting the server again renews it at once. If you use your own certificate, put the new files in place and start the server again.') },
  },
  tasks: {
    name: t('Background tasks'),
    advice: { text: t('ILIOS has already started the task again, so a single restart needs nothing from you. If it happens again and again, look into the server log.') },
  },
  syslog: {
    name: t('Messages of devices (syslog)'),
    advice: { text: t('The page of the devices says which port or which device it is and what to do.'), link: { label: t('Open the devices'), to: '/agents?tab=devices', perm: 'agents:read' } },
  },
  downloads: {
    name: t('Downloaded lists'),
    advice: { text: t('What is stored stays in use for some days, and ILIOS tries again by itself. The threat lists and the page Vulnerabilities say what is wrong with each list.'), link: { label: t('Open the threat lists'), to: '/rules?tab=lists', perm: 'rules:read' } },
  },
};

export interface FailingChannel {
  id: string;
  name: string;
  since: string | null;
  last_failure_at: string | null;
  error: string;
}

/** The channels whose latest message did not arrive; an older server does not name them. */
export function failingChannels(c: SystemComponent): FailingChannel[] {
  const list = c.id === 'notifications' ? c.data?.failing_channels : null;
  return Array.isArray(list) ? (list as FailingChannel[]) : [];
}

/** A component this console does not know yet still appears, with the server's name for it. */
export function componentName(c: SystemComponent): string {
  return COMPONENT[c.id]?.name ?? c.name;
}

export function adviceFor(c: SystemComponent): Advice | null {
  if (c.state === 'ok' || c.state === 'unknown') return null;
  return COMPONENT[c.id]?.advice ?? { text: t('The server log says more about it.') };
}

const RANK: Record<string, number> = { failed: 0, warning: 1 };

/** The components that are not in order, the worst first. */
export function troubled(s: SystemStatus | undefined): SystemComponent[] {
  return (s?.components ?? []).filter((c) => c.state in RANK).sort((a, b) => RANK[a.state]! - RANK[b.state]!);
}

export function statusSentence(s: SystemStatus): { tone: Tone; text: string } {
  const bad = troubled(s);
  if (bad.length === 1) return { tone: levelOf(bad[0]!.state).tone, text: t('One part of ILIOS needs your attention. The other parts work.') };
  if (bad.length > 1) return { tone: levelOf(bad[0]!.state).tone, text: tn(bad.length, '{n} part of ILIOS needs your attention.', '{n} parts of ILIOS need your attention.') };
  if (s.state === 'unknown' || s.components.length === 0) return { tone: 'neutral', text: t('The server has just started and is still checking itself. This takes a few seconds.') };
  return { tone: 'ok', text: t('All parts of ILIOS work.') };
}

export type HeartbeatState = 'off' | 'paused' | 'refused' | 'waiting' | 'sent';

/** What the external monitor gets at the moment. */
export function heartbeatState(s: SystemStatus): HeartbeatState {
  const h = s.heartbeat;
  if (!h?.enabled) return 'off';
  if (s.state === 'failed') return 'paused';
  if (h.last_error) return 'refused';
  return h.last_at ? 'sent' : 'waiting';
}
