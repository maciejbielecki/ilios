// `GET /system/status`, with the names and sentences of crates/ilios-server/src/system_status.rs.

import type { SystemComponent, SystemStatus } from '../../../api/types';

const NOW = '2026-12-22T10:00:00Z';
const ok = (id: string, name: string, detail: string): SystemComponent => ({ id, name, state: 'ok', detail, data: {} });

const COMPONENTS: SystemComponent[] = [
  ok('database', 'Database', 'The database answers.'),
  ok('detection', 'Detection', 'Events are evaluated as they arrive.'),
  ok('notifications', 'Notifications', 'Notifications are delivered.'),
  ok('retention', 'Data retention', 'Old data is deleted as configured.'),
  ok('disk', 'Disk space', '120.5 GB are free on the disk of the data directory.'),
  ok('certificate', 'Certificates', 'The certificates of the server are valid for at least 300 days.'),
  ok('tasks', 'Background tasks', 'The background tasks run without interruption.'),
];

/** Everything works, except for what `changed` says. */
export function systemStatus(changed: Record<string, Partial<SystemComponent>> = {}, over: Partial<SystemStatus> = {}): SystemStatus {
  const components = COMPONENTS.map((c) => ({ ...c, ...changed[c.id] }));
  const state = components.some((c) => c.state === 'failed') ? 'failed' : components.some((c) => c.state === 'warning') ? 'warning' : 'ok';
  return { state, collected_at: NOW, version: '0.2.0', started_at: '2026-12-01T08:00:00Z', components, heartbeat: { enabled: false, last_at: null, last_error: null }, ...over };
}

export const starting: SystemStatus = { state: 'unknown', collected_at: null, version: '0.2.0', started_at: NOW, components: [], heartbeat: null };

export const lowDisk = { state: 'warning', detail: 'Only 1.2 GB are free on the disk of the data directory.' } as const;
export const deadDatabase = { state: 'failed', detail: 'The database does not answer.' } as const;
