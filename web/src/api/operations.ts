// Types of maintenance windows, the periodic summary, staged agent updates and collection profiles
// (docs/api/REST.md: "Maintenance windows", "Summary", "Staged rollout", "Collection profiles").

import type { AgentUpdate, OsFamily, ScopeType, Timestamp, Uuid } from './types';

export const WEEKDAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const;
export type Weekday = (typeof WEEKDAYS)[number];

export type MaintenanceSchedule =
  | { type: 'once'; starts_at: Timestamp; ends_at: Timestamp }
  /** Local times of `time_zone`; an end that is not after the start is on the next day. */
  | { type: 'weekly'; weekdays: Weekday[]; start_time: string; end_time: string; time_zone: string };

export interface MaintenanceWindow {
  id: Uuid;
  name: string;
  reason: string;
  enabled: boolean;
  state: 'active' | 'scheduled' | 'over' | 'disabled';
  scope_type: 'all' | 'system' | 'agent';
  scope_id: Uuid | null;
  scope_name: string | null;
  schedule: MaintenanceSchedule;
  hold_critical: boolean;
  /** The current occurrence while `active`. */
  next: { starts_at: Timestamp; ends_at: Timestamp } | null;
  /** The latest occurrence that has begun. */
  last: { starts_at: Timestamp; ends_at: Timestamp; finished: boolean; held_incidents: number; silent_agents: number } | null;
  created_by: Uuid | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface SummarySchedule {
  enabled: boolean;
  frequency: 'daily' | 'weekly';
  weekday: Weekday;
  hour: number;
  time_zone: string;
  channel_ids: Uuid[];
  /** null while off */
  next_at: Timestamp | null;
  last_period_end: Timestamp | null;
}

export type RolloutState = 'running' | 'paused' | 'stopped' | 'aborted' | 'done';
/** `manual`: the configuration on the computer does not let the agent install the build. Servers may add states. */
export type RolloutMemberState = 'waiting' | 'installing' | 'updated' | 'healthy' | 'failed' | 'silent' | 'manual';

export interface RolloutMember {
  agent_id: Uuid;
  name: string;
  agent_version: string;
  stage: number;
  state: RolloutMemberState | (string & {});
  detail: string;
  offered_at: Timestamp | null;
  started_at: Timestamp | null;
  updated_at: Timestamp | null;
}

export interface Rollout {
  state: RolloutState;
  reason: string;
  /** Index into `stages`; null before the first one. */
  stage: number | null;
  stages: { test_group: boolean; percent: number | null }[];
  stage_started_at: Timestamp | null;
  counts: { total: number } & Partial<Record<string, number>>;
  test_agents: Uuid[];
  test_system_id: Uuid | null;
  soak_minutes: number;
  max_failed_percent: number;
  created_by: Uuid | null;
  created_at: Timestamp;
  updated_at: Timestamp;
  /** Only from the address of the rollout: at most 1000, problems first. */
  agents?: RolloutMember[];
  /** Computers of the current stage that have neither finished nor failed, at most 50; missing on an older server. */
  waiting_for?: { agent_id: Uuid; name: string; online: boolean }[];
}

/** A build with how it is rolled out; null means it is offered to everybody. */
export type StagedAgentUpdate = AgentUpdate & { rollout?: Rollout | null };

export interface RolloutPlan {
  test_agents?: Uuid[];
  test_system_id?: Uuid | null;
  percents?: number[];
  soak_minutes?: number;
  max_failed_percent?: number;
}

export interface CollectionProfile {
  id: string;
  name: string;
  description: string;
  version: number;
  policy: Record<string, unknown>;
  modules: Record<string, { enabled: boolean; settings: Record<string, unknown> }>;
}

export interface ProfileAssignment {
  scope_type: ScopeType;
  scope_id: Uuid | null;
  scope_name: string | null;
  profile: string;
  version: number;
  newer_version: number | null;
  applied_by: Uuid | null;
  applied_at: Timestamp;
}

/** `profile` is the id of a profile, or `custom` for none. */
export interface ProfileRequest {
  scope_type: ScopeType;
  scope_id: Uuid | null;
  profile: string;
}

export interface ProfileDiff extends ProfileRequest {
  version: number | null;
  agents_affected: number;
  agents_changed: number;
  agents_with_own_profile: number;
  /** `field` is `enabled`, a setting of the module or, without a module, a key of the agent policy. */
  changes: { module_id: string | null; field: string; from: unknown; to: unknown; os: OsFamily[]; agents: number }[];
  kept: { module_id: string | null; field: string; value: unknown; profile_value: unknown; agents: number }[];
}
