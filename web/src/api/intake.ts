// Types and requests of the data sources without an agent: syslog devices, threat lists, vulnerability data (OSV) and
// Sigma rules.

import { useApiQuery } from './hooks';
import type { Severity, Timestamp, Uuid } from './types';

// ---------------------------------------------------------------------------
// Devices (syslog)
// ---------------------------------------------------------------------------

export type Transport = 'udp' | 'tcp' | 'tls';

export interface Listener {
  /** the address of `server.toml` */
  configured: string;
  /** the address it listens on, null while it does not */
  listening: string | null;
  error: string | null;
}

export interface Device {
  id: Uuid;
  name: string;
  /** one address or a network */
  address: string;
  description: string;
  system_id: Uuid;
  system_name: string;
  enabled: boolean;
  /** null: nobody is told when it goes silent */
  silence_minutes: number | null;
  max_per_minute: number;
  last_message_at: Timestamp | null;
  /** null: not watched, or nothing has arrived yet */
  silent: boolean | null;
  /** since the server started, like `dropped` */
  received: number;
  dropped: number;
  last_dropped_at: Timestamp | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface DeviceList {
  items: Device[];
  /** only the configured ones; empty = the syslog intake is off */
  listeners: Partial<Record<Transport, Listener>>;
}

/** A sender that nobody has registered. Name, program and sample come from the sender itself. */
export interface UnknownSender {
  address: string;
  transport: Transport;
  messages: number;
  first_seen: Timestamp;
  last_seen: Timestamp;
  hostname: string;
  app: string;
  sample: string;
}

export interface UnknownSenders {
  items: UnknownSender[];
  dropped: number;
}

export const useDevices = (enabled = true) => useApiQuery<DeviceList>(enabled ? '/devices' : null, undefined, { refetchInterval: 30_000 });
export const useUnknownSenders = (enabled: boolean) => useApiQuery<UnknownSenders>(enabled ? '/devices/unknown' : null, undefined, { refetchInterval: 15_000 });

/** Where the page of an event's source is: an agent has its own, a device opens in the list of devices. */
export function sourcePath(id: string, kind?: string | null): string {
  return kind === 'device' ? `/agents?tab=devices&device=${id}` : `/agents/${id}`;
}

// ---------------------------------------------------------------------------
// Threat lists
// ---------------------------------------------------------------------------

export type ListKind = 'ip' | 'domain' | 'sha256';

export interface ThreatList {
  id: Uuid;
  name: string;
  source: string;
  /** null for people who may not change rules: an address can hold a key */
  url: string | null;
  has_secret: boolean;
  kind: ListKind;
  format: 'text' | 'csv';
  csv_column: number | null;
  severity: Severity;
  description: string;
  enabled: boolean;
  interval_hours: number;
  keep_days: number;
  max_entries: number;
  last_result: 'never' | 'ok' | 'unchanged' | 'held' | 'failed';
  last_error: string | null;
  last_counts: { added?: number; removed?: number; invalid?: number; excluded?: number } | null;
  failures: number;
  entries: number;
  active: boolean;
  valid_until: Timestamp | null;
  next_run_at: Timestamp | null;
  last_attempt_at: Timestamp | null;
  last_success_at: Timestamp | null;
  last_changed_at: Timestamp | null;
}

export interface ListSuggestion {
  name: string;
  url: string;
  kind: ListKind;
  format: 'text' | 'csv';
  csv_column: number | null;
  interval_hours: number;
  needs_secret: boolean;
  license: string;
  terms_url: string;
  note: string;
}

export type ListPreview =
  | { ok: true; entries: number; invalid: number; excluded: number; samples: { kind: string; value: string }[]; left_out: { value: string; reason: string }[] }
  | { ok: false; error: string };

// ---------------------------------------------------------------------------
// Vulnerability data from OSV
// ---------------------------------------------------------------------------

export interface OsvEcosystem {
  ecosystem: string;
  last_result: 'never' | 'ok' | 'unchanged' | 'failed';
  last_error: string | null;
  last_counts: { read?: number; stored?: number; withdrawn?: number; skipped?: number } | null;
  failures: number;
  next_run_at: Timestamp | null;
  last_attempt_at: Timestamp | null;
  last_success_at: Timestamp | null;
  last_changed_at: Timestamp | null;
}

export interface OsvSync {
  enabled: boolean;
  /** null for people who may not change rules */
  base_url: string | null;
  interval_hours: number;
  ecosystems: OsvEcosystem[];
  /** `in_inventory`: agents can report packages of this ecosystem (not: this inventory holds some) */
  available: { ecosystem: string; in_inventory: boolean }[];
}

// ---------------------------------------------------------------------------
// Sigma
// ---------------------------------------------------------------------------

export interface SigmaFile {
  name?: string;
  content: string;
}

export interface SigmaItem {
  /** empty for pasted text */
  file: string;
  line: number;
  title: string | null;
  sigma_id: string | null;
  status: 'ready' | 'imported' | 'refused' | 'exists' | 'duplicate' | 'skipped';
  rule_id: string | null;
  severity: Severity | null;
  problems: { line: number | null; column: number | null; message: string }[];
  notes: string[];
  yaml?: string;
}

export interface SigmaResult {
  items: SigmaItem[];
  counts: Partial<Record<SigmaItem['status'], number>>;
}
