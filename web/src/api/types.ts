// TypeScript mirror of the ILIOS REST contract (docs/api/REST.md) and of the
// shared Rust types in crates/ilios-core. Resource objects mirror the columns
// of crates/ilios-server/migrations/0001_init.sql with the transformations
// documented in REST.md (string severities, secrets never returned, resolved
// foreign-key names).

import type { ResponseOrder } from './hostActions';

export type Uuid = string;
export type Timestamp = string; // RFC 3339 UTC

// ---------------------------------------------------------------------------
// Shared enumerations (ilios-core)
// ---------------------------------------------------------------------------

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export type OsFamily = 'windows' | 'linux';

export const EVENT_CATEGORIES = [
  'process', 'file', 'network', 'authentication', 'account', 'service', 'scheduled_task', 'registry',
  'database', 'application', 'log', 'metric', 'container', 'kernel', 'configuration', 'malware',
  'vulnerability', 'inventory', 'agent',
] as const;
export type EventCategory = (typeof EVENT_CATEGORIES)[number];

export type Outcome = 'success' | 'failure' | 'unknown';

export const PERMISSIONS = [
  'dashboard:read', 'systems:read', 'systems:write', 'agents:read', 'agents:write', 'agents:enroll',
  'updates:manage', 'events:read', 'incidents:read', 'incidents:write', 'rules:read', 'rules:write', 'ai:read',
  'ai:write', 'ai:analyze', 'ai:egress', 'integrations:read', 'integrations:write', 'modules:read', 'modules:write', 'reports:read',
  'reports:write', 'remediation:read', 'remediation:propose', 'remediation:approve', 'audit:read',
  'users:manage', 'settings:read', 'settings:write', 'pki:manage',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ROLES = ['admin', 'operator', 'analyst', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

export interface ApiErrorBody {
  error: { code: string; message: string; details?: Record<string, unknown> };
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface CursorPage<T> {
  items: T[];
  next_cursor: string | null;
}

/** Collections are documented as paginated envelopes; plain arrays are tolerated. */
export type ListResponse<T> = Page<T> | T[];

// ---------------------------------------------------------------------------
// Auth & users
// ---------------------------------------------------------------------------

export interface User {
  id: Uuid;
  username: string;
  email: string | null;
  display_name: string;
  role: Role;
  mfa_enabled: boolean;
  disabled: boolean;
  must_change_password: boolean;
  last_login_at: Timestamp | null;
  created_at: Timestamp;
  /** the login provider withdrew the access; nobody can log in to the account */
  access_lost?: boolean;
}

export type SecondFactor = 'totp' | 'passkey' | 'recovery_code';

export interface MeResponse {
  user: User;
  permissions: Permission[];
  csrf_token: string;
  mfa_enabled: boolean;
  second_factors?: SecondFactor[];
  /** an administrator who has to set up a second factor before anything else */
  mfa_enrollment_required?: boolean;
  has_password?: boolean;
  sso?: { linked: boolean; account: string | null };
  /** until when sensitive changes need no new confirmation */
  confirmed_until?: Timestamp | null;
}

export interface LoginResponse {
  mfa_required: boolean;
  /** which second factors the account has */
  methods?: SecondFactor[];
  user?: User;
  permissions?: Permission[];
  csrf_token?: string;
}

export interface SessionInfo {
  id: Uuid;
  ip: string | null;
  user_agent: string | null;
  created_at: Timestamp;
  last_seen_at: Timestamp;
  current: boolean;
}

export interface ApiToken {
  id: Uuid;
  name: string;
  token_prefix: string;
  scopes: string[];
  created_at: Timestamp;
  expires_at: Timestamp | null;
  last_used_at: Timestamp | null;
  revoked_at: Timestamp | null;
}

export interface MfaSetupResponse {
  secret: string;
  otpauth_url: string;
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

/** `recent_incidents[]` of `/dashboard/overview` (dashboard.rs). */
export interface IncidentSummary {
  id: Uuid;
  ref: string;
  number: number;
  title: string;
  status: IncidentStatus;
  severity: Severity;
  confidence: number;
  category: string;
  system_id: Uuid;
  system_name: string;
  agent_id: Uuid | null;
  agent_kind?: 'agent' | 'device' | null;
  agent_name: string | null;
  host: string;
  os_family: OsFamily | null;
  event_count: number;
  last_event_at: Timestamp;
  created_at: Timestamp;
}

export interface DashboardOverview {
  systems: number;
  agents: { total: number; online: number; offline: number; by_os: Partial<Record<OsFamily, number | { total?: number; online?: number; offline?: number }>> };
  incidents: { open: number; by_severity: Partial<Record<Severity, number>>; by_status: Record<string, number> };
  events: { total: number; by_category: Record<string, number> };
  detections: { total: number };
  top_rules: { rule_id: string; rule_name: string; count: number }[];
  top_hosts: { agent_id: Uuid; host: string; os_family: OsFamily; events: number; incidents: number }[];
  recent_incidents: IncidentSummary[];
}

export interface TimeSeries {
  buckets: Timestamp[];
  series: { key: string; values: number[] }[];
}

// ---------------------------------------------------------------------------
// Systems, agents, enrollment
// ---------------------------------------------------------------------------

export interface SystemRecord {
  id: Uuid;
  name: string;
  description: string;
  environment: string;
  criticality: number;
  owner: string;
  tags: string[];
  created_at: Timestamp;
  updated_at: Timestamp;
  agent_count?: number;
  /** devices without an agent (syslog) */
  device_count?: number;
  online_count?: number;
  open_incidents?: number;
}

export type CapabilityStatus = 'supported' | 'limited' | 'unavailable' | 'not_implemented';

export interface Capability {
  id: string;
  status: CapabilityStatus;
  mechanism: string;
  detail: string;
  requires_privilege: boolean;
}

export type HealthState = 'stopped' | 'starting' | 'healthy' | 'degraded' | 'failed' | 'disabled' | 'unavailable';

export interface ModuleHealth {
  state: HealthState;
  detail: string;
  since?: Timestamp;
  events_emitted: number;
  events_dropped: number;
  errors: number;
  restarts: number;
  last_event_at?: Timestamp;
  last_error_at?: Timestamp;
}

export type ModuleKind = 'core' | 'agent' | 'windows' | 'linux' | 'detection' | 'integration' | 'ai' | 'reporting';

export interface ModuleManifest {
  id: string;
  name: string;
  version: string;
  description: string;
  kind: ModuleKind;
  platforms: OsFamily[];
  dependencies: { id: string; version: string; optional: boolean }[];
  config_schema: JsonSchema;
  default_settings: Record<string, unknown>;
  enabled_by_default: boolean;
  capabilities: string[];
  permissions: string[];
  docs: string;
}

export interface ModuleReport {
  manifest: ModuleManifest;
  enabled: boolean;
  capabilities: Capability[];
  health: ModuleHealth;
}

export interface HostInfo {
  hostname: string;
  os_family: OsFamily | null;
  os_name: string;
  os_version: string;
  kernel: string;
  arch: string;
  ip_addresses: string[];
  machine_id?: string;
  virtualization?: string;
}

export interface AgentHealth {
  uptime_secs: number;
  buffered_events: number;
  buffer_bytes: number;
  dropped_events: number;
  sent_events: number;
  cpu_pct: number;
  rss_bytes: number;
  applied_config_version: number;
  last_error?: string;
  modules: Record<string, ModuleHealth>;
}

export type PrivilegeLevel = 'unprivileged' | 'partial' | 'full';
export type AgentStatus = 'active' | 'disabled' | 'revoked';

export interface AgentCertificate {
  serial: string;
  fingerprint: string;
  not_before: Timestamp;
  not_after: Timestamp;
  issued_at: Timestamp;
  revoked_at: Timestamp | null;
  revoke_reason: string | null;
}

export interface Agent {
  id: Uuid;
  system_id: Uuid;
  system_name?: string;
  name: string;
  hostname: string;
  os_family: OsFamily;
  os_name: string;
  os_version: string;
  kernel: string;
  arch: string;
  machine_id: string | null;
  ip_addresses: string[];
  agent_version: string;
  status: AgentStatus;
  online: boolean;
  /** A computer that is often switched off: nobody is notified when it goes offline or comes back. */
  often_off?: boolean;
  privilege_level: PrivilegeLevel | string;
  privilege_separated: boolean;
  config_version: number;
  applied_config_version: number;
  remote_addr: string | null;
  enrolled_at: Timestamp;
  last_seen_at: Timestamp | null;
  last_hello_at: Timestamp | null;
  last_event_at: Timestamp | null;
  created_at: Timestamp;
  updated_at: Timestamp;
  // detail only
  host_info?: Partial<HostInfo>;
  modules?: ModuleReport[];
  health?: Partial<AgentHealth>;
  certificate?: AgentCertificate | null;
  certificates?: AgentCertificate[];
}

export interface PrivacyPolicy {
  collect_cmdline: boolean;
  collect_raw: boolean;
  collect_usernames: boolean;
  redact_patterns: string[];
  max_field_len: number;
}

export interface AgentRuntimeConfig {
  version: number;
  heartbeat_interval_secs: number;
  batch_max_events: number;
  batch_max_delay_ms: number;
  buffer_max_mb: number;
  privacy: PrivacyPolicy;
  modules: Record<string, { enabled: boolean; settings: Record<string, unknown> }>;
}

export interface EffectiveConfigResponse {
  config?: AgentRuntimeConfig;
  /** module id → scope that supplied the effective value */
  source_scope?: Record<string, ScopeType | 'profile' | 'default'>;
  /** the collection profile below the saved settings; the id is `custom` when there is none */
  profile?: { id: string; version?: number; scope_type?: ScopeType };
  // the server may also return the config fields at top level
  [k: string]: unknown;
}

export interface SoftwarePackage {
  agent_id?: Uuid;
  name: string;
  version: string;
  vendor: string;
  source: string;
  arch: string;
  first_seen: Timestamp;
  last_seen: Timestamp;
}

export interface MetricsResponse {
  series: { name: string; labels: Record<string, string>; points: [Timestamp | number, number][] }[];
}

export interface EnrollmentToken {
  id: Uuid;
  name: string;
  token_prefix: string;
  system_id: Uuid;
  system_name?: string;
  max_uses: number;
  uses: number;
  expires_at: Timestamp;
  created_at: Timestamp;
  revoked_at: Timestamp | null;
}

export interface EnrollmentCreateResponse {
  record: EnrollmentToken;
  bundle: string;
  install: { windows: string; linux: string };
}

export interface AgentUpdate {
  id: Uuid;
  version: string;
  os: OsFamily;
  arch: string;
  package: 'msi' | 'deb' | 'rpm' | 'binary';
  file_name: string;
  size_bytes: number;
  sha256: string;
  signature: string;
  release_notes: string;
  /** offered to agents; no API to change it (delete the build instead) */
  enabled: boolean;
  published_by: Uuid | null;
  published_at: Timestamp;
  /** only in the answer to an upload: the version could not be read from the file */
  warning?: string;
}

// ---------------------------------------------------------------------------
// Module configuration
// ---------------------------------------------------------------------------

export type ScopeType = 'global' | 'system' | 'agent';

export interface ModuleCatalogEntry {
  manifest?: ModuleManifest;
  // tolerated flat form
  id?: string;
  name?: string;
  version?: string;
  description?: string;
  kind?: ModuleKind;
  platforms?: OsFamily[];
  config_schema?: JsonSchema;
  default_settings?: Record<string, unknown>;
  agents_reporting: number;
  /** os → capability id → status counts */
  capability_summary?: Partial<Record<OsFamily, Record<string, Partial<Record<CapabilityStatus, number>>>>>;
  /** os → how many agents' reports of the module read as working, limited, needing attention… (the server's verdict per agent) */
  health_summary?: Partial<Record<OsFamily, ModuleHealthCounts>>;
}

/** Agents per verdict for one module; every reporting agent is in exactly one of the classes. */
export interface ModuleHealthCounts {
  /** Agents that report the module. */
  agents: number;
  /** The module is switched off on the agent. */
  off: number;
  working: number;
  /** Works with partial coverage (no problem). */
  limited: number;
  /** The module's main source is unavailable for a fixable reason, or the module is degraded or failed. */
  needs_attention: number;
  /** Nothing works and nothing is wrong: the platform lacks it. */
  not_available: number;
}

export interface ModuleConfig {
  id: Uuid;
  scope_type: ScopeType;
  scope_id: Uuid | null;
  module_id: string;
  enabled: boolean;
  settings: Record<string, unknown>;
  updated_at: Timestamp;
}

export interface AgentPolicy {
  id: Uuid;
  scope_type: ScopeType;
  scope_id: Uuid | null;
  policy: Partial<Omit<AgentRuntimeConfig, 'modules' | 'version'>>;
  updated_at: Timestamp;
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

export interface IliosEvent {
  id: Uuid;
  ts: Timestamp;
  observed_at: Timestamp;
  agent_id?: Uuid;
  system_id?: Uuid;
  os: OsFamily;
  host: string;
  module: string;
  category: EventCategory;
  action: string;
  outcome: Outcome;
  severity: Severity;
  message: string;
  actor?: { user?: string; domain?: string; id?: string; effective_id?: string; session?: string };
  process?: {
    pid?: number; ppid?: number; name?: string; exe?: string; cmdline?: string; cwd?: string; user?: string;
    parent_name?: string; parent_exe?: string; parent_cmdline?: string; sha256?: string; integrity?: string;
    elevated?: boolean; start_time?: Timestamp; exit_code?: number; container_id?: string;
  };
  file?: {
    path: string; old_path?: string; size?: number; sha256?: string; old_sha256?: string; owner?: string;
    mode?: string; old_mode?: string; executable?: boolean; mtime?: Timestamp;
  };
  network?: {
    direction?: string; protocol?: string; src_ip?: string; src_port?: number; dst_ip?: string; dst_port?: number;
    dst_host?: string; bytes_sent?: number; bytes_received?: number; dns_query?: string; dns_answers?: string[];
    state?: string; interface?: string;
  };
  auth?: {
    user?: string; domain?: string; method?: string; service?: string; logon_type?: string; src_ip?: string;
    src_port?: number; src_host?: string; reason?: string; target_user?: string; command?: string;
  };
  service?: {
    name: string; display_name?: string; state?: string; previous_state?: string; start_type?: string; exe?: string;
    account?: string; pid?: number;
  };
  registry?: { key: string; value_name?: string; value_type?: string; value_data?: string; old_value_data?: string };
  metrics?: { name: string; value: number; unit?: string; labels?: Record<string, string> }[];
  source?: { kind: string; name?: string; provider?: string; code?: string; record_id?: string };
  fields?: Record<string, unknown>;
  tags?: string[];
  raw?: string;
}

/** Row of GET /events: projected columns plus (usually) the full event in `data`. */
export interface EventRow {
  id: Uuid;
  ts: Timestamp;
  received_at?: Timestamp;
  agent_id: Uuid;
  agent_kind?: 'agent' | 'device' | null;
  agent_name?: string;
  system_id: Uuid;
  system_name?: string;
  os: OsFamily;
  host: string;
  module: string;
  category: EventCategory;
  action: string;
  outcome: Outcome;
  severity: Severity | number;
  message: string;
  actor_user?: string | null;
  process_name?: string | null;
  process_pid?: number | null;
  file_path?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  data?: IliosEvent;
}

export interface TopValue {
  value: string | null;
  count: number;
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------

export const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved', 'closed', 'false_positive'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export type AiStatus = 'none' | 'pending' | 'analyzed' | 'verified' | 'disputed' | 'failed' | 'skipped';

export interface AiAnalysis {
  id: Uuid;
  incident_id: Uuid | null;
  task: string;
  provider_id: Uuid | null;
  provider_name: string;
  model: string;
  status: 'ok' | 'error' | 'blocked_by_policy' | 'invalid_output';
  result: {
    verdict?: string;
    severity?: Severity;
    confidence?: number;
    summary?: string;
    impact?: string;
    recommendations?: string[] | string;
    reasoning?: string;
    injection_suspected?: boolean;
    agrees_with_primary?: boolean;
    [k: string]: unknown;
  };
  verdict: string | null;
  severity: Severity | null;
  confidence: number | null;
  /** Mirrors `request_meta.injection_suspected` (api/ai.rs `analysis_json`). */
  injection_suspected: boolean;
  request_meta: Record<string, unknown>;
  error: string;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  duration_ms: number | null;
  requested_by: Uuid | null;
  requested_by_name: string | null;
  /** Started by the bus worker (auto-analysis), not by a person. */
  automatic: boolean;
  /** Always true: AI output never changes state by itself. */
  advisory: boolean;
  created_at: Timestamp;
}

/** `202` answer of `POST /incidents/{uuid}/analyze`. */
export interface AnalyzeAccepted {
  analysis_id: Uuid;
  task: string;
  status: 'queued';
}

/** `latest_analysis` of the incident detail (a reduced analysis row). */
export interface LatestAnalysis {
  id: Uuid;
  task: string;
  status: AiAnalysis['status'];
  verdict: string | null;
  severity: Severity | null;
  confidence: number | null;
  provider_name: string;
  model: string;
  summary: string | null;
  created_at: Timestamp;
}

export const INCIDENT_SOURCES = ['rule', 'behavior', 'threat_intel', 'ai', 'manual', 'plugin'] as const;
export type IncidentSource = (typeof INCIDENT_SOURCES)[number];

/** Row of `GET /incidents` (incidents.rs `summary_json`). */
export interface IncidentListItem extends IncidentSummary {
  source: IncidentSource | string;
  rule_id: string | null;
  detection_count: number;
  first_event_at: Timestamp;
  updated_at: Timestamp;
  assignee_id: Uuid | null;
  assignee_name: string | null;
  ai_status: AiStatus;
  mitre: string[];
  tags: string[];
  resolved_at: Timestamp | null;
  closed_at: Timestamp | null;
}

/** `GET /incidents/{id}` (incidents.rs `fetch_detail`). */
export interface Incident extends IncidentListItem {
  description: string;
  group_key: string;
  potential_impact: string;
  recommended_response: string;
  ai_summary: string;
  resolution: string;
  /** Rule row, or `{id, name: null}` when the rule no longer exists; null for non-rule incidents. */
  rule: {
    id: string;
    name: string | null;
    severity?: Severity;
    category?: string;
    source?: string;
    enabled?: boolean;
    mitre?: string[];
  } | null;
  latest_analysis: LatestAnalysis | null;
  counters: {
    events_linked: number;
    detections: number;
    comments: number;
    analyses: number;
    remediations: number;
    remediations_open: number;
  };
}

/** Row of `/detections` and `/incidents/{id}/detections`. */
export interface Detection {
  id: Uuid;
  ts: Timestamp;
  rule_id: string;
  rule_name: string;
  source: string;
  severity: Severity;
  confidence: number;
  system_id: Uuid;
  system_name: string | null;
  agent_id: Uuid | null;
  agent_kind?: 'agent' | 'device' | null;
  agent_name: string | null;
  host: string;
  group_key: string;
  title: string;
  summary: string;
  event_ids: Uuid[];
  context: Record<string, unknown>;
  incident_id: Uuid | null;
  incident_ref: string | null;
  suppressed: boolean;
  suppression_id: Uuid | null;
}

/** Row of `/incidents/{id}/timeline` (oldest first). */
export interface TimelineEntry {
  id: number;
  ts: Timestamp;
  kind: string;
  actor_type: 'user' | 'system' | 'ai' | 'api_token' | string;
  actor_id: string | null;
  actor_name: string;
  summary: string;
  data: Record<string, unknown>;
}

/** Row of `/incidents/{id}/events`: projected snapshot columns plus the snapshot in `data`. */
export interface IncidentEventRow {
  id: Uuid;
  ts: Timestamp;
  added_at: Timestamp;
  agent_id: Uuid | null;
  system_id: Uuid | null;
  os: OsFamily | null;
  host: string | null;
  module: string | null;
  category: EventCategory | null;
  action: string | null;
  outcome: Outcome | null;
  severity: Severity | null;
  message: string | null;
  data: IliosEvent;
}

export interface DurationStats {
  avg: number | null;
  median: number | null;
  samples: number;
}

/** `GET /incidents/stats` (incidents created in the window; `open_now` is current). */
export interface IncidentStats {
  from: Timestamp;
  to: Timestamp;
  total: number;
  open_now: number;
  by_status: Record<IncidentStatus, number>;
  by_severity: Record<Severity, number>;
  by_category: Record<string, number>;
  by_system: { system_id: Uuid; system_name: string; count: number }[];
  mtta_secs: DurationStats;
  mttr_secs: DurationStats;
}

export type DecisionKind = 'true_positive' | 'false_positive' | 'benign' | 'accepted_risk' | 'escalate';

// ---------------------------------------------------------------------------
// Remediation
// ---------------------------------------------------------------------------

export type RemediationStatus =
  | 'proposed' | 'approved' | 'rejected' | 'executing' | 'succeeded' | 'failed' | 'expired' | 'blocked_by_policy';

/** `agent`: the agent on the computer, by a signed order (`api/hostActions.ts`). */
export type RemediationExecutor = 'server' | 'manual' | 'agent';

/** `policy_decision` stored with a proposal (pipeline/remediation.rs `decide`). Empty `{}` for fresh AI rows. */
export interface RemediationPolicyDecision {
  allowed?: boolean;
  reason?: string;
  requires_approval?: boolean;
  errors?: Record<string, unknown>;
  evaluated_at?: Timestamp;
  policy?: Record<string, unknown> | null;
}

/**
 * `result` of a remediation: server actions record `{executor:'server', executed_by_system:true, ok, output|error,
 * finished_at}`; an order of an agent records `{executor:'agent', ok, order_state, detail}`; approved manual tasks carry `{executor:'manual', executed_by_system:false, task_status,
 * instructions:{<os>:[steps]}, outcome?}`.
 */
export interface RemediationResult {
  executor?: RemediationExecutor;
  executed_by_system?: boolean;
  ok?: boolean;
  output?: unknown;
  error?: string;
  finished_at?: Timestamp;
  task_status?: 'pending' | 'succeeded' | 'failed';
  instructions?: Partial<Record<OsFamily | string, string[]>>;
  outcome?: { status: 'succeeded' | 'failed'; note: string; recorded_by: string; recorded_by_id?: Uuid; recorded_at: Timestamp };
  [k: string]: unknown;
}

/** Row of `/remediations`, `/incidents/{id}/remediations`, `/remediations/{id}` (pipeline/remediation.rs `row_json`). */
export interface RemediationAction {
  id: Uuid;
  incident_id: Uuid | null;
  incident_ref: string | null;
  action_type: string;
  /** Catalog label/executor/risk; null when the action is no longer in the catalog. */
  label: string | null;
  executor: RemediationExecutor | null;
  risk: string | null;
  agent_id: Uuid | null;
  agent_name: string | null;
  os_family: OsFamily | null;
  params: Record<string, unknown>;
  rationale: string;
  proposed_by_type: 'user' | 'ai' | 'rule' | string;
  proposed_by: string | null;
  /** Username of the proposer when `proposed_by_type` is `user`; null for AI and rules, or when the user was deleted. */
  proposed_by_name?: string | null;
  status: RemediationStatus;
  policy_decision: RemediationPolicyDecision;
  decided_by: Uuid | null;
  decided_by_name: string | null;
  decided_at: Timestamp | null;
  decision_note: string;
  result: RemediationResult;
  /** Executor `agent` only, and only after the approval. */
  order?: ResponseOrder | null;
  created_at: Timestamp;
  updated_at: Timestamp;
  /** Set only while `status = proposed`. */
  expires_at: Timestamp | null;
}

/** Entry of `GET /remediation/catalog` (a bare array). */
export interface RemediationCatalogEntry {
  action_type: string;
  label: string;
  description: string;
  params_schema: JsonSchema;
  os: OsFamily[];
  risk: 'low' | 'medium' | 'high' | string;
  executor: RemediationExecutor;
  /** `agent_id` required (defaults to the incident's agent). */
  requires_agent: boolean;
  requires_incident: boolean;
}

/** Row of `GET /remediation/policies`. `require_approval` is always true; `max_auto_severity` always null. */
/** `GET /remediation/settings` (remediation:read). */
export interface RemediationSettings {
  /** Four-eyes rule: a user cannot approve a remediation they proposed. Setting key `remediation.require_distinct_approver`. */
  require_distinct_approver: boolean;
  proposal_expiry_hours: number;
  /** Agents may isolate their computer and stop processes. Setting key `remediation.host_actions`. */
  host_actions?: boolean;
}

export const REMEDIATION_DISTINCT_APPROVER_KEY = 'remediation.require_distinct_approver';

export interface RemediationPolicy {
  action_type: string;
  label: string | null;
  executor: RemediationExecutor | null;
  risk: string | null;
  in_catalog: boolean;
  enabled: boolean;
  require_approval: boolean;
  allow_ai_proposal: boolean;
  max_auto_severity: number | null;
  updated_by: Uuid | null;
  updated_at: Timestamp;
}

// ---------------------------------------------------------------------------
// Rules, suppressions, threat intel, vulnerabilities
// ---------------------------------------------------------------------------

/** Rule diagnostic (`api/rules.rs` `diag_json`); line/column are 1-based, absent when unknown. */
export interface RuleDiagnostic {
  line?: number | null;
  column?: number | null;
  message: string;
}

/** Row of `GET /rules` (`api/rules.rs` `row_json`). */
export interface DetectionRuleSummary {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  category: string;
  enabled: boolean;
  source: 'builtin' | 'custom' | 'plugin';
  os: OsFamily | null;
  mitre: string[];
  tags: string[];
  /** detection kind: match | threshold | sequence | absence | ... */
  kind: string | null;
  version: number;
  hit_count: number;
  last_hit_at: Timestamp | null;
  /** a built-in rule whose YAML was edited (can be reset to the pack version) */
  overridden: boolean;
  created_by: Uuid | null;
  created_at: Timestamp;
  updated_at: Timestamp;
  /** set when the engine rejected the stored rule at load time */
  load_errors: RuleDiagnostic[] | null;
}

/** `GET /rules/{id}`: the row plus the source. */
export interface DetectionRule extends DetectionRuleSummary {
  yaml: string;
  definition: Record<string, unknown>;
  /** built-in rules only: the shipped pack version (null if no longer in the pack) */
  builtin_yaml?: string | null;
}

export interface RuleValidation {
  valid: boolean;
  rule: (Record<string, unknown> & { id?: string; name?: string }) | null;
  errors: RuleDiagnostic[];
}

/** Detection produced by a dry-run (`ilios_detect::Detection`, nothing stored). */
export interface RuleTestDetection {
  id: Uuid;
  ts: Timestamp;
  rule_id: string;
  rule_name: string;
  source: string;
  severity: Severity;
  confidence: number;
  category: string;
  title: string;
  summary: string;
  host: string;
  system_id: Uuid | null;
  agent_id: Uuid | null;
  group_key: string;
  event_ids: Uuid[];
  mitre: string[];
  tags: string[];
  context: Record<string, unknown>;
}

/** `POST /rules/test`. */
export interface RuleTestResult {
  events_scanned: number;
  events_unreadable: number;
  /** the scan stopped at `limit` events (the window holds more) */
  truncated: boolean;
  limit: number;
  from: Timestamp;
  to: Timestamp;
  duration_ms: number;
  /** total detections; `detections` holds at most 1000 */
  detection_count: number;
  detections: RuleTestDetection[];
}

/** `GET /pipeline/stats` (subset rendered by the UI). */
export interface PipelineStats {
  engine: { events_processed: number; rules_loaded: number; rules_rejected: number; rule_evaluations: number; [k: string]: number };
  queue: {
    events_received: number;
    events_processed: number;
    events_shed: number;
    batches_shed: number;
    queued_events: number;
    max_queue_events: number;
    lag_ms_last: number;
    lag_ms_max: number;
    engine_ms_last: number;
    last_batch_at: Timestamp | null;
    [k: string]: number | string | null;
  };
  detections: { total: number; suppressed: number; incidents_created: number; incidents_updated: number; [k: string]: number };
  rules: { loaded: number; rejected: unknown[] };
  suppressions: { loaded: number; rejected: number };
  threat_indicators: { loaded: number; rejected: number };
  ticks: number;
}

export interface Suppression {
  id: Uuid;
  name: string;
  reason: string;
  enabled: boolean;
  rule_id: string | null;
  system_id: Uuid | null;
  agent_id: Uuid | null;
  /** dotted field (or `detection.<field>`) → exact value or glob */
  conditions: Record<string, string | number | boolean>;
  expires_at: Timestamp | null;
  expired: boolean;
  hit_count: number;
  last_hit_at: Timestamp | null;
  created_by: Uuid | null;
  created_at: Timestamp;
}

export const INDICATOR_KINDS = ['ip', 'cidr', 'domain', 'url', 'sha256', 'process_name', 'file_path'] as const;
export type IndicatorKind = (typeof INDICATOR_KINDS)[number];

export interface ThreatIndicator {
  id: Uuid;
  kind: IndicatorKind;
  value: string;
  severity: Severity;
  source: string;
  description: string;
  enabled: boolean;
  expires_at: Timestamp | null;
  expired: boolean;
  hit_count: number;
  last_hit_at: Timestamp | null;
  created_by: Uuid | null;
  created_at: Timestamp;
  /** set for the entries of a threat list: they can only be switched off */
  list_id?: Uuid | null;
}

/** `POST /threat-indicators/import`. */
export interface IndicatorImportResult {
  kind: IndicatorKind;
  source: string;
  /** non-empty, non-comment lines */
  total: number;
  imported: number;
  duplicates: number;
  invalid: number;
  /** empty and `#` comment lines */
  skipped: number;
  results: { line: number; value: string; status: 'imported' | 'duplicate' | 'invalid'; message?: string; id?: Uuid }[];
  results_truncated: boolean;
}

export const FINDING_STATUSES = ['open', 'accepted', 'fixed'] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

/** Row of `GET /vulnerabilities/findings` (joined with advisory, agent and system). */
export interface VulnerabilityFinding {
  id: Uuid;
  agent_id: Uuid;
  agent_name: string;
  hostname: string;
  os_family: OsFamily;
  system_id: Uuid;
  system_name: string;
  advisory_id: string;
  package: string;
  installed_version: string;
  fixed_version: string | null;
  ecosystem: string;
  severity: Severity;
  summary: string;
  reference: string;
  status: FindingStatus;
  first_seen: Timestamp;
  last_seen: Timestamp;
}

export interface VulnerabilityAdvisory {
  id: string;
  package: string;
  ecosystem: string;
  /** OSV affected list as stored */
  affected: unknown[];
  fixed_version: string | null;
  severity: Severity;
  summary: string;
  reference: string;
  published_at: Timestamp | null;
  imported_at: Timestamp;
  open_findings: number;
}

/** `POST /vulnerabilities/advisories/import`; `errors[].index` is the position in the submitted array. */
export interface OsvImportResult {
  imported: number;
  findings_created: number;
  errors: { index: number; message: string }[];
}

// ---------------------------------------------------------------------------
// AI
// ---------------------------------------------------------------------------

/** `GET /ai/status` (crates/ilios-server/src/api/ai.rs `status`). */
export interface AiStatusResponse {
  enabled: boolean;
  local_only: boolean;
  service_running: boolean;
  providers: { total: number; enabled: number; local: number };
  /** Number of tasks with a usable route. */
  routes_configured: number;
  routed_tasks: string[];
  analyses_24h: { ok: number; error: number; blocked_by_policy: number; invalid_output: number };
  tokens_24h: number;
  budget: { daily_limit: number | null; used_today: number | null };
  queue: { automatic_pending: number | null; capacity: number; concurrency: number };
  /** provider id → circuit breaker state */
  breakers: Record<Uuid, { open: boolean; consecutive_failures: number; [k: string]: unknown } | null>;
}

/** Provider object; secrets are never returned (`has_api_key`, `extra_header_names`). */
export interface LlmProvider {
  id: Uuid;
  name: string;
  kind: string;
  base_url: string;
  effective_base_url: string;
  has_api_key: boolean;
  /** Accepted only for loopback/private endpoints unless `trusted_endpoint` is set (REST.md "Local providers"). */
  is_local: boolean;
  /** Admin override (ai:egress): `is_local` is trusted without the address check. Reset when someone without ai:egress changes `base_url`. */
  trusted_endpoint: boolean;
  enabled: boolean;
  timeout_secs: number;
  max_retries: number;
  settings: Record<string, unknown>;
  has_extra_headers: boolean;
  /** Names only; the values are write-only. */
  extra_header_names: string[];
  last_test_at: Timestamp | null;
  last_test_ok: boolean | null;
  last_test_detail: string;
  model_count: number;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/**
 * Body of `POST /ai/providers` / `PATCH /ai/providers/{id}` (server denies
 * unknown fields). `api_key` omitted = keep, `""` = clear. `extra_headers`
 * replaces the whole map (`{}` clears). `kind` only on create.
 */
export interface ProviderWriteBody {
  name?: string;
  kind?: string;
  base_url?: string;
  api_key?: string;
  is_local?: boolean;
  /** Needs ai:egress (403 `forbidden` otherwise). */
  trusted_endpoint?: boolean;
  enabled?: boolean;
  timeout_secs?: number;
  max_retries?: number;
  extra_headers?: Record<string, string>;
  settings?: Record<string, unknown>;
}

/** `POST /ai/providers/{id}/refresh-models` */
export interface RefreshModelsResult {
  found: number;
  added: number;
  marked_unavailable: number;
  models: LlmModel[];
}

export interface ProviderKind {
  kind: string;
  label: string;
  default_base_url: string;
  needs_api_key: boolean;
  is_local_default: boolean;
  notes: string;
}

export interface LlmModel {
  id: Uuid;
  provider_id: Uuid;
  provider_name: string;
  provider_kind: string;
  /** Whether the model's provider is marked local. */
  is_local: boolean;
  model: string;
  display_name: string;
  context_tokens: number | null;
  max_output_tokens: number | null;
  enabled: boolean;
  available: boolean | null;
  last_checked_at: Timestamp | null;
  created_at: Timestamp;
}

export const AI_TASKS = [
  'classification', 'investigation', 'verification', 'correlation', 'risk_assessment', 'false_positive',
  'explanation', 'recommendation', 'report',
] as const;
export type AiTask = (typeof AI_TASKS)[number];

/** `GET /ai/routes` returns one entry per task (unconfigured tasks with `configured: false`). */
export interface LlmRoute {
  task: AiTask;
  configured: boolean;
  enabled: boolean;
  model_id: Uuid | null;
  model: string | null;
  provider_id: Uuid | null;
  provider_name: string | null;
  is_local: boolean | null;
  fallback_model_ids: Uuid[];
  temperature: number;
  max_output_tokens: number;
  updated_at: Timestamp | null;
  /** The AI router can serve this task now (enabled, model usable, policy allows its provider). */
  usable: boolean;
}

/** Body of `PUT /ai/routes/{task}` (server denies unknown fields). */
export interface RouteWriteBody {
  enabled?: boolean;
  model_id?: Uuid | null;
  fallback_model_ids?: Uuid[];
  temperature?: number;
  max_output_tokens?: number;
}

export interface AiDataPolicy {
  allow_cmdline: boolean;
  allow_usernames: boolean;
  allow_ips: boolean;
  allow_hostnames: boolean;
  allow_file_paths: boolean;
  allow_raw: boolean;
}

export interface AiPolicy {
  enabled: boolean;
  local_only: boolean;
  auto_analyze_min_severity: Severity | null;
  verify_min_severity: Severity | null;
  verify_with_different_model: boolean;
  max_events_per_prompt: number;
  daily_token_budget: number | null;
  external: AiDataPolicy;
  local: AiDataPolicy;
}

export interface ProviderTestResult {
  ok: boolean;
  detail: string;
  latency_ms: number | null;
  models_found: number | null;
  /** e.g. `connection`, `auth`, `timeout` when not ok */
  error_kind: string | null;
}

/** Row of `GET /ai/analyses` / `GET /ai/analyses/{id}` (adds server-derived fields to `AiAnalysis`). */
export type AiAnalysisRecord = AiAnalysis & {
  injection_suspected: boolean;
  requested_by_name: string | null;
  /** Started by the bus worker (no requesting user). */
  automatic: boolean;
  /** Always true: AI output is advisory. */
  advisory: boolean;
};

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

export interface ChannelKind {
  kind: string;
  label: string;
  description: string;
  config_schema: JsonSchema;
}

export interface NotificationChannel {
  id: Uuid;
  name: string;
  kind: string;
  enabled: boolean;
  /** Masked: stored secrets are `"********"` (per entry for secret maps); unset secrets are absent. */
  config: Record<string, unknown>;
  last_test_at: Timestamp | null;
  last_test_ok: boolean | null;
  last_test_detail: string;
  last_sent_at: Timestamp | null;
  /** Status of the newest sent/failed delivery. */
  last_delivery_status: 'sent' | 'failed' | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** Body of channel POST/PATCH (server denies unknown fields; `kind` only on create). */
export interface ChannelWriteBody {
  name?: string;
  kind?: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
}

/** `POST /notifications/channels/{id}/test` */
export interface ChannelTestResult {
  ok: boolean;
  detail: string;
  attempts: number;
  error_code: string | null;
  delivery_id: Uuid;
}

/** Triggers accepted in a policy (ilios-notify `Trigger::POLICY_TRIGGERS`). There is no endpoint listing them. */
export const NOTIFICATION_TRIGGERS = [
  'incident_created', 'incident_escalated', 'incident_status_changed', 'incident_ai_analyzed',
  'agent_offline', 'agent_online', 'remediation_pending', 'system_health',
] as const;

/** Triggers that appear only in the delivery log. */
export const DELIVERY_ONLY_TRIGGERS = ['test', 'throttle_digest', 'summary', 'maintenance_summary'] as const;

export interface NotificationPolicy {
  id: Uuid;
  name: string;
  enabled: boolean;
  triggers: string[];
  min_severity: Severity | number;
  system_ids: Uuid[];
  categories: string[];
  channel_ids: Uuid[];
  throttle_window_secs: number;
  throttle_max: number;
  dedup_window_secs: number;
  created_at: Timestamp;
  updated_at: Timestamp;
}

/** `queued`: not sent yet; with `attempts` above 0 the channel refused it and it is tried again. */
export const DELIVERY_STATUSES = ['queued', 'sent', 'failed', 'throttled', 'deduplicated', 'test'] as const;
export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number];

export interface NotificationDelivery {
  id: Uuid;
  ts: Timestamp;
  policy_id: Uuid | null;
  policy_name: string | null;
  channel_id: Uuid | null;
  channel_name: string;
  channel_kind: string;
  incident_id: Uuid | null;
  /** `INC-000042` */
  incident_ref: string | null;
  trigger: string;
  status: DeliveryStatus;
  attempts: number;
  subject: string;
  error: string;
  sent_at: Timestamp | null;
}

// ---------------------------------------------------------------------------
// Server modules & plugins
// ---------------------------------------------------------------------------

export type SignatureStatus = 'builtin' | 'verified' | 'unsigned' | 'invalid' | 'untrusted_signer';

/** Plugin section of a plugin manifest (null for built-ins). */
export interface PluginManifestPart {
  plugin_kind?: string;
  [k: string]: unknown;
}

/**
 * `GET /modules` item / `GET /modules/{id}`. The list carries `platforms` and
 * `dependencies` instead of the full `manifest` (only the detail has it).
 */
export interface ServerModule {
  id: string;
  name: string;
  version: string;
  kind: string;
  description: string;
  manifest?: ModuleManifest;
  platforms?: string[] | null;
  dependencies?: string[] | null;
  source: 'builtin' | 'plugin';
  enabled: boolean;
  settings: Record<string, unknown>;
  signature_status: SignatureStatus;
  signer_id: Uuid | null;
  signer_name: string | null;
  sha256: string | null;
  health: Partial<ModuleHealth>;
  /** A plugin instance is loaded in the sandbox (always false for built-ins). */
  running: boolean;
  plugin: PluginManifestPart | null;
  /** `PATCH {settings}` accepted (plugins and `ai.analysis`); else 409 settings_not_supported. */
  settings_supported: boolean;
  /** `PATCH {enabled}` accepted; else 409 cannot_disable / toggle_not_supported. */
  toggle_supported: boolean;
  installed_at: Timestamp;
  updated_at: Timestamp;
}

/** `POST /modules/install` (201): the module plus the verification outcome. */
export type InstalledModule = ServerModule & { signature?: unknown };

export interface TrustedSigner {
  id: Uuid;
  name: string;
  public_key: string;
  key_id: string;
  added_by: Uuid | null;
  added_by_name: string | null;
  added_at: Timestamp;
  revoked_at: Timestamp | null;
  plugin_count: number;
}

/** `DELETE /modules/signers/{id}` */
export interface SignerRevokeResult {
  id: Uuid;
  name: string;
  revoked: boolean;
  disabled_plugins: string[];
}

// ---------------------------------------------------------------------------
// Reports, audit, settings
// ---------------------------------------------------------------------------

export const REPORT_KINDS = ['incident', 'system_summary', 'security_overview', 'compliance_audit'] as const;
export type ReportKind = (typeof REPORT_KINDS)[number];

/** Parameters stored with a report (`api/reports.rs` `create`): the resolved window is always present. */
export interface ReportParams {
  incident_id: Uuid | null;
  system_id: Uuid | null;
  range: string | null;
  from: Timestamp;
  to: Timestamp;
  use_ai: boolean;
  audience: string | null;
}

/** Report row; `content` only on `GET /reports/{id}` and `POST /reports`. Reports are always Markdown today. */
export interface Report {
  id: Uuid;
  kind: ReportKind;
  title: string;
  params: Partial<ReportParams>;
  format: 'markdown' | 'html' | 'json';
  content?: string;
  ai_generated: boolean;
  /** `provider/model` of the narrative, empty when none */
  ai_model: string;
  created_by: Uuid | null;
  created_by_name: string | null;
  created_at: Timestamp;
  /** content length in characters */
  size: number | null;
}

export interface AuditEntry {
  id: number;
  ts: Timestamp;
  actor_type: 'user' | 'agent' | 'system' | 'ai' | 'api_token';
  actor_id: string | null;
  actor_name: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: 'success' | 'failure' | 'denied';
  ip: string | null;
  details: Record<string, unknown>;
  hash?: string;
  prev_hash?: string | null;
}

export interface AuditVerifyResult {
  ok: boolean;
  entries: number;
  first_broken_id?: number | null;
  /** whether the newest entries are there, compared with a mark the server keeps outside the database */
  tail: 'ok' | 'truncated' | 'invalid_mark' | 'no_mark';
}

export interface SettingEntry {
  value: unknown;
  default: unknown;
  description: string;
}

export type SettingsResponse = Record<string, SettingEntry>;

// ---------------------------------------------------------------------------
// The state of ILIOS itself (`GET /system/status`)
// ---------------------------------------------------------------------------

export type SystemLevel = 'ok' | 'warning' | 'failed' | 'unknown';

export interface SystemComponent {
  /** `database`, `detection`, `notifications`, `retention`, `disk`, `certificate`, `tasks` */
  id: string;
  name: string;
  state: SystemLevel;
  /** a sentence for a person */
  detail: string;
  data: Record<string, unknown>;
}

export interface SystemStatus {
  /** the worst of the components; `unknown` in the first seconds after the start */
  state: SystemLevel;
  collected_at: Timestamp | null;
  version: string;
  started_at: Timestamp;
  components: SystemComponent[];
  heartbeat: { enabled: boolean; last_at: Timestamp | null; last_error: string | null } | null;
}

// ---------------------------------------------------------------------------
// JSON Schema subset rendered by SchemaForm
// ---------------------------------------------------------------------------

export interface JsonSchema {
  type?: string | string[];
  title?: string;
  description?: string;
  default?: unknown;
  enum?: unknown[];
  const?: unknown;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  pattern?: string;
  format?: string;
  additionalProperties?: boolean | JsonSchema;
  oneOf?: JsonSchema[];
  anyOf?: JsonSchema[];
  'x-secret'?: boolean;
  writeOnly?: boolean;
  readOnly?: boolean;
  [k: string]: unknown;
}

// ---------------------------------------------------------------------------
// WebSocket frames
// ---------------------------------------------------------------------------

export interface WsFrame {
  type: string;
  ts?: Timestamp;
  data?: Record<string, unknown>;
}
