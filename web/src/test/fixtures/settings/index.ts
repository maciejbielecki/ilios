// `GET /settings` shaped like the server's answer (descriptions copied from
// crates/ilios-server/src), plus one unregistered key and one `ai.*` key the AI
// page does not edit, to exercise the "Other" section and the AI card.

import type { SettingsResponse } from '../../../api/types';

type Entry = SettingsResponse[string] & { schema: Record<string, unknown> };

function e(value: unknown, def: unknown, description: string, schema: Record<string, unknown>): Entry {
  return { value, default: def, description, schema };
}

export const settingsPayload: Record<string, Entry> = {
  'agents.offline_after_secs': e(0, 0, 'Seconds without a heartbeat after which an agent is offline. 0 = 3 x its heartbeat interval.', { type: 'int', min: 0, max: 86400 }),
  'agents.certificate_days': e(90, 90, 'Validity of issued agent client certificates (days).', { type: 'int', min: 1, max: 825 }),
  'enrollment.default_expiry_hours': e(24, 24, 'Lifetime of an enrollment token when the request does not specify one.', { type: 'int', min: 1, max: 8760 }),
  'retention.events_days': e(30, 30, 'Days of events kept; older daily partitions are dropped.', { type: 'int', min: 1, max: 3650 }),
  'retention.metrics_days': e(14, 14, 'Days of metric samples kept.', { type: 'int', min: 1, max: 3650 }),
  'security.require_mfa_for_admins': e(false, false, 'Administrators without MFA may only enrol MFA (and log out) until they do.', { type: 'bool' }),
  'notifications.public_base_url': e('', '', 'Base URL of the ILIOS UI used for links in notifications; empty = no links.', { type: 'string', max_len: 256 }),
  'remediation.proposal_expiry_hours': e(24, 24, 'Hours until an unanswered remediation proposal expires.', { type: 'int', min: 1, max: 720 }),
  'remediation.require_distinct_approver': e(false, false, 'The approver of a remediation must differ from its proposer.', { type: 'bool' }),
  'events.default_range_hours': e(24, 24, 'Time window searched by /events when neither from nor to is given.', { type: 'int', min: 1, max: 720 }),
  'ingest.max_batch_events': e(1000, 1000, 'Maximum number of events accepted in one SendEvents batch.', { type: 'int', min: 1, max: 100000 }),
  'rules.test_max_events': e(50000, 50000, 'Maximum number of stored events scanned by one rule dry-run (POST /rules/test).', { type: 'int', min: 1, max: 1000000 }),
  'ui.instance_name': e('ILIOS', 'ILIOS', 'Name of this ILIOS installation shown in the UI.', { type: 'string', max_len: 64 }),
  'ai.enabled': e(false, false, 'AI analysis master switch.', { type: 'bool' }),
  'ai.local_only': e(false, false, 'Local-only AI.', { type: 'bool' }),
  'ai.external.allow_cmdline': e(false, false, 'Data policy for external providers.', { type: 'bool' }),
  'ai.future_knob_hours': e(6, 6, 'A future AI setting the AI page does not edit.', { type: 'int', min: 1, max: 100 }),
  'custom.some_new_flag_days': e(5, 5, 'A key this UI has never heard of.', { type: 'int', min: 1, max: 30 }),
};
