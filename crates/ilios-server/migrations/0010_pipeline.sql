-- PIPELINE work package: rule-pack bookkeeping, persisted engine state and
-- query indexes for the incident/detection API.

-- Built-in rules: `overridden` is set when an administrator replaced the
-- YAML of a built-in rule (the pack refresh then leaves it alone);
-- `pack_hash` is the SHA-256 of the built-in YAML last seeded, so a changed
-- rule pack updates unchanged built-ins on the next start.
ALTER TABLE detection_rules ADD COLUMN overridden boolean NOT NULL DEFAULT false;
ALTER TABLE detection_rules ADD COLUMN pack_hash text;

-- Small persisted state of the detection pipeline (behaviour baselines ...).
CREATE TABLE pipeline_state (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX detections_system_ts_idx ON detections (system_id, ts DESC);
CREATE INDEX incidents_last_event_idx ON incidents (last_event_at DESC);
CREATE INDEX remediation_actions_expiry_idx ON remediation_actions (created_at) WHERE status = 'proposed';
CREATE INDEX vulnerability_findings_agent_idx ON vulnerability_findings (agent_id, status);
CREATE INDEX software_inventory_name_idx ON software_inventory (lower(name));
