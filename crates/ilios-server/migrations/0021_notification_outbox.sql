-- Notifications survive a restart and a channel that is down for a while.
--
-- 1. What deserves a notification is noted in notification_outbox, in the
--    transaction that stores the cause (an incident, an agent going offline).
-- 2. The planner turns a note into one notification_deliveries row per
--    channel (policies, deduplication, throttling), status 'queued' when it
--    is to be sent, and deletes the note in the same transaction.
-- 3. The sender works off the queued rows and tries again for hours when a
--    channel does not answer.
CREATE TABLE notification_outbox (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    trigger    text NOT NULL,
    subject_id uuid,                                        -- incident, agent or remediation
    data       jsonb NOT NULL DEFAULT '{}',
    attempts   integer NOT NULL DEFAULT 0,
    not_before timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE notification_deliveries
    ADD COLUMN batch_id        uuid,                        -- deliveries of one notification
    ADD COLUMN payload         jsonb,                       -- the message, until it is sent or given up
    ADD COLUMN dedup_key       jsonb,
    ADD COLUMN next_attempt_at timestamptz,
    ADD COLUMN claimed_at      timestamptz;                 -- being sent since

CREATE INDEX notification_deliveries_queued_idx ON notification_deliveries (next_attempt_at) WHERE status = 'queued';
CREATE INDEX notification_deliveries_batch_idx ON notification_deliveries (batch_id) WHERE batch_id IS NOT NULL;
