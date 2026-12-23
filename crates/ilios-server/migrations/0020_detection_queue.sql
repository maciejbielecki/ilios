-- Events that are stored but not yet evaluated by the detection pipeline.
--
-- One row per ingested batch, written in the transaction that stores the
-- events and deleted once the detections of the batch are stored. What is
-- left after a crash, a restart or an overload is evaluated later, in order.
-- The events themselves are read from `events`; from_ts/to_ts let that query
-- skip the partitions that cannot hold them.
CREATE TABLE detection_queue (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    agent_id    uuid NOT NULL,
    system_id   uuid NOT NULL,
    event_ids   uuid[] NOT NULL,
    event_count integer NOT NULL,
    from_ts     timestamptz NOT NULL,
    to_ts       timestamptz NOT NULL,
    -- evaluations started from this table; a batch that ends the process
    -- every time is given up after a few
    attempts    integer NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now()
-- short-lived rows: vacuum by number, not by share of the table
) WITH (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 2000,
        autovacuum_vacuum_insert_scale_factor = 0, autovacuum_vacuum_insert_threshold = 100000);
