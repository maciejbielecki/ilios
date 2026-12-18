-- Deduplication of metric events (SERVER-FOUNDATION).
--
-- metric events are stored only as rows in metric_samples, which has no key,
-- so an agent retrying a batch (at-least-once delivery) would duplicate
-- samples. The ids of ingested metric events are recorded here; samples are
-- inserted only for ids that were new. Pruned together with metric_samples.
CREATE TABLE metric_event_ids (
    event_id uuid PRIMARY KEY,
    ts       timestamptz NOT NULL
);
CREATE INDEX metric_event_ids_ts_idx ON metric_event_ids USING brin (ts);
