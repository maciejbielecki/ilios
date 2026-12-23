-- Whether a notification channel works, by its latest attempt.
ALTER TABLE notification_channels
    ADD COLUMN failing_since   timestamptz,                 -- NULL: the latest attempt worked, or there was none
    ADD COLUMN last_failure_at timestamptz,
    ADD COLUMN last_failure    text NOT NULL DEFAULT '',
    ADD COLUMN given_up        boolean NOT NULL DEFAULT false; -- a message was given up since failing_since

-- ts is when a delivery was created; it may be given up a day later.
ALTER TABLE notification_deliveries ADD COLUMN failed_at timestamptz;
CREATE INDEX notification_deliveries_failed_idx ON notification_deliveries (failed_at) WHERE failed_at IS NOT NULL;

-- A message for a channel that is switched off or not there says nothing about
-- whether the channel works.
UPDATE notification_channels c SET failing_since = d.ts, last_failure_at = d.ts, last_failure = d.error, given_up = true
FROM (SELECT DISTINCT ON (channel_id) channel_id, ts, status, error FROM notification_deliveries
      WHERE status IN ('sent', 'failed') AND channel_id IS NOT NULL
        AND error NOT LIKE '%the channel is disabled' AND error NOT LIKE '%channel not available' ORDER BY channel_id, ts DESC) d
WHERE d.channel_id = c.id AND d.status = 'failed';
