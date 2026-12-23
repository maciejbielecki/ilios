-- Messages that some recipients of a channel have and others do not yet.

-- Who did not get it (ilios_notify::Refusals), while next_attempt_at says when
-- the ones refused for now are asked again. The status is 'sent' meanwhile.
ALTER TABLE notification_deliveries ADD COLUMN refusals jsonb;
CREATE INDEX notification_deliveries_partly_idx ON notification_deliveries (next_attempt_at)
    WHERE status = 'sent' AND next_attempt_at IS NOT NULL;

-- Recipients that the provider refused for good, or for as long as it was
-- tried, by the latest message for each of them.
ALTER TABLE notification_channels ADD COLUMN refused_recipients text[] NOT NULL DEFAULT '{}';
