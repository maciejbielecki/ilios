-- When an outage of the computer or device was last reported.
-- offline_notified_at is cleared when it is back; this stays, so that one
-- that goes on and off all the time does not send a message each time.
ALTER TABLE agents ADD COLUMN offline_reported_at timestamptz;
UPDATE agents SET offline_reported_at = offline_notified_at WHERE offline_notified_at IS NOT NULL;
