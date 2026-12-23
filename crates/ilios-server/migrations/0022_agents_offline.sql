-- Offline alerts that survive a server restart: agents.offline_notified_at
-- (present since 0001) now says that the agent has been reported offline.

ALTER TABLE agents ADD COLUMN often_off boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN agents.often_off IS 'often switched off (a laptop): no offline alerts';

-- Agents that have been gone for long before this version was installed are
-- known to be gone; do not report all of them at once.
UPDATE agents SET offline_notified_at = now()
 WHERE status = 'active' AND offline_notified_at IS NULL AND last_seen_at < now() - interval '1 day';
